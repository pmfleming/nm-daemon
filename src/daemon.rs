use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::json;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use crate::daemon_dispatch::{dispatch_call, json_response, subscribe_streams};
use crate::daemon_event::emit_json_event_nonfatal;
use crate::daemon_runtime::DaemonRuntime;
use crate::error::{ErrorOperation, ensure_domain};
use crate::protocol::{DBUS_BUS_NAME, DBUS_INTERFACE, DBUS_OBJECT_PATH, Stream};
use shelllist_daemon_tokio::{EventEmitter, directed_emitter};

mod socket;

pub(crate) async fn run_daemon() -> Result<()> {
    let tokio = tokio::runtime::Handle::current();
    let runtime =
        tokio::task::spawn_blocking(move || DaemonRuntime::start(crate::nm::Nm::new()?, tokio))
            .await
            .context("join NetworkManager runtime initialization")??;
    let interface =
        NmDaemonInterface::new(Arc::clone(&runtime), &tokio::runtime::Handle::current());
    let requests = Arc::clone(&interface.requests);
    let controls = Arc::clone(&interface.controls);
    let connection = zbus::connection::Builder::session()
        .name(DBUS_BUS_NAME)
        .serve_at(DBUS_OBJECT_PATH, interface)
        .build()
        .await
        .context("start nm-daemon D-Bus service")?;
    let owner_watch = tokio::spawn(watch_client_disconnects(
        connection.clone(),
        Arc::clone(&runtime),
    ));
    crate::daemon_secret::export_secret_agent(
        runtime.network_manager_connection().inner(),
        &runtime,
    )
    .await?;
    let nm_watch = tokio::spawn(crate::daemon_secret::watch_network_manager(Arc::clone(
        &runtime,
    )));
    log_daemon_started();
    let (socket_stop, stopped) = tokio::sync::oneshot::channel();
    let mut socket_task = tokio::spawn(socket::listen(connection.clone(), async {
        let _ = stopped.await;
    }));
    let (mut result, joined) = tokio::select! {
        result = shelllist_daemon_tokio::wait_for_shutdown() => (result, false),
        result = &mut socket_task => (result.context("join NM socket listener").and_then(|result| result), true),
    };
    let _ = socket_stop.send(());
    if !joined {
        result = result.and(
            socket_task
                .await
                .context("join NM socket shutdown")
                .and_then(|result| result),
        );
    }
    owner_watch.abort();
    nm_watch.abort();
    let _ = nm_watch.await;
    connection
        .object_server()
        .remove::<NmDaemonInterface, _>(DBUS_OBJECT_PATH)
        .await
        .context("remove nm-daemon D-Bus object")?;
    connection
        .close()
        .await
        .context("close nm-daemon session D-Bus connection")?;
    tokio::join!(
        requests.shutdown(std::time::Duration::from_secs(5)),
        controls.shutdown(std::time::Duration::from_secs(5)),
    );
    runtime.shutdown().await;
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .context("join NetworkManager runtime disposal")?;
    result
}

fn log_daemon_started() {
    tracing::info!(
        bus_name = DBUS_BUS_NAME,
        object_path = DBUS_OBJECT_PATH,
        interface = DBUS_INTERFACE,
        "nm-daemon D-Bus service started"
    );
}

struct NmDaemonInterface {
    boundary: shelllist_daemon_tokio::ServiceBoundary,
    runtime: Arc<DaemonRuntime>,
    requests: Arc<shelllist_daemon_tokio::BlockingLane>,
    controls: Arc<shelllist_daemon_tokio::BlockingLane>,
}

impl NmDaemonInterface {
    fn new(runtime: Arc<DaemonRuntime>, tokio: &tokio::runtime::Handle) -> Self {
        Self {
            boundary: shelllist_daemon_tokio::ServiceBoundary::new(crate::output::API),
            runtime,
            requests: Arc::new(shelllist_daemon_tokio::BlockingLane::start(
                tokio,
                "dbus-requests",
                64,
                8,
            )),
            // Cleanup remains available when ordinary calls saturate admission.
            controls: Arc::new(shelllist_daemon_tokio::BlockingLane::start(
                tokio,
                "dbus-controls",
                16,
                2,
            )),
        }
    }
}

impl NmDaemonInterface {
    /// Both ingress paths share admission, dispatch and bounded worker lanes.
    async fn call_owned(
        &self,
        method: &str,
        params_json: &str,
        owner: Option<String>,
        emitter: EventEmitter<'static>,
    ) -> String {
        let admitted = match self.boundary.call(owner.as_deref(), method, params_json) {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
        let method = method.to_string();
        let params_json = params_json.to_string();
        let runtime = Arc::clone(&self.runtime);
        let response = self
            .on_request_lane(ErrorOperation::Unknown, "D-Bus call task", move || {
                dispatch_call(&method, &params_json, owner, emitter, &runtime)
            })
            .await;
        admitted.encoded(response)
    }

    /// Run blocking work on the bounded request lane; a lost task is answered
    /// as an internal error rather than left without a reply.
    async fn on_request_lane(
        &self,
        operation: ErrorOperation,
        task: &'static str,
        work: impl FnOnce() -> Result<serde_json::Value> + Send + 'static,
    ) -> String {
        self.requests
            .call_async(move || json_response(work()))
            .await
            .unwrap_or_else(|error| {
                json_response(Err(crate::error::DomainError::internal(
                    operation,
                    format!("{task} failed: {error}"),
                )
                .into()))
            })
    }

    async fn subscribe_owned(
        &self,
        streams: Vec<String>,
        owner: Option<String>,
        emitter: EventEmitter<'static>,
    ) -> String {
        let admitted = match self.boundary.subscribe(owner.as_deref(), &streams) {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
        let runtime = Arc::clone(&self.runtime);
        let response = self
            .on_request_lane(
                ErrorOperation::Subscribe,
                "D-Bus subscription task",
                move || subscribe_streams(streams, owner, emitter, &runtime),
            )
            .await;
        admitted.encoded(response)
    }

    /// In-flight NetworkManager calls may finish after cancellation.
    async fn cancel_owned(
        &self,
        request_id: &str,
        owner: Option<String>,
        emitter: EventEmitter<'static>,
    ) -> String {
        let admitted = match self.boundary.cancel(owner.as_deref(), request_id) {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
        let request_id = request_id.to_string();
        let runtime = Arc::clone(&self.runtime);
        match self
            .controls
            .call_async(move || {
                cancel_and_announce(&runtime, &request_id, owner.as_deref(), &emitter)
            })
            .await
        {
            Ok(response) => admitted.encode(&response),
            Err(error) => {
                tracing::warn!(%error, "D-Bus cancellation task failed");
                shelllist_daemon_core::error(
                    crate::output::API,
                    shelllist_daemon_core::ApiError::new(
                        "outcome-unknown",
                        "Cancellation acknowledgement unavailable",
                    ),
                )
                .to_string()
            }
        }
    }
}

/// Cancel an owned request or subscription and announce it on the matching
/// stream; an unknown ID is still answered on the request stream.
fn cancel_and_announce(
    runtime: &DaemonRuntime,
    request_id: &str,
    owner: Option<&str>,
    emitter: &EventEmitter<'static>,
) -> serde_json::Value {
    let outcome = runtime.cancel(request_id, owner);
    if outcome.subscription {
        crate::daemon_event::emit_subscription_event_nonfatal(
            emitter,
            Stream::DaemonSubscription,
            request_id,
            "cancelled",
            json!({ "found": true }),
        );
    }
    if outcome.task || !outcome.found() {
        emit_json_event_nonfatal(
            emitter,
            Stream::DaemonRequest,
            Some(request_id),
            "cancelled",
            json!({ "request_id": request_id, "found": outcome.task }),
        );
    }
    if !outcome.found() {
        return shelllist_daemon_core::error(
            crate::output::API,
            shelllist_daemon_core::ApiError::new(
                "request-not-found",
                "Request is unknown or belongs to another owner",
            ),
        );
    }
    let kind = if outcome.subscription {
        "subscription"
    } else {
        "operation"
    };
    shelllist_daemon_core::success(
        crate::output::API,
        json!({"cancelled": request_id, "kind": kind, "cancellation_requested": true}),
    )
}

#[zbus::interface(name = "org.laufan.NmDaemon2")]
impl NmDaemonInterface {
    async fn call(
        &self,
        method: &str,
        params_json: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> String {
        self.call_owned(
            method,
            params_json,
            header.sender().map(ToString::to_string),
            directed_emitter(&emitter, &header).into(),
        )
        .await
    }

    async fn subscribe(
        &self,
        streams: Vec<String>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> String {
        self.subscribe_owned(
            streams,
            header.sender().map(ToString::to_string),
            directed_emitter(&emitter, &header).into(),
        )
        .await
    }

    async fn cancel(
        &self,
        request_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> String {
        self.cancel_owned(
            request_id,
            header.sender().map(ToString::to_string),
            directed_emitter(&emitter, &header).into(),
        )
        .await
    }

    #[zbus(signal)]
    async fn event(emitter: &SignalEmitter<'_>, stream: &str, event_json: &str)
    -> zbus::Result<()>;
}

/// Makes every event originating from a method call private to that caller.
///
/// This is a security boundary, not just routing: operation results may carry
/// short-lived credentials (for example a newly generated hotspot passphrase),
/// so callers must never receive a broadcast emitter when D-Bus supplied a
/// unique sender name.
async fn watch_client_disconnects(connection: zbus::Connection, runtime: Arc<DaemonRuntime>) {
    loop {
        if let Err(error) = run_owner_watch(&connection, &runtime).await {
            tracing::warn!(error = %crate::error::err_chain(&error), "D-Bus owner watcher failed; releasing owned work before retry");
            for owner in runtime.dbus_owner_names().await {
                runtime.drop_owner(owner).await;
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn run_owner_watch(connection: &zbus::Connection, runtime: &DaemonRuntime) -> Result<()> {
    let monitor = shelllist_daemon_tokio::OwnerLossMonitor::new(connection.clone());
    let mut losses = monitor.subscribe().await?;
    reconcile_owners(&monitor, runtime).await?;
    loop {
        match losses.recv().await {
            Ok(owner) => runtime.drop_owner(owner).await,
            Err(shelllist_daemon_tokio::OwnerLossError::Lagged(_)) => {
                reconcile_owners(&monitor, runtime).await?
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn reconcile_owners(
    monitor: &shelllist_daemon_tokio::OwnerLossMonitor,
    runtime: &DaemonRuntime,
) -> Result<()> {
    for owner in runtime.dbus_owner_names().await {
        if !monitor.has_owner(&owner).await? {
            runtime.drop_owner(owner).await;
        }
    }
    Ok(())
}

pub(crate) fn emit_event_signal(
    emitter: &EventEmitter<'_>,
    stream: Stream,
    event: serde_json::Value,
) -> Result<()> {
    emitter
        .emit_sync(DBUS_INTERFACE, stream.as_str(), event)
        .map_err(|error| ensure_domain(ErrorOperation::EmitEvent, error))
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use crate::sync_dbus::Proxy;
    use serde_json::{Value, json};
    use zbus::OwnedObjectPath;

    use super::{DBUS_INTERFACE, DBUS_OBJECT_PATH, NmDaemonInterface};
    use crate::command::SystemCommandRunner;
    use crate::daemon_runtime::DaemonRuntime;
    use crate::nl80211::UnavailableWirelessTelemetry;
    use crate::nm::{NM_PATH, Nm};
    use crate::test_support::TestPeer;

    struct FakeNetworkManagerSettings;

    #[zbus::interface(name = "org.freedesktop.NetworkManager.Settings")]
    impl FakeNetworkManagerSettings {
        fn list_connections(&self) -> Vec<OwnedObjectPath> {
            Vec::new()
        }
    }

    struct FakeNetworkManager;

    #[zbus::interface(name = "org.freedesktop.NetworkManager")]
    impl FakeNetworkManager {
        fn check_connectivity(&self) -> u32 {
            4
        }
    }

    const CHILD_ENV: &str = "NM_DAEMON_DBUS_TEST_CHILD";
    const TEST_NAME: &str =
        "daemon::tests::dbus_dispatch_and_subscription_lifecycle_runs_against_fake_networkmanager";

    #[test]
    fn dbus_dispatch_and_subscription_lifecycle_runs_against_fake_networkmanager() {
        if std::env::var_os(CHILD_ENV).is_some() {
            return run_dbus_lifecycle_test();
        }
        assert!(
            (0..3).any(|_| run_bounded_dbus_child()),
            "D-Bus lifecycle test timed out after 3 attempts"
        );
    }

    fn run_bounded_dbus_child() -> bool {
        let mut child = Command::new(std::env::current_exe().expect("locate test executable"))
            .args(["--exact", TEST_NAME, "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .spawn()
            .expect("spawn bounded D-Bus lifecycle test");
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if let Some(status) = child.try_wait().expect("poll D-Bus lifecycle test") {
                return status.success();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().expect("stop timed-out D-Bus lifecycle test");
        child.wait().expect("reap timed-out D-Bus lifecycle test");
        false
    }

    fn run_dbus_lifecycle_test() {
        let tokio_runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = tokio_runtime.enter();
        let networkmanager = TestPeer::new(":1.0", ":1.1");
        networkmanager
            .server
            .object_server()
            .at(NM_PATH, FakeNetworkManager)
            .unwrap();
        networkmanager
            .server
            .object_server()
            .at(
                "/org/freedesktop/NetworkManager/Settings",
                FakeNetworkManagerSettings,
            )
            .unwrap();
        let nm = Nm::with_connection_runner_destination_and_telemetry(
            networkmanager.client,
            Arc::new(SystemCommandRunner),
            ":1.0",
            Arc::new(UnavailableWirelessTelemetry),
        )
        .unwrap();
        let runtime = DaemonRuntime::start(nm, tokio_runtime.handle().clone()).unwrap();

        // Admission requires a broker-authenticated sender, not a nameless P2P caller.
        let bus = crate::test_support::bus::TestBus::new().unwrap();
        let _daemon = crate::sync_dbus::connection::Builder::address(bus.address())
            .name(crate::protocol::DBUS_BUS_NAME)
            .serve_at(
                DBUS_OBJECT_PATH,
                NmDaemonInterface::new(Arc::clone(&runtime), tokio_runtime.handle()),
            )
            .build()
            .unwrap();
        let client = crate::sync_dbus::connection::Builder::address(bus.address())
            .build()
            .unwrap();
        let proxy = Proxy::new(
            &client,
            crate::protocol::DBUS_BUS_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
        )
        .unwrap();

        let response = call_json(&proxy, "Call", &("network.connectivity", "{}"));
        assert_eq!(response["ok"], true);
        assert_eq!(response["data"]["connectivity"]["state"], "full");

        let saved = call_json(&proxy, "Call", &("wifi.saved", "{}"));
        assert_eq!(saved["ok"], true);
        assert_eq!(saved["data"]["profiles"], json!([]));

        let invalid_streams = call_json(&proxy, "Subscribe", &(vec!["wifi.scan", "not.real"],));
        assert_eq!(invalid_streams["error"]["code"], "validation-error");
        assert_eq!(
            invalid_streams["error"]["details"]["unsupported_streams"][0],
            "not.real"
        );
        let mut events = proxy.receive_signal("Event").unwrap();
        let subscription = call_json(
            &proxy,
            "Subscribe",
            &(vec!["network.connectivity", "network.connectivity"],),
        );
        let subscription_id = subscription["data"]["subscription"]["id"].as_str().unwrap();
        assert_eq!(
            subscription["data"]["subscription"]["streams"],
            json!(["network.connectivity"])
        );

        let (stream, subscribed) = next_event(&mut events);
        assert_eq!(stream, "network.connectivity");
        assert_eq!(subscribed["event"], "subscribed");
        assert_eq!(subscribed["subscription_id"], subscription_id);

        proxy
            .call::<_, _, String>("Cancel", &(subscription_id,))
            .unwrap();
        loop {
            let (stream, event) = next_event(&mut events);
            if event["event"] == "cancelled" {
                assert_eq!(stream, "daemon.subscription");
                assert_eq!(event["subscription_id"], subscription_id);
                break;
            }
        }

        for (method, params) in [
            ("not.real", "{}"),
            ("wifi.connectTarget", "{}"),
            ("wifi.scan", r#"{"timeout":18446744073709551615}"#),
        ] {
            let rejected = call_json(&proxy, "Call", &(method, params));
            assert_eq!(rejected["ok"], false, "{method}");
            assert_eq!(rejected["error"]["code"], "validation-error", "{method}");
        }

        tokio_runtime.block_on(runtime.shutdown());
    }

    fn call_json<B>(proxy: &Proxy<'_>, member: &str, body: &B) -> Value
    where
        B: serde::Serialize + zbus::DynamicType,
    {
        let reply: String = proxy.call(member, body).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    fn next_event(events: &mut crate::sync_dbus::SignalIterator<'_>) -> (String, Value) {
        let message = events.next().expect("daemon event signal");
        let (stream, event_json): (String, String) = message.body().deserialize().unwrap();
        (stream, serde_json::from_str(&event_json).unwrap())
    }
}
