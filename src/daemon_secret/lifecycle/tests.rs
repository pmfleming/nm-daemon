use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::sync_dbus::{Connection, Proxy};
use anyhow::Result;
use serde_json::{Value, json};
use zbus::OwnedObjectPath;

use super::super::{PendingSecretRequest, REGISTERED, with_pending_registry};

// Independent NM ABI expectation: do not reuse the production constant here.
const SECRET_AGENT_OBJECT_PATH: &str = "/org/freedesktop/NetworkManager/SecretAgent";
const WIFI_SECURITY: &str = "802-11-wireless-security";
use crate::daemon_runtime::{DaemonRuntime, TaskKind};
use crate::error::ErrorOperation;
use crate::nm::{ConnectionSettings, NM_DEST, Nm};
use crate::test_support::bus::TestBus;
use crate::test_support::workflows::{PROFILE, isolated};

/// How the fake AgentManager answers `RegisterWithCapabilities`.
const ACCEPT: u8 = 0;
const UNKNOWN_METHOD: u8 = 1;
const ACCESS_DENIED: u8 = 2;
const HANG: u8 = 3;

#[derive(Default)]
struct Calls {
    capabilities: AtomicUsize,
    plain: AtomicUsize,
    mode: AtomicU8,
    deletes: AtomicUsize,
}
impl Calls {
    fn capabilities(&self) -> usize {
        self.capabilities.load(Ordering::SeqCst)
    }
    fn plain(&self) -> usize {
        self.plain.load(Ordering::SeqCst)
    }
    fn deletes(&self) -> usize {
        self.deletes.load(Ordering::SeqCst)
    }
}
struct Manager(Arc<Calls>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.AgentManager")]
impl Manager {
    async fn register_with_capabilities(
        &self,
        _id: &str,
        capabilities: u32,
    ) -> zbus::fdo::Result<()> {
        assert_eq!(capabilities, 1);
        self.0.capabilities.fetch_add(1, Ordering::SeqCst);
        match self.0.mode.load(Ordering::SeqCst) {
            UNKNOWN_METHOD => Err(zbus::fdo::Error::UnknownMethod("old NM".into())),
            ACCESS_DENIED => Err(zbus::fdo::Error::AccessDenied("denied".into())),
            HANG => std::future::pending().await,
            _ => Ok(()),
        }
    }
    fn register(&self, _id: &str) {
        self.0.plain.fetch_add(1, Ordering::SeqCst);
    }
}
struct Profile(Arc<Calls>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Profile {
    fn delete(&self) {
        self.0.deletes.fetch_add(1, Ordering::SeqCst);
    }
}
/// Claim the NetworkManager name with a fake AgentManager answering in `mode`.
fn serve(bus: &TestBus, mode: u8) -> Result<(Arc<Calls>, Connection)> {
    let calls = Arc::new(Calls::default());
    calls.mode.store(mode, Ordering::SeqCst);
    let connection = bus.connect()?;
    connection
        .object_server()
        .at(super::AGENT_MANAGER_PATH, Manager(Arc::clone(&calls)))?;
    connection
        .object_server()
        .at(PROFILE, Profile(Arc::clone(&calls)))?;
    connection.request_name(NM_DEST)?;
    Ok((calls, connection))
}
fn start_runtime(connection: Connection) -> Result<(tokio::runtime::Runtime, Arc<DaemonRuntime>)> {
    let nm = Nm::with_connection_runner_destination_and_telemetry(
        connection,
        crate::command::default_runner(),
        NM_DEST,
        Arc::new(crate::nl80211::UnavailableWirelessTelemetry),
    )?;
    let executor = tokio::runtime::Runtime::new()?;
    let runtime = DaemonRuntime::start(nm, executor.handle().clone())?;
    Ok((executor, runtime))
}
fn until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "owner lifecycle did not converge"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn registered() -> bool {
    REGISTERED.load(Ordering::Acquire)
}
fn unregistered() -> bool {
    !registered()
}
fn name(connection: &Connection) -> String {
    connection.unique_name().unwrap().to_string()
}
fn agent_proxy(caller: &Connection, agent: String) -> Result<Proxy<'static>> {
    Ok(Proxy::new(
        caller,
        agent,
        SECRET_AGENT_OBJECT_PATH,
        "org.freedesktop.NetworkManager.SecretAgent",
    )?)
}
/// Call the exported SecretAgent from `caller` on a thread, since the call
/// may stay pending until the agent side reacts.
fn spawn_agent_call(
    caller: &Connection,
    agent: &Connection,
    call: impl FnOnce(&Proxy<'static>) -> bool + Send + 'static,
) -> (Receiver<bool>, JoinHandle<()>) {
    let (caller, agent) = (caller.clone(), name(agent));
    let (done, result) = channel();
    let worker = std::thread::spawn(move || {
        let proxy = agent_proxy(&caller, agent).unwrap();
        done.send(call(&proxy)).unwrap();
    });
    (result, worker)
}
fn rejected_with<T>(result: &zbus::Result<T>, expected: fn(&zbus::fdo::Error) -> bool) -> bool {
    matches!(result, Err(zbus::Error::FDO(error)) if expected(error))
}
fn portal_success() -> Value {
    json!({"event":"succeeded", "data":{"result":{"portal":true}}})
}
fn assert_fenced(event: &Value) {
    assert_eq!(event["event"], "cancelled");
    assert!(event["data"].get("result").is_none());
}
fn secret_request(nm_owner: &Connection) -> Result<Arc<PendingSecretRequest>> {
    let mut request = PendingSecretRequest::new(PROFILE.try_into()?, WIFI_SECURITY, Vec::new(), 3);
    request.nm_owner = Some(name(nm_owner));
    Ok(Arc::new(request))
}

#[test]
fn terminal_owner_fence_does_not_depend_on_watcher_delivery() -> Result<()> {
    isolated(
        concat!(
            module_path!(),
            "::terminal_owner_fence_does_not_depend_on_watcher_delivery"
        ),
        || {
            let bus = TestBus::new()?;
            let (_, old) = serve(&bus, ACCEPT)?;
            let (executor, runtime) = start_runtime(bus.connect()?)?;
            let (release, wait) = channel();
            let (started, ready) = channel();
            let id = runtime.start_cancellable(
                "fenced",
                TaskKind::Connect,
                None,
                None,
                move |_, _, _| {
                    started.send(()).unwrap();
                    let _ = wait.recv_timeout(Duration::from_secs(10));
                },
            )?;
            ready.recv_timeout(Duration::from_secs(5))?;
            old.release_name(NM_DEST)?;
            let _new = serve(&bus, ACCEPT)?;
            assert_eq!(
                runtime.request_status(&id, None)["cancellation_requested"],
                false
            );
            let event = runtime
                .store_terminal_result(
                    &id,
                    None,
                    crate::protocol::Stream::WifiConnect,
                    portal_success(),
                )
                .unwrap();
            assert_fenced(&event);
            release.send(())?;
            executor.block_on(runtime.shutdown());
            Ok(())
        },
    )
}

struct StaleCleanup {
    id: String,
    release: Sender<()>,
    /// (cancellation observed, stale delete rejected, terminal event)
    completed: Receiver<(bool, bool, Value)>,
}

/// Start a connect task that, once released, deliberately attempts stale
/// profile cleanup and terminal publication even though it was cancelled.
fn start_stale_cleanup(runtime: &Arc<DaemonRuntime>) -> Result<StaleCleanup> {
    let (release, wait) = channel::<()>();
    let (done, completed) = channel();
    let weak = Arc::downgrade(runtime);
    let id = runtime.start_cancellable(
        "owner-test",
        TaskKind::Connect,
        Some("frontend".into()),
        None,
        move |nm, cancelled, id| {
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
            let deleted = nm.delete_connection(&OwnedObjectPath::try_from(PROFILE).unwrap());
            let event = weak
                .upgrade()
                .unwrap()
                .store_terminal_result(
                    id,
                    Some("frontend".into()),
                    crate::protocol::Stream::WifiConnect,
                    portal_success(),
                )
                .unwrap();
            done.send((cancelled.load(Ordering::Acquire), deleted.is_err(), event))
                .unwrap();
        },
    )?;
    Ok(StaleCleanup {
        id,
        release,
        completed,
    })
}

#[test]
fn restart_recovers_registration_and_fences_pending_work_and_secrets() -> Result<()> {
    isolated(
        concat!(
            module_path!(),
            "::restart_recovers_registration_and_fences_pending_work_and_secrets"
        ),
        || {
            let bus = TestBus::new()?;
            let connection = bus.connect()?;
            let (executor, runtime) = start_runtime(connection.clone())?;
            connection.block_on(super::super::export_secret_agent(
                connection.inner(),
                &runtime,
            ))?;
            let watch = executor.spawn(super::watch_network_manager(Arc::clone(&runtime)));

            // Starting without NM is supported and must not register/auto-activate it.
            assert!(runtime.call(ErrorOperation::Status, |_| Ok(())).is_err());
            assert!(unregistered());
            let (old_calls, old) = serve(&bus, ACCEPT)?;
            until(registered);
            assert_eq!(old_calls.capabilities(), 1);
            let stale_cleanup = start_stale_cleanup(&runtime)?;

            // A prompt needs an eligible frontend; without one GetSecrets returns NoSecrets.
            runtime.subscribe(
                "secret-frontend".into(),
                Some(name(&connection)),
                vec![crate::protocol::Stream::WifiSecret],
                zbus::object_server::SignalEmitter::new(connection.inner(), "/test")?
                    .into_owned()
                    .into(),
            )?;
            // Exercise the exported interface with a genuine sender and pending reply.
            let (prompt_failed, prompt) = spawn_agent_call(&old, &connection, |proxy| {
                let settings = ConnectionSettings::from([(
                    WIFI_SECURITY.into(),
                    crate::variant::value_map([("psk-flags", 2u32.into())]).unwrap(),
                )]);
                let profile = OwnedObjectPath::try_from(PROFILE).unwrap();
                let hints = Vec::<String>::new();
                proxy
                    .call::<_, _, ConnectionSettings>(
                        "GetSecrets",
                        &(settings, profile, WIFI_SECURITY, hints, 3_u32),
                    )
                    .is_err()
            });
            until(|| with_pending_registry(|registry| !registry.requests.is_empty()));
            old.release_name(NM_DEST)?;
            until(unregistered);
            assert!(prompt_failed.recv_timeout(Duration::from_secs(5))?);
            prompt.join().unwrap();
            assert!(with_pending_registry(|registry| registry
                .requests
                .is_empty()));
            assert!(runtime.call(ErrorOperation::Status, |_| Ok(())).is_err());

            let (new_calls, new) = serve(&bus, ACCEPT)?;
            until(registered);
            stale_cleanup.release.send(())?;
            let (cancelled, rejected, event) = stale_cleanup
                .completed
                .recv_timeout(Duration::from_secs(5))?;
            assert!(cancelled && rejected);
            assert_fenced(&event);
            assert_eq!(
                runtime.request_status(&stale_cleanup.id, Some("frontend"))["event"]["event"],
                "cancelled"
            );
            assert_eq!((old_calls.deletes(), new_calls.deletes()), (0, 0));
            runtime.call(ErrorOperation::ProfileOperation, |nm| {
                nm.delete_connection(&PROFILE.try_into()?)
            })?;
            assert_eq!(new_calls.deletes(), 1);
            let stale = secret_request(&old)?;
            assert!(super::super::register_pending(&stale, vec!["frontend".into()]).is_err());
            assert!(super::super::ensure_request_owner(&stale).is_err());

            assert_delete_secrets_cancels_profile(&executor, &runtime, &connection, &new)?;

            // An old owner still connected to the bus cannot cancel/save/delete secrets.
            let result = agent_proxy(&old, name(&connection))?.call::<_, _, ()>(
                "DeleteSecrets",
                &(
                    ConnectionSettings::new(),
                    OwnedObjectPath::try_from(PROFILE)?,
                ),
            );
            assert!(rejected_with(&result, |error| matches!(
                error,
                zbus::fdo::Error::AccessDenied(_)
            )));

            new.release_name(NM_DEST)?;
            until(unregistered);
            assert_registration_capability_policy(&bus)?;
            watch.abort();
            let _ = executor.block_on(watch);
            executor.block_on(runtime.shutdown());
            Ok(())
        },
    )
}

/// DeleteSecrets must cancel the entire profile without waiting on a
/// confirmation that could itself await NM's callback completion. Opaque
/// SaveSecrets values must not become false durable acknowledgements.
fn assert_delete_secrets_cancels_profile(
    executor: &tokio::runtime::Runtime,
    runtime: &Arc<DaemonRuntime>,
    agent: &Connection,
    nm_owner: &Connection,
) -> Result<()> {
    let writer = executor.block_on(super::super::persistence::writer_guard_for_test());
    let request = secret_request(nm_owner)?;
    let _inflight = super::super::InflightRegistration::new(&request, &Arc::downgrade(runtime))?;
    let (pending, _) = super::super::register_pending(&request, vec!["frontend".into()])?;
    let save_proxy = agent_proxy(nm_owner, name(agent))?;
    for flags in [0u32, 1u32] {
        let opaque = ConnectionSettings::from([(
            "802-1x".into(),
            std::collections::HashMap::from([
                (
                    "password-raw".into(),
                    crate::variant::owned_value(vec![0xffu8, 0xfe])?,
                ),
                (
                    "password-raw-flags".into(),
                    crate::variant::owned_value(flags)?,
                ),
            ]),
        )]);
        let result = save_proxy.call::<_, _, ()>(
            "SaveSecrets",
            &(opaque, OwnedObjectPath::try_from(PROFILE)?),
        );
        assert!(
            rejected_with(&result, |error| matches!(
                error,
                zbus::fdo::Error::NotSupported(_)
            )),
            "opaque values must not become false durable acknowledgements"
        );
    }
    let (deleted, worker) = spawn_agent_call(nm_owner, agent, |proxy| {
        proxy
            .call::<_, _, ()>(
                "DeleteSecrets",
                &(
                    ConnectionSettings::new(),
                    OwnedObjectPath::try_from(PROFILE).unwrap(),
                ),
            )
            .is_ok()
    });
    assert!(deleted.recv_timeout(Duration::from_secs(2))?);
    assert!(
        pending
            .receiver
            .recv_timeout(Duration::from_secs(2))?
            .cancelled
    );
    assert!(request.cancelled.load(Ordering::Acquire));
    worker.join().unwrap();
    drop(writer);
    Ok(())
}

/// Permission errors must not downgrade capabilities; only UnknownMethod does.
/// A hung registration does not prevent noticing owner loss/replacement.
fn assert_registration_capability_policy(bus: &TestBus) -> Result<()> {
    let (denied_calls, denied) = serve(bus, ACCESS_DENIED)?;
    until(|| denied_calls.capabilities() >= 2);
    assert_eq!(denied_calls.plain(), 0);
    assert!(unregistered());
    denied.release_name(NM_DEST)?;

    let (legacy_calls, legacy) = serve(bus, UNKNOWN_METHOD)?;
    until(registered);
    assert_eq!(legacy_calls.plain(), 1);
    legacy.release_name(NM_DEST)?;
    until(unregistered);

    let (hung_calls, hung) = serve(bus, HANG)?;
    until(|| hung_calls.capabilities() == 1);
    hung.release_name(NM_DEST)?;

    let (recovered_calls, recovered) = serve(bus, ACCEPT)?;
    until(registered);
    assert_eq!(recovered_calls.capabilities(), 1);
    recovered.release_name(NM_DEST)?;
    until(unregistered);
    Ok(())
}
