//! Scripted NetworkManager boundary: real D-Bus, no host networking or subprocesses.
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::sync_dbus::Proxy;
use anyhow::{Context, Result};
use serde_json::Value;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, OwnedVariant};

use super::TestPeer;
use crate::command::{CommandFailure, CommandOutput, CommandRequest, CommandRunner};
use crate::nm::{ConnectionSettings, NM_PATH, Nm, SETTINGS_PATH};
use crate::variant::value_map;

pub(crate) const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/1";
pub(crate) const PROFILE: &str = "/org/freedesktop/NetworkManager/Settings/1";
pub(crate) const ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";
const AP1: &str = "/org/freedesktop/NetworkManager/AccessPoint/1";
const AP2: &str = "/org/freedesktop/NetworkManager/AccessPoint/2";

mod saved_activation;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Connected,
    DhcpFailed,
    NoSecrets,
    AwaitingSecrets,
    CancelBeforeWait,
    CancelOnSuccess,
}

pub(crate) struct State {
    script: VecDeque<Outcome>,
    pub(crate) current: Option<Outcome>,
    pub(crate) on_activate: Option<Arc<dyn Fn(ConnectionSettings) + Send + Sync>>,
    ap: String,
    pub(crate) rsn_flags: u32,
    hotspot: bool,
    vpn: bool,
    pub(crate) settings: ConnectionSettings,
    pub(crate) persist: Option<String>,
    pub(crate) activations: Vec<String>,
    pub(crate) deactivated: Vec<String>,
    pub(crate) deleted: usize,
    pub(crate) added: usize,
    pub(crate) updates: usize,
    pub(crate) secret_probes: usize,
    pub(crate) connectivity_checks: usize,
    pub(crate) cancellation: Arc<AtomicBool>,
}

impl State {
    fn activate(&mut self, specific: &str) -> OwnedObjectPath {
        self.activations.push(specific.to_string());
        self.ap = specific.to_string();
        self.current = Some(
            self.script
                .pop_front()
                .expect("unexpected extra activation"),
        );
        if self.current == Some(Outcome::CancelBeforeWait) {
            self.cancellation.store(true, Ordering::Release);
        }
        if let Some(callback) = self.on_activate.as_ref().map(Arc::clone) {
            let settings = self.settings.clone();
            std::thread::spawn(move || callback(settings));
        }
        path(ACTIVE)
    }

    fn active_state(&self) -> u32 {
        match self.current {
            Some(Outcome::Connected) => 2,
            Some(Outcome::CancelOnSuccess) => {
                self.cancellation.store(true, Ordering::Release);
                2
            }
            Some(Outcome::CancelBeforeWait | Outcome::AwaitingSecrets) => 1,
            _ => 4,
        }
    }
}

pub(crate) struct FakeNm {
    pub(crate) nm: Nm,
    pub(crate) state: Arc<Mutex<State>>,
    pub(crate) peer: TestPeer,
}

impl FakeNm {
    pub(crate) fn new(script: impl IntoIterator<Item = Outcome>, vpn: bool) -> Result<Self> {
        Self::with_peer(TestPeer::new(":1.0", ":1.1"), script, vpn, ":1.0")
    }

    pub(crate) fn on_bus(
        bus: &super::bus::TestBus,
        script: impl IntoIterator<Item = Outcome>,
    ) -> Result<Self> {
        Self::with_peer(TestPeer::on_bus(bus)?, script, false, crate::nm::NM_DEST)
    }

    fn with_peer(
        peer: TestPeer,
        script: impl IntoIterator<Item = Outcome>,
        vpn: bool,
        destination: &str,
    ) -> Result<Self> {
        let settings = if vpn {
            ConnectionSettings::from([(
                "connection".into(),
                value_map([
                    ("id", "Test VPN".into()),
                    ("uuid", "test-vpn".into()),
                    ("type", "vpn".into()),
                ])?,
            )])
        } else {
            ConnectionSettings::new()
        };
        let state = Arc::new(Mutex::new(State {
            script: script.into_iter().collect(),
            current: None,
            on_activate: None,
            ap: AP1.into(),
            rsn_flags: 0,
            hotspot: false,
            vpn,
            settings,
            persist: None,
            activations: Vec::new(),
            deactivated: Vec::new(),
            deleted: 0,
            added: 0,
            updates: 0,
            secret_probes: 0,
            connectivity_checks: 0,
            cancellation: Arc::new(AtomicBool::new(false)),
        }));
        let server = peer.server.object_server();
        server.at(NM_PATH, Manager(state.clone()))?;
        server.at(SETTINGS_PATH, Settings(state.clone()))?;
        server.at(PROFILE, Profile(state.clone()))?;
        server.at(DEVICE, Device(state.clone()))?;
        server.at(DEVICE, Wireless(state.clone()))?;
        server.at(AP1, AccessPoint(5180, "00:11:22:33:44:55", state.clone()))?;
        server.at(AP2, AccessPoint(2412, "00:11:22:33:44:66", state.clone()))?;
        server.at(ACTIVE, Active(state.clone()))?;
        server.at(ACTIVE, Vpn(state.clone()))?;
        let nm = Nm::with_connection_runner_destination_and_telemetry(
            peer.client.clone(),
            Arc::new(FakeCommands),
            destination,
            Arc::new(crate::nl80211::UnavailableWirelessTelemetry),
        )?;
        Ok(Self { nm, state, peer })
    }

    pub(crate) fn cancellation(&self) -> Arc<AtomicBool> {
        self.state.lock().unwrap().cancellation.clone()
    }

    pub(crate) fn terminal_event(
        &self,
        run: impl FnOnce(shelllist_daemon_tokio::EventEmitter<'static>),
    ) -> Result<Value> {
        let proxy = Proxy::new(
            &self.peer.client,
            ":1.0",
            "/test",
            crate::protocol::DBUS_INTERFACE,
        )?;
        let events = proxy.receive_signal("Event")?;
        let emitter = shelllist_daemon_tokio::EventEmitter::from(
            SignalEmitter::new(self.peer.server.inner(), "/test")?.into_owned(),
        );
        run(emitter.clone());
        // Same-connection fence: inspect every event emitted by the worker,
        // rather than accepting its first terminal signal and missing duplicates.
        crate::daemon::emit_event_signal(
            &emitter,
            crate::protocol::Stream::Hotspot,
            serde_json::json!({"event":"test-complete"}),
        )?;
        let mut terminal = None;
        for message in events {
            let (_, json): (String, String) = message.body().deserialize()?;
            let event: Value = serde_json::from_str(&json)?;
            if event["event"] == "test-complete" {
                break;
            }
            if matches!(
                event["event"].as_str(),
                Some("cancelled" | "failed" | "succeeded")
            ) {
                anyhow::ensure!(
                    terminal.replace(event).is_none(),
                    "duplicate terminal events"
                );
            }
        }
        terminal.ok_or_else(|| anyhow::anyhow!("operation emitted no terminal event"))
    }
}

fn path(value: &str) -> OwnedObjectPath {
    value.try_into().unwrap()
}

struct FakeCommands;
impl CommandRunner for FakeCommands {
    fn run(
        &self,
        _: &CommandRequest,
        _: Option<&AtomicBool>,
    ) -> Result<CommandOutput, CommandFailure> {
        Ok(CommandOutput {
            stdout: "IP4.ADDRESS[1]:192.0.2.2/24\n".into(),
            stderr: String::new(),
        })
    }
}

struct Manager(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![path(DEVICE)]
    }
    fn check_connectivity(&self) -> u32 {
        self.0.lock().unwrap().connectivity_checks += 1;
        4
    }
    #[zbus(property)]
    fn connectivity(&self) -> u32 {
        // Internet reachability may still be unknown when the link is ready.
        0
    }
    #[zbus(property)]
    fn wireless_enabled(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn active_connections(&self) -> Vec<OwnedObjectPath> {
        if self.0.lock().unwrap().current.is_some() {
            vec![path(ACTIVE)]
        } else {
            vec![]
        }
    }
    async fn add_and_activate_connection(
        &self,
        mut settings: ConnectionSettings,
        device: OwnedObjectPath,
        specific: OwnedObjectPath,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> (OwnedObjectPath, OwnedObjectPath) {
        assert_eq!(device.as_str(), DEVICE);
        // NM completes partial visible profiles using the selected access point.
        if specific.as_str() != "/" {
            settings
                .entry("802-11-wireless".into())
                .or_default()
                .entry("ssid".into())
                .or_insert_with(|| crate::variant::owned_value(b"Example".to_vec()).unwrap());
        }
        let active = {
            let mut state = self.0.lock().unwrap();
            state.added += 1;
            state.settings = settings;
            state.activate(specific.as_str())
        };
        self.active_connections_changed(&emitter).await.unwrap();
        (path(PROFILE), active)
    }
    async fn add_and_activate_connection2(
        &self,
        settings: ConnectionSettings,
        device: OwnedObjectPath,
        specific: OwnedObjectPath,
        options: HashMap<String, OwnedVariant>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> (
        OwnedObjectPath,
        OwnedObjectPath,
        HashMap<String, OwnedVariant>,
    ) {
        assert_eq!(
            crate::variant::value_string(&options["persist"]).as_deref(),
            Some("volatile")
        );
        {
            let mut state = self.0.lock().unwrap();
            state.persist = crate::variant::value_string(&options["persist"]);
            state.hotspot = settings
                .get("802-11-wireless")
                .and_then(|values| crate::variant::setting::<&str>(values, "mode"))
                == Some("ap");
        }
        let (profile, active) = self
            .add_and_activate_connection(settings, device, specific, emitter)
            .await;
        (profile, active, HashMap::new())
    }
    async fn activate_connection(
        &self,
        profile: OwnedObjectPath,
        _device: OwnedObjectPath,
        specific: OwnedObjectPath,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> OwnedObjectPath {
        assert_eq!(profile.as_str(), PROFILE);
        let active = self.0.lock().unwrap().activate(specific.as_str());
        self.active_connections_changed(&emitter).await.unwrap();
        active
    }
    async fn deactivate_connection(
        &self,
        active: OwnedObjectPath,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) {
        {
            let mut state = self.0.lock().unwrap();
            state.deactivated.push(active.to_string());
            state.current = None;
        }
        self.active_connections_changed(&emitter).await.unwrap();
    }
}

struct Settings(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Settings")]
impl Settings {
    fn list_connections(&self) -> Vec<OwnedObjectPath> {
        if self.0.lock().unwrap().settings.is_empty() {
            vec![]
        } else {
            vec![path(PROFILE)]
        }
    }
}
struct Profile(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Profile {
    fn get_settings(&self) -> ConnectionSettings {
        self.0.lock().unwrap().settings.clone()
    }
    fn update(&self, settings: ConnectionSettings) {
        let mut state = self.0.lock().unwrap();
        state.updates += 1;
        state.settings = settings;
    }
    fn get_secrets(&self, _setting: &str) -> zbus::fdo::Result<ConnectionSettings> {
        self.0.lock().unwrap().secret_probes += 1;
        Err(zbus::fdo::Error::Failed(
            "Agent-owned secrets are not visible through profile GetSecrets".into(),
        ))
    }
    fn delete(&self) {
        let mut state = self.0.lock().unwrap();
        state.deleted += 1;
        state.settings.clear();
    }
}
struct Device(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device")]
impl Device {
    #[zbus(property)]
    fn device_type(&self) -> u32 {
        2
    }
    #[zbus(property)]
    fn interface(&self) -> &str {
        "test-wifi"
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn active_connection(&self) -> OwnedObjectPath {
        if self.0.lock().unwrap().current.is_some() {
            path(ACTIVE)
        } else {
            path("/")
        }
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn available_connections(&self) -> Vec<OwnedObjectPath> {
        Settings(self.0.clone()).list_connections()
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn state(&self) -> u32 {
        if matches!(
            self.0.lock().unwrap().current,
            Some(Outcome::Connected | Outcome::CancelOnSuccess)
        ) {
            100
        } else if self.0.lock().unwrap().current == Some(Outcome::AwaitingSecrets) {
            60 // NM_DEVICE_STATE_NEED_AUTH, not disconnected while prompting.
        } else {
            30
        }
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn state_reason(&self) -> (u32, u32) {
        let reason = match self.0.lock().unwrap().current {
            Some(Outcome::DhcpFailed) => 17,
            Some(Outcome::NoSecrets) => 7,
            _ => 0,
        };
        (self.state(), reason)
    }
}
struct Wireless(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl Wireless {
    fn get_access_points(&self) -> Vec<OwnedObjectPath> {
        vec![path(AP1), path(AP2)]
    }
    #[zbus(property)]
    fn wireless_capabilities(&self) -> u32 {
        0x640
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn mode(&self) -> u32 {
        if self.0.lock().unwrap().hotspot { 3 } else { 2 }
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn active_access_point(&self) -> OwnedObjectPath {
        let state = self.0.lock().unwrap();
        if matches!(
            state.current,
            Some(Outcome::Connected | Outcome::CancelOnSuccess)
        ) {
            path(&state.ap)
        } else {
            path("/")
        }
    }
}
struct AccessPoint(u32, &'static str, Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.AccessPoint")]
impl AccessPoint {
    #[zbus(property)]
    fn flags(&self) -> u32 {
        u32::from(self.2.lock().unwrap().rsn_flags != 0)
    }
    #[zbus(property)]
    fn wpa_flags(&self) -> u32 {
        0
    }
    #[zbus(property)]
    fn rsn_flags(&self) -> u32 {
        self.2.lock().unwrap().rsn_flags
    }
    #[zbus(property)]
    fn ssid(&self) -> Vec<u8> {
        b"Example".to_vec()
    }
    #[zbus(property)]
    fn frequency(&self) -> u32 {
        self.0
    }
    #[zbus(property)]
    fn hw_address(&self) -> &str {
        self.1
    }
}
struct Active(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property)]
    fn id(&self) -> &str {
        "Example"
    }
    #[zbus(property)]
    fn uuid(&self) -> &str {
        "test-vpn"
    }
    #[zbus(property)]
    fn connection(&self) -> OwnedObjectPath {
        path(PROFILE)
    }
    #[zbus(property)]
    fn devices(&self) -> Vec<OwnedObjectPath> {
        vec![path(DEVICE)]
    }
    #[zbus(property)]
    fn vpn(&self) -> bool {
        self.0.lock().unwrap().vpn
    }
    #[zbus(property, name = "Type")]
    fn connection_type(&self) -> &str {
        if self.vpn() { "vpn" } else { "802-11-wireless" }
    }
    #[zbus(property(emits_changed_signal = "false"))]
    fn state(&self) -> u32 {
        self.0.lock().unwrap().active_state()
    }
}
struct Vpn(Arc<Mutex<State>>);
#[zbus::interface(name = "org.freedesktop.NetworkManager.VPN.Connection")]
impl Vpn {
    #[zbus(property(emits_changed_signal = "false"))]
    fn vpn_state(&self) -> u32 {
        if self.0.lock().unwrap().active_state() == 2 {
            5
        } else {
            6
        }
    }
}

#[test]
fn link_completion_and_status_never_wait_for_internet_probe() -> Result<()> {
    isolated(
        concat!(
            module_path!(),
            "::link_completion_and_status_never_wait_for_internet_probe"
        ),
        || {
            use crate::application::{Application, ConnectOutcome, ConnectRequest};
            let fake = FakeNm::new([Outcome::Connected, Outcome::Connected], false)?;
            let request =
                ConnectRequest::single(crate::model::example_connect_target(false), None, None);
            for network in ["Wi-Fi network", "saved network"] {
                fake.state.lock().unwrap().current = None;
                let outcome = Application::new(&fake.nm).connect(&request, None, |_| Ok(()))?;
                let ConnectOutcome::Succeeded(result) = outcome else {
                    panic!("link did not finish")
                };
                assert_eq!(
                    result.message,
                    format!("Connected to {network} Example via D-Bus")
                );
                assert_eq!(result.connectivity.unwrap().code, 0);
                let activated = result.active_connection.expect("proven activation");
                assert_eq!(activated.path, ACTIVE);
                assert_eq!(activated.uuid, "test-vpn");
                assert!(!result.suggest_open_portal);
            }
            assert_eq!(fake.state.lock().unwrap().deleted, 0);
            assert!(fake.nm.wifi_status()?.active);
            let payloads = crate::daemon_status::refresh_payloads(&fake.nm, true, false, false);
            assert_eq!(payloads.connectivity.unwrap()["code"], 0);
            assert_eq!(fake.state.lock().unwrap().connectivity_checks, 0);
            // Preserve the explicit diagnostic probe API.
            assert_eq!(Application::new(&fake.nm).connectivity()?.code, 4);
            assert_eq!(fake.state.lock().unwrap().connectivity_checks, 1);
            Ok(())
        },
    )
}

#[test]
fn candidate_retry_is_bounded_and_authentication_failure_is_not_retried() -> Result<()> {
    isolated(
        concat!(
            module_path!(),
            "::candidate_retry_is_bounded_and_authentication_failure_is_not_retried"
        ),
        || {
            use crate::application::{
                Application, ConnectCandidate, ConnectEvent, ConnectOutcome, ConnectRequest,
            };
            use crate::model::{ConnectFailureReason, NmObjectPath};
            for (script, attempts, reason) in [
                (vec![Outcome::DhcpFailed, Outcome::Connected], 2, None),
                (
                    vec![Outcome::NoSecrets],
                    1,
                    Some(ConnectFailureReason::PasswordUnavailable),
                ),
                (
                    vec![Outcome::DhcpFailed, Outcome::DhcpFailed],
                    2,
                    Some(ConnectFailureReason::DhcpFailed),
                ),
            ] {
                let fake = FakeNm::new(script, false)?;
                let mut target = crate::model::example_connect_target(false);
                target.ap_path = Some(NmObjectPath::parse(AP1.into())?);
                let mut request = ConnectRequest::single(target.clone(), None, None);
                target.ap_path = Some(NmObjectPath::parse(AP2.into())?);
                let alternate = ConnectCandidate {
                    target,
                    band: Some("2.4 GHz".into()),
                    channel: Some(1),
                    strength: Some(70),
                };
                request.alternatives = vec![alternate.clone(), alternate];
                let mut finished = 0;
                let outcome = Application::new(&fake.nm).connect(&request, None, |event| {
                    finished += usize::from(matches!(event, ConnectEvent::Finished { .. }));
                    Ok(())
                })?;
                let result = match outcome {
                    ConnectOutcome::Succeeded(result) => {
                        assert!(reason.is_none());
                        assert!(result.fallback_used);
                        result
                    }
                    ConnectOutcome::Failed { result, .. } => {
                        assert_eq!(result.reason, reason);
                        result
                    }
                    other => panic!("unexpected outcome: {other:?}"),
                };
                assert_eq!(result.attempts.len(), attempts);
                let state = fake.state.lock().unwrap();
                assert_eq!(
                    state.activations,
                    if attempts == 2 {
                        vec![AP1, AP2]
                    } else {
                        vec![AP1]
                    }
                );
                assert_eq!(state.deleted, attempts - usize::from(reason.is_none()));
                assert_eq!(finished, 1);
            }
            Ok(())
        },
    )
}

#[test]
fn activation_failure_and_early_cancellation_roll_back_hotspot_and_vpn() -> Result<()> {
    isolated(
        concat!(
            module_path!(),
            "::activation_failure_and_early_cancellation_roll_back_hotspot_and_vpn"
        ),
        || {
            use crate::error::{ErrorCode, ErrorOperation, ErrorReport};
            use crate::model::VpnSelector;
            use crate::model::{HotspotSecurity, WifiBand};
            use crate::nm::HotspotRequest;
            for outcome in [Outcome::DhcpFailed, Outcome::CancelBeforeWait] {
                for vpn in [false, true] {
                    let fake = FakeNm::new([outcome], vpn)?;
                    let cancellation = fake.cancellation();
                    let error = if vpn {
                        fake.nm
                            .activate_vpn(
                                &VpnSelector {
                                    uuid: Some("test-vpn".into()),
                                    path: None,
                                },
                                Duration::from_secs(1),
                                Some(&cancellation),
                            )
                            .unwrap_err()
                    } else {
                        fake.nm
                            .start_hotspot(
                                &HotspotRequest {
                                    ssid: Some("Test".into()),
                                    passphrase: Some("test password".into()),
                                    security: HotspotSecurity::WpaPsk,
                                    band: WifiBand::Auto,
                                    channel: None,
                                    hidden: false,
                                    device: None,
                                },
                                Some(&cancellation),
                            )
                            .unwrap_err()
                    };
                    assert_eq!(
                        ErrorReport::from_error(&error, ErrorOperation::Unknown).code,
                        if outcome == Outcome::CancelBeforeWait {
                            ErrorCode::Cancelled
                        } else {
                            ErrorCode::ActivationFailed
                        }
                    );
                    let state = fake.state.lock().unwrap();
                    assert_eq!(state.deactivated, [ACTIVE]);
                    assert_eq!(
                        state.deleted,
                        usize::from(!vpn),
                        "saved VPN profiles must survive failure"
                    );
                }
            }
            Ok(())
        },
    )
}

/// Bound hangs and isolate real cache/history writes without unsafe process-global
/// environment changes. Never retry a failing child (which could hide flakiness).
pub(crate) fn isolated(name: &str, run: impl FnOnce() -> Result<()>) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let name = name
        .strip_prefix(concat!(env!("CARGO_CRATE_NAME"), "::"))
        .unwrap_or(name);
    if std::env::var("NM_WORKFLOW_TEST").as_deref() == Ok(name) {
        let runtime = tokio::runtime::Runtime::new()?;
        let _entered = runtime.enter();
        run()?;
        std::fs::write(std::env::var("NM_WORKFLOW_COMPLETED")?, "ok")?;
        return Ok(());
    }
    let directory = std::env::temp_dir().join(format!(
        "nm-workflow-{}-{name}-{}",
        std::process::id(),
        crate::cache::now_ms()
    ));
    std::fs::create_dir(&directory)?;
    let completed = directory.join("completed");
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .process_group(0)
        .args(["--exact", name, "--include-ignored", "--nocapture"])
        .env("NM_WORKFLOW_TEST", name)
        .env("NM_WORKFLOW_COMPLETED", &completed)
        // Keep fixtures runnable on small builders and expose dispatch-startup
        // races that extra worker threads can otherwise conceal.
        .env("TOKIO_WORKER_THREADS", "1")
        .env("XDG_RUNTIME_DIR", &directory)
        .env("XDG_STATE_HOME", &directory)
        // A regression must fail, not fall through to the live desktop keyring.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent/nm-workflow-bus",
        )
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(45);
    let result = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            // This private group is ours and its leader has NOT been reaped.
            // Include private buses/native Qt probes, not just the test parent.
            let pid =
                rustix::process::Pid::from_raw(child.id() as i32).context("workflow child pid")?;
            rustix::process::kill_process_group(pid, rustix::process::Signal::KILL)?;
            child.wait()?;
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let completed = completed.is_file();
    std::fs::remove_dir_all(directory)?;
    let status =
        result.ok_or_else(|| anyhow::anyhow!("workflow child timed out after 45s: {name}"))?;
    anyhow::ensure!(
        status.success(),
        "workflow child exited with {status}: {name}"
    );
    anyhow::ensure!(
        completed,
        "workflow child did not complete the test body: {name}"
    );
    Ok(())
}
