use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use anyhow::Result;
use zbus::OwnedObjectPath;

use crate::cache;
use crate::connect_cancel::check_cancelled;
use crate::connect_error::{connect_failure, connect_failure_from_error};
use crate::deadline::Deadline;
use crate::error::{ErrorOperation, best_effort, ensure_domain};
use crate::generated::{NOT_FOUND_RESCAN_TIMEOUT, POST_CONNECT_STATUS_WAIT};
use crate::model::{
    ConnectEnginePath, ConnectFailureReason, ConnectPhase, ConnectResult, ScanRequestOptions,
    WepKeyType, WifiConnectTarget, WifiStatus,
};
use crate::nm::Nm;

pub(crate) use crate::connect_error::connect_failure_reason;

#[derive(Debug)]
struct ActivationOutcome {
    message: String,
    path: ConnectEnginePath,
}

impl ActivationOutcome {
    fn new(message: impl Into<String>, path: ConnectEnginePath) -> Self {
        Self {
            message: message.into(),
            path,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Connection phases; a successful rescan retries saved/new profiles once.
enum ConnectionState {
    AlreadyActive,
    SavedProfile,
    CreateProfile,
    Rescan,
    Verify(ProfileKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileKind {
    Saved,
    Created,
}

impl ConnectionState {
    fn phase(self) -> ConnectPhase {
        match self {
            Self::AlreadyActive => ConnectPhase::CheckingActive,
            Self::SavedProfile => ConnectPhase::ActivatingSavedProfile,
            Self::CreateProfile => ConnectPhase::CreatingProfile,
            Self::Rescan => ConnectPhase::Rescanning,
            Self::Verify(_) => ConnectPhase::Verifying,
        }
    }
}

enum StateTransition {
    Next(ConnectionState),
    Connected(ActivationOutcome),
}

impl ProfileKind {
    fn failure_subject(self, rescanned: bool) -> &'static str {
        match (self, rescanned) {
            (Self::Saved, false) => "D-Bus saved profile activation failed",
            (Self::Created, false) => "D-Bus add/activate failed",
            (Self::Saved, true) => "D-Bus saved profile activation after rescan failed",
            (Self::Created, true) => "D-Bus add/activate after rescan failed",
        }
    }
}

struct ConnectionMachine<'a> {
    nm: &'a Nm,
    target: &'a WifiConnectTarget,
    password: Option<&'a str>,
    wep_key_type: Option<WepKeyType>,
    cancellation: Option<&'a AtomicBool>,
    progress: &'a mut dyn FnMut(ConnectPhase) -> Result<()>,
    rescanned: bool,
    created_connection: Option<OwnedObjectPath>,
    activation_path: Option<OwnedObjectPath>,
    activation_scope: Option<crate::activation::Guard>,
}

impl<'a> ConnectionMachine<'a> {
    fn new(
        nm: &'a Nm,
        target: &'a WifiConnectTarget,
        password: Option<&'a str>,
        wep_key_type: Option<WepKeyType>,
        cancellation: Option<&'a AtomicBool>,
        progress: &'a mut dyn FnMut(ConnectPhase) -> Result<()>,
    ) -> Self {
        Self {
            nm,
            target,
            password,
            wep_key_type,
            cancellation,
            progress,
            rescanned: false,
            created_connection: None,
            activation_path: None,
            activation_scope: None,
        }
    }

    fn run(mut self, finalize_failure: bool) -> Result<ConnectResult> {
        check_cancelled(self.cancellation)?;
        self.target.validate().map_err(|err| {
            connect_failure_from_error(ConnectFailureReason::ValidationError, err)
        })?;
        self.log_start();
        best_effort("failed to write Wi-Fi cache status", || {
            cache::write_status("connecting", format!("Connecting to {}…", self.target.ssid))
        });
        let started_at = Instant::now();

        match self.run_states() {
            Ok(outcome) => self.finish_success(outcome, started_at),
            Err(err) => {
                // Retire prompts before potentially slow profile cleanup/history.
                self.activation_scope.take();
                self.cleanup_created_connection();
                self.finish_failure(err, started_at, finalize_failure)
            }
        }
    }

    fn run_states(&mut self) -> Result<ActivationOutcome> {
        let mut state = ConnectionState::AlreadyActive;
        loop {
            check_cancelled(self.cancellation)?;
            (self.progress)(state.phase())?;
            match self.step(state)? {
                StateTransition::Next(next) => {
                    tracing::debug!(from = ?state, to = ?next, ssid = %self.target.ssid, "Wi-Fi connection state transition");
                    state = next;
                }
                StateTransition::Connected(outcome) => return Ok(outcome),
            }
        }
    }

    fn step(&mut self, state: ConnectionState) -> Result<StateTransition> {
        match state {
            ConnectionState::AlreadyActive => self.check_already_active(),
            ConnectionState::SavedProfile => self.activate_saved_profile(),
            ConnectionState::CreateProfile => self.create_profile(),
            ConnectionState::Rescan => self.rescan(),
            ConnectionState::Verify(kind) => self.verify(kind),
        }
    }

    fn check_already_active(&self) -> Result<StateTransition> {
        match self.nm.active_target_matches(self.target) {
            Ok(true) if self.password.is_none() && self.target.enterprise.is_none() => {
                tracing::info!(ssid = %self.target.ssid, "target Wi-Fi network is already active; skipping reactivation");
                return Ok(StateTransition::Connected(ActivationOutcome::new(
                    format!("Already connected to {}", self.target.ssid),
                    ConnectEnginePath::AlreadyActive,
                )));
            }
            Ok(true) => {
                tracing::info!(ssid = %self.target.ssid, "target Wi-Fi network is active but supplied credentials must update its profile");
            }
            Ok(false) => {}
            Err(err) => {
                tracing::debug!(ssid = %self.target.ssid, error = %crate::error::err_chain(&err), "could not check active Wi-Fi target before activation");
            }
        }
        Ok(StateTransition::Next(ConnectionState::SavedProfile))
    }

    fn activate_saved_profile(&mut self) -> Result<StateTransition> {
        match self.nm.activate_saved_wifi_connection_for(
            self.target,
            self.password,
            self.wep_key_type,
        ) {
            Ok(Some(activation)) => {
                tracing::info!(ssid = %self.target.ssid, active_path = %activation.active_path, "requested activation of saved Wi-Fi profile over D-Bus");
                self.activation_path = Some(activation.active_path);
                self.activation_scope = Some(activation.scope);
                Ok(StateTransition::Next(ConnectionState::Verify(
                    ProfileKind::Saved,
                )))
            }
            Ok(None) => Ok(StateTransition::Next(ConnectionState::CreateProfile)),
            Err(err) => self.finish_dbus_failure(ProfileKind::Saved, err),
        }
    }

    fn create_profile(&mut self) -> Result<StateTransition> {
        tracing::info!(ssid = %self.target.ssid, "no saved D-Bus profile activation target; trying add-and-activate path");
        match self.nm.add_and_activate_wifi_connection_for(
            self.target,
            self.password,
            self.wep_key_type,
        ) {
            Ok(Some(activation)) => {
                tracing::info!(
                    ssid = %self.target.ssid,
                    connection = %activation.profile_path,
                    active_path = %activation.active_path,
                    "created and requested activation of Wi-Fi profile over D-Bus"
                );
                self.created_connection = Some(activation.profile_path);
                self.activation_path = Some(activation.active_path);
                self.activation_scope = Some(activation.scope);
                Ok(StateTransition::Next(ConnectionState::Verify(
                    ProfileKind::Created,
                )))
            }
            Ok(None) => {
                let target_visible = self.target_visibility();
                if self.should_rescan(target_visible) {
                    Ok(StateTransition::Next(ConnectionState::Rescan))
                } else {
                    Err(self.unavailable_activation_error(target_visible))
                }
            }
            Err(err) => self.finish_dbus_failure(ProfileKind::Created, err),
        }
    }

    fn target_visibility(&self) -> Option<bool> {
        if self.target.hidden {
            return Some(false);
        }
        match self.nm.target_access_point_visible(self.target) {
            Ok(visible) => Some(visible),
            Err(err) => {
                tracing::debug!(ssid = %self.target.ssid, error = %crate::error::err_chain(&err), "could not verify target AP visibility before rescan");
                None
            }
        }
    }

    fn should_rescan(&self, target_visible: Option<bool>) -> bool {
        !self.rescanned && !self.target.hidden && target_visible != Some(true)
    }

    fn rescan(&mut self) -> Result<StateTransition> {
        self.rescanned = true;
        tracing::info!(ssid = %self.target.ssid, bssid = ?self.target.bssid, ifname = ?self.target.ifname, "target AP is not visible; rescanning once before the final D-Bus activation attempt");
        let result = self.nm.scan_with_options(
            ScanRequestOptions {
                timeout: NOT_FOUND_RESCAN_TIMEOUT,
                ifname: self.target.ifname.clone(),
                ssid_bytes: vec![self.target.ssid_bytes().to_vec()],
            },
            self.cancellation,
        );
        result?;
        Ok(StateTransition::Next(ConnectionState::SavedProfile))
    }

    fn finish_dbus_failure(
        &self,
        kind: ProfileKind,
        error: anyhow::Error,
    ) -> Result<StateTransition> {
        tracing::warn!(
            ssid = %self.target.ssid,
            error = %crate::error::err_chain(&error),
            failure = kind.failure_subject(self.rescanned),
            "D-Bus activation path failed"
        );
        // Preserve missing/rejected/cancelled/expired outcomes, including the
        // activation-scoped details; credential failures are terminal upstream.
        Err(error)
    }

    fn unavailable_activation_error(&self, target_visible: Option<bool>) -> anyhow::Error {
        let reason = if !self.target.hidden && target_visible == Some(true) {
            ConnectFailureReason::UnsupportedAuth
        } else {
            ConnectFailureReason::NotFound
        };
        connect_failure(
            reason,
            format!(
                "no supported D-Bus activation path is available for {}",
                self.target.ssid
            ),
        )
    }

    fn verify(&mut self, kind: ProfileKind) -> Result<StateTransition> {
        crate::connect_wait::wait_for_active_target_path(
            self.nm,
            self.target,
            self.activation_path.as_ref(),
            self.cancellation,
            self.activation_scope
                .as_ref()
                .map(|scope| scope.state.as_ref()),
        )?;
        self.activation_scope.take(); // Credential prompts cannot outlive activation.
        let network = match kind {
            ProfileKind::Saved => "saved network",
            ProfileKind::Created => {
                // Release rollback ownership only after verification succeeds.
                self.created_connection = None;
                "Wi-Fi network"
            }
        };
        Ok(StateTransition::Connected(ActivationOutcome::new(
            format!("Connected to {network} {} via D-Bus", self.target.ssid),
            ConnectEnginePath::Dbus,
        )))
    }

    fn cleanup_created_connection(&mut self) {
        let Some(created_connection) = self.created_connection.take() else {
            return;
        };
        tracing::warn!(ssid = %self.target.ssid, connection = %created_connection, "newly-created connection failed to activate; deleting it");
        if let Err(err) = self.nm.delete_connection(&created_connection) {
            tracing::warn!(connection = %created_connection, error = %crate::error::err_chain(&err), "failed to delete failed newly-created connection");
            eprintln!("warning: failed to delete failed connection {created_connection}: {err:#}");
        }
    }

    fn finish_success(
        self,
        outcome: ActivationOutcome,
        started_at: Instant,
    ) -> Result<ConnectResult> {
        tracing::info!(ssid = %self.target.ssid, message = %outcome.message, path = ?outcome.path, "Wi-Fi connection succeeded");
        best_effort("failed to write Wi-Fi cache status", || {
            cache::write_status("connected", &outcome.message)
        });
        best_effort("failed to refresh Wi-Fi cache after connect", || {
            refresh_cached_networks(self.nm)
        });
        check_cancelled(self.cancellation)?;
        let status_started = Instant::now();
        let active_status = cache_active_status(self.nm, self.cancellation);
        let status_elapsed_ms = status_started.elapsed().as_millis();
        let status_available = active_status.is_some();
        let active_path = self
            .activation_path
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| active_status.as_ref()?.active_connection_path.clone());
        let connectivity_from_status = active_status.and_then(|status| status.connectivity);
        let (connectivity, connectivity_source) = match connectivity_from_status {
            Some(connectivity) => (Some(connectivity), "wifi-status"),
            None => (self.nm.connectivity_snapshot().ok(), "passive-snapshot"),
        };
        tracing::info!(
            ssid = %self.target.ssid,
            status_available,
            status_elapsed_ms,
            connectivity_source,
            "collected post-activation Wi-Fi and connectivity status"
        );
        let mut result = ConnectResult::connected(
            self.target.ssid.to_string(),
            outcome.message,
            outcome.path,
            connectivity,
        );
        result.active_connection = active_path
            .and_then(|path| self.nm.active_connection_identity(&path))
            .map(Box::new);
        if let Some(status) = &result.connectivity {
            tracing::info!(
                ssid = %self.target.ssid,
                connectivity_code = status.code,
                connectivity_state = status.state,
                captive_portal = status.captive_portal,
                suggest_open_portal = result.suggest_open_portal,
                "classified connectivity after successful Wi-Fi activation"
            );
        } else {
            tracing::warn!(
                ssid = %self.target.ssid,
                suggest_open_portal = result.suggest_open_portal,
                "successful Wi-Fi activation had no connectivity result"
            );
        }
        record_connect_attempt(self.target, &result, started_at);
        Ok(result)
    }

    fn finish_failure(
        self,
        error: anyhow::Error,
        started_at: Instant,
        publish_failure: bool,
    ) -> Result<ConnectResult> {
        let error = ensure_domain(ErrorOperation::Connect, error);
        if publish_failure {
            publish_final_connect_failure(self.target, &error);
        } else {
            tracing::warn!(ssid = %self.target.ssid, error = %crate::error::err_chain(&error), "Wi-Fi access-point candidate failed");
        }
        let result = failed_result(self.target, &error);
        record_connect_attempt(self.target, &result, started_at);
        Err(error)
    }

    fn log_start(&self) {
        tracing::info!(
            ssid = %self.target.ssid,
            ssid_len = self.target.ssid_bytes().len(),
            ap_path = ?self.target.ap_path,
            bssid = ?self.target.bssid,
            ifname = ?self.target.ifname,
            device_path = ?self.target.device_path,
            hidden = self.target.hidden,
            has_password = self.password.is_some(),
            wep_key_type = ?self.wep_key_type,
            "starting Wi-Fi connection attempt"
        );
    }
}

pub(crate) fn connect_target(
    nm: &Nm,
    target: &WifiConnectTarget,
    password: Option<&str>,
    wep_key_type: Option<WepKeyType>,
    cancellation: Option<&AtomicBool>,
    progress: &mut dyn FnMut(ConnectPhase) -> Result<()>,
    publish_failure: bool,
) -> Result<ConnectResult> {
    ConnectionMachine::new(nm, target, password, wep_key_type, cancellation, progress)
        .run(publish_failure)
}

pub(crate) fn publish_final_connect_failure(target: &WifiConnectTarget, error: &anyhow::Error) {
    tracing::error!(ssid = %target.ssid, error = %crate::error::err_chain(error), "Wi-Fi connection failed");
    best_effort("failed to write Wi-Fi cache status", || {
        cache::write_status(
            "error",
            format!("Connection failed for {}: {error:#}", target.ssid),
        )
    });
}

fn failed_result(target: &WifiConnectTarget, error: &anyhow::Error) -> ConnectResult {
    ConnectResult::failed(
        target.ssid.to_string(),
        connect_failure_reason(error),
        format!("{error:#}"),
    )
}

fn record_connect_attempt(target: &WifiConnectTarget, result: &ConnectResult, started_at: Instant) {
    let record = cache::ConnectAttemptRecord::new(
        target,
        result.status,
        result.reason,
        result.path,
        &result.message,
        started_at.elapsed().as_millis(),
    );
    best_effort("failed to append persistent connect history", || {
        cache::append_connect_attempt(&record)
    });
}

fn cache_active_status(nm: &Nm, cancellation: Option<&AtomicBool>) -> Option<WifiStatus> {
    let status = best_effort("failed to read active Wi-Fi details after connect", || {
        read_active_status_after_connect(nm, cancellation)
    })?;
    best_effort("failed to cache active Wi-Fi details after connect", || {
        cache::cache_connected_network_status(&status)
    });
    Some(status)
}

fn read_active_status_after_connect(
    nm: &Nm,
    cancellation: Option<&AtomicBool>,
) -> Result<WifiStatus> {
    let deadline = Deadline::from_now(POST_CONNECT_STATUS_WAIT)?;
    let mut event_generation = nm.event_generation();
    loop {
        check_cancelled(cancellation)?;
        let status = nm.wifi_status()?;
        if status_has_network_details(&status) || deadline.expired() {
            return Ok(status);
        }
        event_generation = nm.wait_for_event(event_generation, deadline.wait(Duration::MAX));
    }
}

fn status_has_network_details(status: &WifiStatus) -> bool {
    status.ip4.as_ref().is_some_and(|ip4| {
        ip4.address
            .as_deref()
            .is_some_and(|address| !address.is_empty())
    })
}

fn refresh_cached_networks(nm: &Nm) -> Result<()> {
    let networks = nm.list_access_points()?;
    cache::write_snapshot(false, &networks)?;
    cache::write_complete(networks.len())
}
