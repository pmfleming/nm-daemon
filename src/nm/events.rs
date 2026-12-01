use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures::StreamExt;
use zbus::OwnedVariant;
use zbus::message::Type;
use zbus::{MatchRule, MessageStream};

use crate::sync_dbus::Connection;

use crate::generated::NETWORKMANAGER_EVENT_RETRY_DELAY;

use super::{ACTIVE_CONNECTION_IFACE, AP_IFACE, DEVICE_IFACE, WIFI_IFACE, recover_lock};
const VPN_CONNECTION_IFACE: &str = "org.freedesktop.NetworkManager.VPN.Connection";
const STATISTICS_IFACE: &str = "org.freedesktop.NetworkManager.Device.Statistics";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

/// What a NetworkManager signal can change in what the daemon publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetworkChange {
    /// Anything NetworkManager reports may have changed.
    Any,
    /// Only the visible networks and the scan state.
    Networks,
    /// Only this access point's properties. They reach the Wi-Fi status only
    /// while it is the access point the status shows.
    AccessPoint(String),
}

/// Which NetworkManager object reported a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum HealthSubject {
    Device,
    ActiveConnection,
    Vpn,
}

impl HealthSubject {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::ActiveConnection => "connection",
            Self::Vpn => "vpn",
        }
    }
}

/// One NetworkManager state transition, carried with the reason NetworkManager
/// only ever reports on the signal itself.
#[derive(Debug, Clone)]
pub(crate) struct HealthSignal {
    pub(crate) owner: String,
    pub(crate) subject: HealthSubject,
    pub(crate) path: String,
    pub(crate) state: u32,
    pub(crate) previous_state: Option<u32>,
    pub(crate) reason: u32,
    pub(crate) observed_at: Instant,
}

type HealthListener = Arc<dyn Fn(HealthSignal) + Send + Sync>;
pub(crate) type ChangeListener = Arc<dyn Fn(&NetworkChange) + Send + Sync>;

#[derive(Default)]
pub(super) struct NetworkEvents {
    generation: Mutex<u64>,
    changed: Condvar,
    listeners: Mutex<Vec<ChangeListener>>,
    health_listeners: Mutex<Vec<HealthListener>>,
    latest_health: Mutex<HashMap<(HealthSubject, String), HealthSignal>>,
    latest_detailed_health: Mutex<HashMap<(HealthSubject, String), HealthSignal>>,
}

impl NetworkEvents {
    pub(super) fn start(connection: Connection, destination: String) -> Arc<Self> {
        let events = Arc::new(Self::default());
        let monitor_events = Arc::clone(&events);
        // Listeners only update counters and try_send; none of them blocks, so the
        // monitor runs as a task on the runtime that drives the connection.
        let runtime = connection.runtime().clone();
        runtime.spawn(async move {
            monitor_events
                .monitor(connection.inner(), &destination)
                .await
        });
        events
    }

    async fn monitor(&self, connection: &zbus::Connection, destination: &str) {
        loop {
            // The stream also ends once the connection closes; retry like an error.
            if let Err(error) = monitor_signals(connection, destination, self).await {
                tracing::warn!(error = %crate::error::err_chain(&error), "NetworkManager event monitor interrupted; retrying");
            }
            tokio::time::sleep(NETWORKMANAGER_EVENT_RETRY_DELAY).await;
        }
    }

    pub(super) fn generation(&self) -> u64 {
        *recover_lock(&self.generation)
    }

    pub(super) fn wait_for_change(&self, observed: u64, timeout: Duration) -> u64 {
        let generation = recover_lock(&self.generation);
        if *generation != observed {
            return *generation;
        }
        let (generation, _) = self
            .changed
            .wait_timeout(generation, timeout)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *generation
    }

    pub(super) fn subscribe(&self, listener: ChangeListener) {
        recover_lock(&self.listeners).push(listener);
    }

    pub(super) fn subscribe_health(&self, listener: HealthListener) {
        recover_lock(&self.health_listeners).push(listener);
    }

    fn notify_health(&self, signal: HealthSignal) {
        let key = (signal.subject, signal.path.clone());
        recover_lock(&self.latest_health).insert(key.clone(), signal.clone());
        if signal.reason != 0 {
            recover_lock(&self.latest_detailed_health).insert(key, signal.clone());
        }
        for listener in recover_lock(&self.health_listeners).iter() {
            listener(signal.clone());
        }
    }

    pub(super) fn latest_health(&self, subject: HealthSubject, path: &str) -> Option<HealthSignal> {
        recover_lock(&self.latest_health)
            .get(&(subject, path.to_string()))
            .cloned()
    }

    pub(super) fn latest_detailed_health(
        &self,
        subject: HealthSubject,
        path: &str,
    ) -> Option<HealthSignal> {
        recover_lock(&self.latest_detailed_health)
            .get(&(subject, path.to_string()))
            .cloned()
    }

    pub(super) fn clear_health(&self) {
        recover_lock(&self.latest_health).clear();
        recover_lock(&self.latest_detailed_health).clear();
        self.notify();
    }

    pub(super) fn notify(&self) {
        self.notify_change(&NetworkChange::Any);
    }

    fn notify_change(&self, change: &NetworkChange) {
        let mut generation = recover_lock(&self.generation);
        *generation = generation.wrapping_add(1);
        self.changed.notify_all();
        drop(generation);

        for listener in recover_lock(&self.listeners).iter() {
            listener(change);
        }
    }
}

async fn monitor_signals(
    connection: &zbus::Connection,
    destination: &str,
    events: &NetworkEvents,
) -> Result<()> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(destination)
        .build()
        .context("match NetworkManager signal sender")?;
    let mut messages =
        MessageStream::for_match_rule(rule, connection, std::num::NonZeroUsize::new(64))
            .await
            .context("subscribe to NetworkManager signals")?;
    events.notify();
    while let Some(message) = messages.next().await {
        let message = message.context("receive NetworkManager signal")?;
        if let Some(signal) = health_signal(&message) {
            events.notify_health(signal);
        }
        if let Some(change) = classify_signal(&message) {
            events.notify_change(&change);
        }
    }
    Ok(())
}

/// Decide what a NetworkManager signal can change. `None` means nothing the
/// daemon reads or waits for: the device traffic counters NetworkManager
/// re-emits on every statistics tick while a statistics watch is running.
/// Anything not recognised stays `Any`, so an unexpected signal can only cost
/// a refresh, never leave a published view stale.
fn classify_signal(message: &zbus::Message) -> Option<NetworkChange> {
    let header = message.header();
    let (Some(interface), Some(member), Some(path)) =
        (header.interface(), header.member(), header.path())
    else {
        return Some(NetworkChange::Any);
    };
    let body = message.body();
    match (interface.as_str(), member.as_str()) {
        (PROPERTIES_IFACE, "PropertiesChanged") => {
            match body.deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>() {
                Ok((changed_interface, changed, invalidated)) => properties_change(
                    &changed_interface,
                    changed
                        .keys()
                        .map(String::as_str)
                        .chain(invalidated.iter().map(String::as_str)),
                    path.as_str(),
                ),
                Err(_) => Some(NetworkChange::Any),
            }
        }
        // The per-interface signal NetworkManager emitted before it used the
        // standard one; its body is only the changed properties.
        (interface, "PropertiesChanged") => {
            match body.deserialize::<(HashMap<String, OwnedVariant>,)>() {
                Ok((changed,)) => {
                    properties_change(interface, changed.keys().map(String::as_str), path.as_str())
                }
                Err(_) => Some(NetworkChange::Any),
            }
        }
        (WIFI_IFACE, "AccessPointAdded" | "AccessPointRemoved") => Some(NetworkChange::Networks),
        _ => Some(NetworkChange::Any),
    }
}

fn properties_change<'a>(
    interface: &str,
    mut properties: impl Iterator<Item = &'a str>,
    path: &str,
) -> Option<NetworkChange> {
    match interface {
        STATISTICS_IFACE => None,
        AP_IFACE => Some(NetworkChange::AccessPoint(path.to_string())),
        // The scan results and their timestamp; the Wi-Fi status reads neither.
        WIFI_IFACE => {
            let mut any = false;
            let scan_only = properties.all(|property| {
                any = true;
                matches!(property, "AccessPoints" | "LastScan")
            });
            Some(if any && scan_only {
                NetworkChange::Networks
            } else {
                NetworkChange::Any
            })
        }
        _ => Some(NetworkChange::Any),
    }
}

/// Extracts a state transition from the signals that carry NetworkManager's
/// reason code. Every other NetworkManager signal is classified separately;
/// only these carry health detail.
fn health_signal(message: &zbus::Message) -> Option<HealthSignal> {
    let header = message.header();
    let subject = match (header.interface()?.as_str(), header.member()?.as_str()) {
        (DEVICE_IFACE, "StateChanged") => HealthSubject::Device,
        (ACTIVE_CONNECTION_IFACE, "StateChanged") => HealthSubject::ActiveConnection,
        (VPN_CONNECTION_IFACE, "VpnStateChanged") => HealthSubject::Vpn,
        _ => return None,
    };
    let body = message.body();
    let (state, previous_state, reason) = match subject {
        HealthSubject::Device => {
            let (state, previous, reason): (u32, u32, u32) = body.deserialize().ok()?;
            (state, Some(previous), reason)
        }
        _ => {
            let (state, reason): (u32, u32) = body.deserialize().ok()?;
            (state, None, reason)
        }
    };
    Some(HealthSignal {
        owner: header.sender()?.to_string(),
        subject,
        path: header.path()?.to_string(),
        state,
        previous_state,
        reason,
        observed_at: Instant::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::{HealthSubject, NetworkChange};

    #[test]
    fn signals_name_only_what_they_can_change() -> anyhow::Result<()> {
        use std::collections::HashMap;
        use zbus::Variant as Value;

        use super::{
            AP_IFACE, DEVICE_IFACE, PROPERTIES_IFACE, STATISTICS_IFACE, WIFI_IFACE, classify_signal,
        };
        const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/3";
        const AP: &str = "/org/freedesktop/NetworkManager/AccessPoint/7";
        let changed = |path: &str, interface: &str, properties: &[&str]| {
            let values: HashMap<&str, Value<'_>> = properties
                .iter()
                .map(|name| (*name, Value::from(1_u32)))
                .collect();
            zbus::Message::signal(path, PROPERTIES_IFACE, "PropertiesChanged")
                .sender(":1.2")
                .build(&(interface, values, Vec::<&str>::new()))
        };
        let legacy = |path: &str, interface: &str, properties: &[&str]| {
            let values: HashMap<&str, Value<'_>> = properties
                .iter()
                .map(|name| (*name, Value::from(1_u32)))
                .collect();
            zbus::Message::signal(path, interface, "PropertiesChanged")
                .sender(":1.2")
                .build(&(values,))
        };
        let signal = |path: &str, interface: &str, member: &str| {
            zbus::Message::signal(path, interface, member)
                .sender(":1.2")
                .build(&(zbus::ObjectPath::try_from(AP)?,))
        };
        let access_point = Some(NetworkChange::AccessPoint(AP.into()));
        for (message, expected) in [
            // The counters a statistics watch makes NetworkManager emit every tick.
            (
                changed(DEVICE, STATISTICS_IFACE, &["TxBytes", "RxBytes"])?,
                None,
            ),
            (legacy(DEVICE, STATISTICS_IFACE, &["TxBytes"])?, None),
            (
                changed(AP, AP_IFACE, &["Strength", "LastSeen"])?,
                access_point.clone(),
            ),
            (legacy(AP, AP_IFACE, &["Strength"])?, access_point),
            (
                changed(DEVICE, WIFI_IFACE, &["LastScan", "AccessPoints"])?,
                Some(NetworkChange::Networks),
            ),
            (
                changed(DEVICE, WIFI_IFACE, &["LastScan", "ActiveAccessPoint"])?,
                Some(NetworkChange::Any),
            ),
            (
                changed(DEVICE, WIFI_IFACE, &["Bitrate"])?,
                Some(NetworkChange::Any),
            ),
            (changed(DEVICE, WIFI_IFACE, &[])?, Some(NetworkChange::Any)),
            (
                changed(DEVICE, DEVICE_IFACE, &["State"])?,
                Some(NetworkChange::Any),
            ),
            (
                signal(DEVICE, WIFI_IFACE, "AccessPointAdded")?,
                Some(NetworkChange::Networks),
            ),
            (
                signal(DEVICE, WIFI_IFACE, "AccessPointRemoved")?,
                Some(NetworkChange::Networks),
            ),
            (
                zbus::Message::signal(DEVICE, DEVICE_IFACE, "StateChanged")
                    .sender(":1.2")
                    .build(&(100_u32, 30_u32, 0_u32))?,
                Some(NetworkChange::Any),
            ),
            // A body that is not the standard one cannot be trusted to be harmless.
            (
                zbus::Message::signal(DEVICE, PROPERTIES_IFACE, "PropertiesChanged")
                    .sender(":1.2")
                    .build(&"bad body")?,
                Some(NetworkChange::Any),
            ),
        ] {
            assert_eq!(classify_signal(&message), expected, "{message:?}");
        }
        Ok(())
    }

    #[test]
    fn health_signals_require_the_matching_member_body_and_sender() -> anyhow::Result<()> {
        use super::{ACTIVE_CONNECTION_IFACE, DEVICE_IFACE, VPN_CONNECTION_IFACE, health_signal};
        for (interface, member, subject, previous) in [
            (
                DEVICE_IFACE,
                "StateChanged",
                HealthSubject::Device,
                Some(70),
            ),
            (
                ACTIVE_CONNECTION_IFACE,
                "StateChanged",
                HealthSubject::ActiveConnection,
                None,
            ),
            (
                VPN_CONNECTION_IFACE,
                "VpnStateChanged",
                HealthSubject::Vpn,
                None,
            ),
        ] {
            let builder = zbus::Message::signal("/object/1", interface, member).sender(":1.2");
            let message = match previous {
                Some(previous) => builder.build(&(120_u32, previous, 17_u32))?,
                None => builder.build(&(120_u32, 17_u32))?,
            };
            let signal = health_signal(&message).expect("valid state signal");
            assert_eq!((signal.subject, signal.previous_state), (subject, previous));
            assert_eq!((signal.state, signal.reason), (120, 17));
            assert_eq!(
                (signal.owner.as_str(), signal.path.as_str()),
                (":1.2", "/object/1")
            );
            for message in [
                zbus::Message::signal("/object/1", interface, member)
                    .sender(":1.2")
                    .build(&"bad body")?,
                zbus::Message::signal("/object/1", interface, "Other")
                    .sender(":1.2")
                    .build(&(120_u32, 17_u32))?,
                zbus::Message::signal("/object/1", interface, member).build(&(120_u32, 17_u32))?,
            ] {
                assert!(health_signal(&message).is_none());
            }
        }
        Ok(())
    }
}
