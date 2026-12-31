//! Replace a Wi-Fi network's DNS servers when none of them reply.
//!
//! Some hotspots hand out resolvers that never answer. NetworkManager then
//! cannot tell that there is a sign-in page and no browser can open one, even
//! though the hotspot lets other resolvers through. The replacement servers are
//! the fallback ones systemd-resolved is already configured with, and they go on
//! the live connection only: the saved profile is never written.
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use anyhow::{Context, Result};
use zbus::OwnedObjectPath;

use super::ip_status::IpFamily;
use super::{
    ConnectionSettings, DEVICE_IFACE, NM_DEVICE_STATE_ACTIVATED, NM_DEVICE_TYPE_WIFI, Nm,
    owned_value,
};
use crate::discovery::{RESOLVED_DESTINATION, RESOLVED_INTERFACE, RESOLVED_PATH};
use crate::dns_probe::Link;
use crate::variant::{setting, setting_string};

/// Long enough for a slow venue: a server that replies at all ends the wait.
const NETWORK_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
const FALLBACK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
const PRESERVE_EXTERNAL_IP: u32 = 1;
const PROBE_NAME: &str = "example.org";

/// Only automatic DNS is replaced. Servers or an opt-out the user chose stand.
fn uses_automatic_dns(settings: &ConnectionSettings) -> bool {
    let chosen = |family: &str| {
        settings.get(family).is_some_and(|ip| {
            setting::<bool>(ip, "ignore-auto-dns") == Some(true)
                || ["dns", "dns-data"].iter().any(|key| {
                    ip.get(*key)
                        .and_then(|value| <&zbus::Array<'_>>::try_from(value).ok())
                        .is_some_and(|servers| !servers.is_empty())
                })
        })
    };
    settings
        .get("ipv4")
        .and_then(|ip| setting_string(ip, "method"))
        .as_deref()
        == Some("auto")
        && !chosen("ipv4")
        && !chosen("ipv6")
}

impl Nm {
    pub(crate) fn wifi_device_paths(&self) -> Result<Vec<String>> {
        Ok(self
            .wifi_devices()?
            .into_iter()
            .map(|device| device.path.to_string())
            .collect())
    }

    /// Returns the server now in use when the network's own ones were replaced.
    pub(crate) fn replace_silent_dns(&self, device_path: &str) -> Result<Option<IpAddr>> {
        let probe = |interface: &str, servers: &[IpAddr], wait| {
            let index = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))
                .context("read interface index")?
                .trim()
                .parse()
                .context("parse interface index")?;
            let link = Link { interface, index };
            self.conn
                .block_on(link.first_reply(servers, &self.probe_name(), wait))
        };
        self.replace_silent_dns_with(device_path, probe)
    }

    fn replace_silent_dns_with(
        &self,
        device_path: &str,
        probe: impl Fn(&str, &[IpAddr], std::time::Duration) -> Result<Option<IpAddr>>,
    ) -> Result<Option<IpAddr>> {
        let path = OwnedObjectPath::try_from(device_path).context("parse device path")?;
        let device = self.proxy_path(&path, DEVICE_IFACE)?;
        if device.get_property::<u32>("DeviceType")? != NM_DEVICE_TYPE_WIFI
            || device.get_property::<u32>("State")? != NM_DEVICE_STATE_ACTIVATED
        {
            return Ok(None);
        }
        let active: OwnedObjectPath = device.get_property("ActiveConnection")?;
        let applied = || -> Result<(ConnectionSettings, u64)> {
            device
                .call("GetAppliedConnection", &(0_u32,))
                .with_context(|| format!("read applied settings for {path}"))
        };
        if !uses_automatic_dns(&applied()?.0) {
            return Ok(None);
        }
        let servers = self.network_dns(&path)?;
        let interface: String = device.get_property("Interface")?;
        // Without any server systemd-resolved already uses its fallback ones.
        if servers.is_empty() {
            return Ok(None);
        }
        let started = Instant::now();
        if let Some(server) = probe(&interface, &servers, NETWORK_WAIT)? {
            tracing::debug!(%interface, %server, elapsed_ms = started.elapsed().as_millis(), "network DNS server replied");
            return Ok(None);
        }
        let Some(fallback) = probe(&interface, &self.resolver_fallback_dns()?, FALLBACK_WAIT)?
        else {
            tracing::info!(%interface, ?servers, elapsed_ms = started.elapsed().as_millis(), "network DNS servers do not reply and neither does a fallback");
            return Ok(None);
        };
        let probe_ms = started.elapsed().as_millis();
        // The probes took seconds. Patch what is applied now, and let NM reject
        // a concurrent change by its version.
        let (mut settings, version) = applied()?;
        let current: OwnedObjectPath = device.get_property("ActiveConnection")?;
        if current != active || version == 0 || !uses_automatic_dns(&settings) {
            tracing::info!(%interface, probe_ms, "connection changed during the DNS probe; leaving its servers alone");
            return Ok(None);
        }
        let ipv4 = settings.entry("ipv4".to_string()).or_default();
        ipv4.remove("dns");
        ipv4.insert(
            "dns-data".to_string(),
            owned_value(vec![fallback.to_string()])?,
        );
        // NetworkManager authorizes this call first, which can stall while the
        // system's name service is waiting for the same dead servers.
        tracing::info!(%interface, ?servers, %fallback, probe_ms, "network DNS servers do not reply; asking NetworkManager to use a fallback");
        let reapply = Instant::now();
        device
            .call::<_, _, ()>("Reapply", &(settings, version, PRESERVE_EXTERNAL_IP))
            .with_context(|| format!("apply fallback DNS on {path}"))?;
        tracing::warn!(%interface, ?servers, %fallback, probe_ms, reapply_ms = reapply.elapsed().as_millis(), "network DNS servers do not reply; using a fallback for this connection");
        Ok(Some(fallback))
    }

    fn network_dns(&self, device: &OwnedObjectPath) -> Result<Vec<IpAddr>> {
        let mut servers = Vec::new();
        for family in [IpFamily::V4, IpFamily::V6] {
            if let Some(status) = self.device_ip_status(device, family)? {
                servers.extend(
                    status
                        .dns
                        .iter()
                        .filter_map(|server| server.parse::<IpAddr>().ok()),
                );
            }
        }
        servers.dedup();
        Ok(servers)
    }

    /// IPv4 only: the server is written to the connection's IPv4 settings.
    fn resolver_fallback_dns(&self) -> Result<Vec<IpAddr>> {
        let resolver = super::uncached_proxy(
            &self.conn,
            RESOLVED_DESTINATION,
            RESOLVED_PATH,
            RESOLVED_INTERFACE,
        )?;
        let servers: Vec<(i32, i32, Vec<u8>)> = resolver
            .get_property("FallbackDNS")
            .context("read systemd-resolved FallbackDNS")?;
        Ok(servers
            .into_iter()
            .filter_map(|(_, _, bytes)| <[u8; 4]>::try_from(bytes).ok())
            .map(|bytes| Ipv4Addr::from(bytes).into())
            .collect())
    }

    /// The name NetworkManager itself looks up to check for internet access.
    fn probe_name(&self) -> String {
        self.root_proxy()
            .get_property::<String>("ConnectivityCheckUri")
            .ok()
            .and_then(|uri| url::Url::parse(&uri).ok()?.domain().map(str::to_string))
            .unwrap_or_else(|| PROBE_NAME.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use zbus::{OwnedObjectPath, OwnedVariant};

    use super::{ConnectionSettings, Nm, owned_value, uses_automatic_dns};
    use crate::test_support::TestPeer;

    const DEVICE: &str = "/device/1";
    const NETWORK: &str = "18.135.144.127";
    const FALLBACK: &str = "1.1.1.1";

    fn path(value: &str) -> OwnedObjectPath {
        value.try_into().unwrap()
    }

    fn ipv4(entries: &[(&str, OwnedVariant)]) -> ConnectionSettings {
        let mut ip = HashMap::from([("method".to_string(), owned_value("auto").unwrap())]);
        ip.extend(
            entries
                .iter()
                .map(|(key, value)| (key.to_string(), value.clone())),
        );
        ConnectionSettings::from([
            ("ipv4".to_string(), ip),
            (
                "connection".to_string(),
                HashMap::from([("id".to_string(), owned_value("Cafe").unwrap())]),
            ),
        ])
    }

    struct State {
        applied: ConnectionSettings,
        active: &'static str,
        reapplied: Vec<ConnectionSettings>,
    }

    struct Device(Arc<Mutex<State>>);
    #[zbus::interface(name = "org.freedesktop.NetworkManager.Device")]
    impl Device {
        #[zbus(property)]
        fn device_type(&self) -> u32 {
            2
        }
        #[zbus(property)]
        fn state(&self) -> u32 {
            100
        }
        #[zbus(property)]
        fn interface(&self) -> &str {
            "wlan0"
        }
        #[zbus(property)]
        fn active_connection(&self) -> OwnedObjectPath {
            path(self.0.lock().unwrap().active)
        }
        #[zbus(property)]
        fn ip4_config(&self) -> OwnedObjectPath {
            path("/ip4/1")
        }
        #[zbus(property)]
        fn ip6_config(&self) -> OwnedObjectPath {
            path("/")
        }
        fn get_applied_connection(&self, flags: u32) -> (ConnectionSettings, u64) {
            assert_eq!(flags, 0);
            (self.0.lock().unwrap().applied.clone(), 7)
        }
        fn reapply(&self, settings: ConnectionSettings, version: u64, flags: u32) {
            assert_eq!((version, flags), (7, 1));
            self.0.lock().unwrap().reapplied.push(settings);
        }
    }

    struct Ip4;
    #[zbus::interface(name = "org.freedesktop.NetworkManager.IP4Config")]
    impl Ip4 {
        #[zbus(property)]
        fn nameserver_data(&self) -> Vec<HashMap<String, OwnedVariant>> {
            vec![HashMap::from([(
                "address".to_string(),
                owned_value(NETWORK).unwrap(),
            )])]
        }
    }

    struct Resolver;
    #[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
    impl Resolver {
        #[zbus(property, name = "FallbackDNS")]
        fn fallback_dns(&self) -> Vec<(i32, i32, Vec<u8>)> {
            vec![(0, 10, vec![0; 16]), (0, 2, vec![1, 1, 1, 1])]
        }
    }

    #[test]
    fn only_silent_automatic_servers_are_replaced_and_only_on_the_live_connection() {
        let peer = TestPeer::new(":1.0", ":1.1");
        let state = Arc::new(Mutex::new(State {
            applied: ipv4(&[]),
            active: "/active/1",
            reapplied: Vec::new(),
        }));
        let server = peer.server.object_server();
        server.at(DEVICE, Device(state.clone())).unwrap();
        server.at("/ip4/1", Ip4).unwrap();
        server.at(super::RESOLVED_PATH, Resolver).unwrap();
        let nm = Nm::with_connection_runner_destination_and_telemetry(
            peer.client.clone(),
            crate::command::default_runner(),
            ":1.0",
            Arc::new(crate::nl80211::UnavailableWirelessTelemetry),
        )
        .unwrap();
        let network: IpAddr = NETWORK.parse().unwrap();
        let fallback: IpAddr = FALLBACK.parse().unwrap();
        // Which servers reply, and what is active once the probes are done.
        let run = |replying: &[IpAddr], active_after: &'static str| {
            let asked = RefCell::new(Vec::new());
            state.lock().unwrap().active = "/active/1";
            let used = nm
                .replace_silent_dns_with(DEVICE, |interface, servers, _| {
                    assert_eq!(interface, "wlan0");
                    asked.borrow_mut().extend_from_slice(servers);
                    state.lock().unwrap().active = active_after;
                    Ok(servers.iter().find(|ip| replying.contains(ip)).copied())
                })
                .unwrap();
            (used, asked.into_inner())
        };

        assert_eq!(
            run(&[network, fallback], "/active/1"),
            (None, vec![network]),
            "a server that replies is kept and nobody else is asked"
        );
        assert_eq!(run(&[], "/active/1").0, None, "no replacement that works");
        assert_eq!(run(&[fallback], "/active/2").0, None, "another connection");
        assert!(state.lock().unwrap().reapplied.is_empty());

        assert_eq!(run(&[fallback], "/active/1").0, Some(fallback));
        let mut expected = ipv4(&[("dns-data", owned_value(vec![FALLBACK]).unwrap())]);
        assert_eq!(
            state.lock().unwrap().reapplied,
            std::slice::from_ref(&expected),
            "one field changes; every other applied setting is kept"
        );

        // Reapplied: the connection now has explicit DNS and is left alone.
        std::mem::swap(&mut state.lock().unwrap().applied, &mut expected);
        assert_eq!(run(&[fallback], "/active/1"), (None, vec![]));
        assert_eq!(state.lock().unwrap().reapplied.len(), 1);
    }

    #[test]
    fn dns_the_user_chose_is_never_automatic() {
        let list = || owned_value(vec!["9.9.9.9"]).unwrap();
        assert!(uses_automatic_dns(&ipv4(&[])));
        assert!(uses_automatic_dns(&ipv4(&[(
            "dns-data",
            owned_value(Vec::<String>::new()).unwrap()
        )])));
        assert!(!uses_automatic_dns(&ipv4(&[("dns-data", list())])));
        assert!(!uses_automatic_dns(&ipv4(&[(
            "dns",
            owned_value(vec![1_u32]).unwrap()
        )])));
        assert!(!uses_automatic_dns(&ipv4(&[(
            "ignore-auto-dns",
            owned_value(true).unwrap()
        )])));
        assert!(!uses_automatic_dns(&ipv4(&[(
            "method",
            owned_value("manual").unwrap()
        )])));
        let mut ipv6 = ipv4(&[]);
        ipv6.insert(
            "ipv6".into(),
            HashMap::from([("dns-data".to_string(), list())]),
        );
        assert!(!uses_automatic_dns(&ipv6));
    }
}
