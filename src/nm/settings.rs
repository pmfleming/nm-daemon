use std::collections::HashMap;

use anyhow::{Context, Result};
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

use super::{ConnectionSettings, DEVICE_IFACE, Nm, SETTINGS_CONNECTION_IFACE, owned_value};

mod casting;
mod profile_advanced;

#[cfg(test)]
mod profile_listing_tests;
pub(crate) mod profile_secrets;
mod retention;

use crate::error::{DomainError, ErrorCode, ErrorOperation, ErrorSource};
use crate::model::{
    AccessPoint, NetworkEntry, ProfileIpSettings, ProfilePrivacy, SavedWifiConnection,
    SecurityClass, TargetIpAddress, TargetIpRoute, TargetIpSettings, WifiConnectTarget, WifiDevice,
    WifiProfileDetails, WifiProfileSecret, WifiProfileUpdate, WifiSharePayload, display_ssid,
    network_entries_with_profile_matches, security_class,
};
use crate::variant::{
    setting, setting_i32, setting_strings, setting_text, value_dicts,
    value_text as setting_value_string,
};
use profile_advanced::{apply_advanced, check_expected_version, profile_version, read_enterprise};
use profile_secrets::{
    enterprise_secret_needs_agent, profile_secret_spec, profile_secret_values,
    required_secret_needs_agent, setting_secret_string, update_profile_secrets,
};

const NM_SECRET_FLAG_AGENT_OWNED: u32 = 0x1;
const NM_SECRET_FLAG_NOT_SAVED: u32 = 0x2;
const NM_SECRET_FLAG_NOT_REQUIRED: u32 = 0x4;
const WEP_KEYS: [&str; 4] = ["wep-key0", "wep-key1", "wep-key2", "wep-key3"];

use casting::{casting_enabled_from_settings, set_casting_enabled};

type ActivationTarget = (OwnedObjectPath, OwnedObjectPath, OwnedObjectPath);

impl Nm {
    pub(super) fn saved_wifi_activation_target_for(
        &self,
        target: &WifiConnectTarget,
    ) -> Result<Option<ActivationTarget>> {
        if let Some(activation) = self.visible_saved_activation_target(target)? {
            return Ok(Some(activation));
        }
        if target.has_specific_ap() {
            tracing::info!(ssid = %target.ssid, ap_path = ?target.ap_path, bssid = ?target.bssid, "not using generic saved-profile fallback for specific AP target");
            return Ok(None);
        }

        self.generic_saved_activation_target(target)
    }

    fn visible_saved_activation_target(
        &self,
        target: &WifiConnectTarget,
    ) -> Result<Option<ActivationTarget>> {
        if target.hidden {
            return Ok(None);
        }
        let Some((device, ap_path, ap)) = self.visible_access_point_for(target)? else {
            return Ok(None);
        };
        let Some(connection_path) = self.saved_wifi_connection_for_ap_on_device(&ap, &device)?
        else {
            return Ok(None);
        };
        tracing::info!(ssid = %target.ssid, iface = %device.iface, "using saved Wi-Fi profile for selected access point");
        Ok(Some((connection_path, device.path, ap_path)))
    }

    fn generic_saved_activation_target(
        &self,
        target: &WifiConnectTarget,
    ) -> Result<Option<ActivationTarget>> {
        let target_ssid = target.ssid_bytes();
        let Some(connection_path) = self.saved_wifi_connection_for_ssid(target_ssid.as_ref())?
        else {
            return Ok(None);
        };
        let Some(device) = self.wifi_devices_for_target(target)?.into_iter().next() else {
            return Err(DomainError::not_found(
                ErrorOperation::Connect,
                "no matching Wi-Fi device found",
            )
            .into());
        };
        Ok(Some((connection_path, device.path, root_object_path()?)))
    }

    pub(crate) fn delete_connection(&self, path: &OwnedObjectPath) -> Result<()> {
        let connection = self.proxy_path(path, SETTINGS_CONNECTION_IFACE)?;
        tracing::info!(connection = %path, "deleting saved NetworkManager connection");
        connection
            .call::<_, _, ()>("Delete", &())
            .with_context(|| format!("Delete connection {path}"))
    }

    pub(crate) fn delete_connection_by_path(&self, path: &str) -> Result<()> {
        self.delete_connection(&OwnedObjectPath::try_from(path).context("parse connection path")?)
    }

    /// Disconnecting makes NetworkManager remove a volatile profile by itself, so
    /// one that is already gone is the outcome the caller wanted. Confirm that
    /// with a fresh list; every other failure stays a failure.
    pub(crate) fn ensure_connection_deleted(&self, path: &str) -> Result<()> {
        let path = OwnedObjectPath::try_from(path).context("parse connection path")?;
        match self.delete_connection(&path) {
            Err(error) if self.saved_connections()?.contains(&path) => Err(error),
            _ => Ok(()),
        }
    }

    pub(crate) fn set_connection_autoconnect_by_path(
        &self,
        path: &str,
        autoconnect: bool,
    ) -> Result<()> {
        self.mutate_connection_settings(path, "autoconnect", |settings| {
            settings
                .entry("connection".to_string())
                .or_default()
                .insert("autoconnect".to_string(), owned_value(autoconnect)?);
            Ok(())
        })
    }

    pub(crate) fn set_connection_casting_by_path(&self, path: &str, enabled: bool) -> Result<()> {
        self.mutate_connection_settings_with_casting(
            path,
            "Cast discovery",
            Some(enabled),
            |settings| set_casting_enabled(settings, enabled),
        )
    }

    pub(crate) fn set_connection_mac_randomization_by_path(
        &self,
        path: &str,
        randomized: bool,
    ) -> Result<()> {
        self.mutate_connection_settings(path, "MAC randomization", |settings| {
            apply_mac_address_policy(settings, if randomized { "stable" } else { "permanent" })
        })
    }

    pub(crate) fn set_connection_send_hostname_by_path(
        &self,
        path: &str,
        enabled: bool,
    ) -> Result<()> {
        self.mutate_connection_settings(path, "DHCP hostname privacy", |settings| {
            super::ip_settings::set_send_hostname(settings, "ipv4", enabled)?;
            super::ip_settings::set_send_hostname(settings, "ipv6", enabled)
        })
    }

    pub(crate) fn wifi_profile_details_by_path(&self, path: &str) -> Result<WifiProfileDetails> {
        let path = OwnedObjectPath::try_from(path).context("parse connection path")?;
        let settings = self.connection_settings(&path)?;
        wifi_profile_details(&path, &settings)
    }

    pub(crate) fn wifi_profile_secret_by_path(&self, path: &str) -> Result<WifiProfileSecret> {
        let path = OwnedObjectPath::try_from(path).context("parse connection path")?;
        let settings = self.connection_settings(&path)?;
        if saved_wifi_connection_from_settings(&path, &settings).is_none() {
            return Err(DomainError::not_found(
                ErrorOperation::ProfileOperation,
                format!("connection is not a saved Wi-Fi profile: {path}"),
            )
            .into());
        }
        let spec = profile_secret_spec(&settings);
        let secrets = spec
            .setting_name
            .and_then(|setting_name| self.connection_secrets(&path, setting_name).ok());
        let values = profile_secret_values(&settings, secrets.as_ref(), &spec);
        let password = spec
            .primary_secret_key
            .and_then(|key| values.get(key))
            .cloned();
        Ok(WifiProfileSecret {
            path: path.to_string(),
            available: !values.is_empty(),
            kind: spec.kind.to_string(),
            setting_name: spec.setting_name.map(str::to_string),
            secret_keys: spec.secret_keys.iter().map(ToString::to_string).collect(),
            primary_secret_key: spec.primary_secret_key.map(str::to_string),
            values,
            password,
        })
    }

    pub(crate) fn update_wifi_profile_by_path(
        &self,
        path: &str,
        update: &WifiProfileUpdate,
    ) -> Result<()> {
        validate_profile_update(update)?;
        self.mutate_connection_settings_with_casting(
            path,
            "advanced Wi-Fi profile",
            update.advanced.casting_enabled,
            |settings| {
                check_expected_version(settings, update.expected_version.as_deref())?;
                let connection = settings.entry("connection".to_string()).or_default();
                connection.insert("autoconnect".to_string(), owned_value(update.autoconnect)?);
                connection.insert(
                    "metered".to_string(),
                    owned_value(metered_code(&update.metered)?)?,
                );
                settings
                    .entry("802-11-wireless".to_string())
                    .or_default()
                    .insert("hidden".to_string(), owned_value(update.hidden)?);
                apply_mac_address_policy(settings, &update.mac_address_policy)?;
                super::ip_settings::set_send_hostname(settings, "ipv4", update.send_hostname)?;
                super::ip_settings::set_send_hostname(settings, "ipv6", update.send_hostname)?;
                super::ip_settings::replace(settings, "ipv4", &update.ipv4)?;
                super::ip_settings::replace(settings, "ipv6", &update.ipv6)?;
                apply_advanced(settings, &update.advanced)?;
                update_profile_secrets(settings, update)
            },
        )
    }

    fn mutate_connection_settings(
        &self,
        path: &str,
        action: &str,
        mutate: impl FnOnce(&mut ConnectionSettings) -> Result<()>,
    ) -> Result<()> {
        self.mutate_connection_settings_with_casting(path, action, None, mutate)
    }

    fn mutate_connection_settings_with_casting(
        &self,
        path: &str,
        action: &str,
        casting: Option<bool>,
        mutate: impl FnOnce(&mut ConnectionSettings) -> Result<()>,
    ) -> Result<()> {
        let _transaction = self.begin_profile_transaction();
        let path = OwnedObjectPath::try_from(path).context("parse connection path")?;
        let mut edit = self.begin_credential_edit(&path)?;
        if casting.is_some() && saved_wifi_connection_from_settings(&path, &edit.settings).is_none()
        {
            return Err(DomainError::validation(
                ErrorOperation::ProfileOperation,
                "Cast discovery requires a saved Wi-Fi profile",
            )
            .into());
        }
        mutate(&mut edit.settings)?;
        tracing::info!(connection = %path, action, "updating saved NetworkManager connection settings");
        self.commit_credential_edit(edit, false)?;
        if let Some(enabled) = casting {
            self.reapply_casting(&path, enabled).map_err(|error| {
                DomainError::new(
                    ErrorCode::ActivationFailed,
                    ErrorOperation::ProfileOperation,
                    ErrorSource::NetworkManager,
                    format!("Profile saved, but live Cast discovery update failed; retry the toggle or reconnect to apply: {error:#}"),
                ).with_detail("profile_saved", true)
                    .with_detail("live_applied", false)
                    .with_cause(error)
            })?;
        }
        Ok(())
    }

    pub(super) fn saved_wifi_connection_by_path(
        &self,
        path: &OwnedObjectPath,
    ) -> Result<SavedWifiConnection> {
        let settings = self.connection_settings(path)?;
        saved_wifi_connection_from_settings(path, &settings).ok_or_else(|| {
            DomainError::not_found(
                ErrorOperation::ProfileOperation,
                format!("connection is not a saved Wi-Fi profile: {path}"),
            )
            .into()
        })
    }

    pub(crate) fn saved_wifi_connections(&self) -> Result<Vec<SavedWifiConnection>> {
        let mut connections = Vec::new();
        for path in self.saved_connections()? {
            let Some(settings) = self.connection_settings_if_present(&path)? else {
                continue;
            };
            if let Some(mut connection) = saved_wifi_connection_from_settings(&path, &settings) {
                connection.remember = self.connection_remembered(&path).ok();
                connections.push(connection);
            }
        }
        connections.sort_by_key(|connection| connection.id.to_lowercase());
        Ok(connections)
    }

    pub(crate) fn wifi_share_payload_by_path(&self, path: &str) -> Result<WifiSharePayload> {
        let path = OwnedObjectPath::try_from(path).context("parse connection path")?;
        let settings = self.connection_settings(&path)?;
        let Some(profile) = saved_wifi_connection_from_settings(&path, &settings) else {
            return Err(DomainError::not_found(
                ErrorOperation::ProfileOperation,
                format!("connection is not a saved Wi-Fi profile: {path}"),
            )
            .with_detail("path", path.to_string())
            .into());
        };

        let secrets = self
            .connection_secrets(&path, "802-11-wireless-security")
            .ok();

        let mut payload = wifi_share_payload_for_settings(&profile, &settings, secrets.as_ref());
        // Fence a settings change while resolving its credential.
        let version = profile_version(&settings);
        if profile_version(&self.connection_settings(&path)?) != version {
            anyhow::bail!("Wi-Fi profile changed while preparing sharing; request it again");
        }
        payload.version = Some(version);
        Ok(payload)
    }

    pub(crate) fn network_entries_for_access_points(
        &self,
        access_points: Vec<AccessPoint>,
    ) -> Result<Vec<NetworkEntry>> {
        let profile_matches = self.compatible_profile_matches_by_ap_path(&access_points)?;
        Ok(network_entries_with_profile_matches(
            access_points,
            &profile_matches,
        ))
    }

    fn compatible_profile_matches_by_ap_path(
        &self,
        access_points: &[AccessPoint],
    ) -> Result<std::collections::BTreeMap<String, Vec<SavedWifiConnection>>> {
        let profiles_by_path = self.saved_wifi_profile_candidates_by_path()?;
        let mut available_by_device_path = HashMap::new();
        let mut matches = std::collections::BTreeMap::new();
        for access_point in access_points {
            self.add_compatible_profile_matches(
                access_point,
                &profiles_by_path,
                &mut available_by_device_path,
                &mut matches,
            );
        }
        Ok(matches)
    }

    fn saved_wifi_profile_candidates_by_path(
        &self,
    ) -> Result<HashMap<String, SavedWifiProfileCandidate>> {
        let mut candidates = HashMap::new();
        for path in self.saved_connections()? {
            let Some(settings) = self.connection_settings_if_present(&path)? else {
                continue;
            };
            if let Some(mut candidate) =
                saved_wifi_profile_candidate_from_settings(&path, &settings)
            {
                candidate.profile.remember = self.connection_remembered(&path).ok();
                candidates.insert(candidate.profile.path.clone(), candidate);
            }
        }
        Ok(candidates)
    }

    fn add_compatible_profile_matches(
        &self,
        access_point: &AccessPoint,
        profiles_by_path: &HashMap<String, SavedWifiProfileCandidate>,
        available_by_device_path: &mut HashMap<String, Vec<OwnedObjectPath>>,
        matches: &mut std::collections::BTreeMap<String, Vec<SavedWifiConnection>>,
    ) {
        let Some(device) = wifi_device_for_access_point(access_point) else {
            return;
        };
        let Some(available) =
            self.available_connections_cached(access_point, &device, available_by_device_path)
        else {
            return;
        };
        let compatible = available.iter().filter_map(|path| {
            profiles_by_path
                .get(&path.to_string())
                .filter(|candidate| candidate.matcher.matches_access_point(access_point))
                .map(|candidate| candidate.profile.clone())
        });
        let profiles = matches.entry(access_point.path.clone()).or_default();
        profiles.extend(compatible);
        if access_point.active {
            // A network may have several compatible profiles. Retention and
            // other profile controls must target the one actually in use.
            let active = self
                .device_active_profile(&device)
                .ok()
                .and_then(|path| profiles_by_path.get(path.as_str()))
                .filter(|candidate| candidate.matcher.matches_access_point(access_point));
            pin_active_profile(profiles, active.map(|candidate| &candidate.profile));
        }
    }

    fn device_active_profile(&self, device: &WifiDevice) -> Result<OwnedObjectPath> {
        let active: OwnedObjectPath = self
            .proxy_path(&device.path, DEVICE_IFACE)?
            .get_property("ActiveConnection")?;
        Ok(self
            .proxy_path(&active, super::ACTIVE_CONNECTION_IFACE)?
            .get_property("Connection")?)
    }

    fn available_connections_cached<'a>(
        &self,
        access_point: &AccessPoint,
        device: &WifiDevice,
        cache: &'a mut HashMap<String, Vec<OwnedObjectPath>>,
    ) -> Option<&'a [OwnedObjectPath]> {
        if !cache.contains_key(&access_point.device_path) {
            let available = self.available_connections(device).map_err(|err| {
                tracing::warn!(iface = %device.iface, error = %crate::error::err_chain(&err), "could not read AvailableConnections for AP profile compatibility");
            }).ok()?;
            cache.insert(access_point.device_path.clone(), available);
        }
        cache.get(&access_point.device_path).map(Vec::as_slice)
    }

    pub(super) fn saved_wifi_connection_settings_for_ap_on_device(
        &self,
        ap: &AccessPoint,
        device: &WifiDevice,
    ) -> Result<Option<ConnectionSettings>> {
        let Some(path) = self.saved_wifi_connection_for_ap_on_device(ap, device)? else {
            return Ok(None);
        };
        self.connection_settings(&path).map(Some)
    }

    fn saved_wifi_connection_for_ap_on_device(
        &self,
        ap: &AccessPoint,
        device: &WifiDevice,
    ) -> Result<Option<OwnedObjectPath>> {
        for path in self.available_connections(device)? {
            if self.connection_matches_access_point(&path, ap)? {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }

    fn saved_wifi_connection_for_ssid(&self, ssid_bytes: &[u8]) -> Result<Option<OwnedObjectPath>> {
        for path in self.saved_connections()? {
            if self.connection_matches_ssid(&path, ssid_bytes)? {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }

    pub(super) fn connection_matches_ssid(
        &self,
        path: &OwnedObjectPath,
        ssid_bytes: &[u8],
    ) -> Result<bool> {
        self.connection_settings_match(path, |settings| {
            settings_match_wifi_ssid(settings, ssid_bytes)
        })
    }

    fn connection_matches_access_point(
        &self,
        path: &OwnedObjectPath,
        ap: &AccessPoint,
    ) -> Result<bool> {
        self.connection_settings_match(path, |settings| settings_match_access_point(settings, ap))
    }

    fn connection_settings_match(
        &self,
        path: &OwnedObjectPath,
        matches: impl FnOnce(&ConnectionSettings) -> bool,
    ) -> Result<bool> {
        Ok(matches(&self.connection_settings(path)?))
    }

    fn saved_connections(&self) -> Result<Vec<OwnedObjectPath>> {
        let settings = self.settings_proxy();
        settings
            .call("ListConnections", &())
            .context("ListConnections")
    }

    pub(super) fn connection_settings(&self, path: &OwnedObjectPath) -> Result<ConnectionSettings> {
        let connection = self.proxy_path(path, SETTINGS_CONNECTION_IFACE)?;
        connection
            .call("GetSettings", &())
            .with_context(|| format!("GetSettings for {path}"))
    }

    /// Enumeration is not atomic: NM can now remove volatile initrd profiles
    /// automatically after takeover. Confirm disappearance with a fresh list;
    /// never hide authorization/transport errors for profiles that still exist.
    pub(super) fn connection_settings_if_present(
        &self,
        path: &OwnedObjectPath,
    ) -> Result<Option<ConnectionSettings>> {
        match self.connection_settings(path) {
            Ok(settings) => Ok(Some(settings)),
            Err(error) => {
                if self.saved_connections()?.contains(path) {
                    Err(error)
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn connection_secrets(
        &self,
        path: &OwnedObjectPath,
        setting_name: &str,
    ) -> Result<ConnectionSettings> {
        let connection = self.proxy_path(path, SETTINGS_CONNECTION_IFACE)?;
        connection
            .call_with_timeout(
                "GetSecrets",
                &(setting_name,),
                crate::sync_dbus::SECRETS_METHOD_TIMEOUT,
            )
            .with_context(|| format!("GetSecrets {setting_name} for {path}"))
    }

    fn available_connections(&self, device: &WifiDevice) -> Result<Vec<OwnedObjectPath>> {
        let device_proxy = self.proxy_path(&device.path, DEVICE_IFACE)?;
        device_proxy
            .get_property("AvailableConnections")
            .with_context(|| format!("read AvailableConnections for {}", device.iface))
    }
}

/// Decode a settings snapshot independently of transport, retaining NM's
/// distinction between missing/default properties and explicit empty values.
fn wifi_profile_details(
    path: &OwnedObjectPath,
    settings: &ConnectionSettings,
) -> Result<WifiProfileDetails> {
    let profile = saved_wifi_connection_from_settings(path, settings).ok_or_else(|| {
        DomainError::not_found(
            ErrorOperation::ProfileOperation,
            format!("connection is not a saved Wi-Fi profile: {path}"),
        )
    })?;
    let empty = HashMap::new();
    let connection = settings.get("connection").unwrap_or(&empty);
    let wireless = settings.get("802-11-wireless").unwrap_or(&empty);
    let text = |key| setting_text(wireless, key).filter(|value| !value.is_empty());
    let positive = |key| setting::<u32>(wireless, key).filter(|value| *value > 0);
    Ok(WifiProfileDetails {
        path: profile.path,
        id: profile.id,
        uuid: setting_text(connection, "uuid").unwrap_or_default(),
        ssid: profile.ssid,
        version: profile_version(settings),
        autoconnect: profile.autoconnect,
        autoconnect_priority: setting_i32(connection, "autoconnect-priority").unwrap_or(0),
        metered: metered_from_settings(connection),
        hidden: setting(wireless, "hidden").unwrap_or(false),
        mac_address_policy: profile.privacy.mac_address_policy,
        // A literal address and keyword policy occupy the same NM property.
        cloned_mac_address: setting_text(wireless, "assigned-mac-address").filter(|value| {
            !matches!(
                value.as_str(),
                "default" | "stable" | "random" | "permanent"
            )
        }),
        mac_address: text("mac-address"),
        bssid: text("bssid"),
        mtu: positive("mtu"),
        mode: text("mode").unwrap_or_else(|| "infrastructure".to_string()),
        band: text("band")
            .map(|band| crate::model::WifiBand::from_nm_value(&band))
            .unwrap_or(crate::model::WifiBand::Auto),
        channel: positive("channel"),
        send_hostname: profile.privacy.send_hostname,
        casting_enabled: profile.casting_enabled,
        permissions: setting_strings(connection, "permissions"),
        firewall_zone: setting_text(connection, "zone").filter(|value| !value.is_empty()),
        secondaries: setting_strings(connection, "secondaries"),
        security_type: security_type_from_settings(settings),
        enterprise: read_enterprise(settings),
        ipv4: profile_ip_settings(settings, "ipv4"),
        ipv6: profile_ip_settings(settings, "ipv6"),
    })
}

struct SavedWifiProfileCandidate {
    profile: SavedWifiConnection,
    matcher: WifiProfileMatch,
}

/// One interpretation of saved SSID/BSSID/band/channel restrictions for both
/// inventory enrichment and activation selection.
struct WifiProfileMatch {
    ssid_bytes: Vec<u8>,
    bssid_bytes: Option<Vec<u8>>,
    band: Option<String>,
    channel: u32,
}

impl WifiProfileMatch {
    fn from_settings(settings: &ConnectionSettings) -> Option<Self> {
        let wireless = wifi_settings_section(settings)?;
        Some(Self {
            ssid_bytes: wireless.get("ssid").and_then(setting_bytes)?,
            bssid_bytes: wireless.get("bssid").and_then(setting_bytes),
            band: setting_text(wireless, "band").filter(|band| !band.is_empty()),
            channel: wireless.get("channel").and_then(setting_u32).unwrap_or(0),
        })
    }

    fn matches_access_point(&self, ap: &AccessPoint) -> bool {
        ssid_bytes_match(&self.ssid_bytes, ap.ssid_bytes().as_ref())
            && self
                .bssid_bytes
                .as_deref()
                .is_none_or(|saved_bssid| bssid_bytes_match(saved_bssid, &ap.bssid))
            && ap_matches_band_channel(ap, self.band.as_deref(), self.channel)
    }
}

fn saved_wifi_profile_candidate_from_settings(
    path: &OwnedObjectPath,
    settings: &ConnectionSettings,
) -> Option<SavedWifiProfileCandidate> {
    Some(SavedWifiProfileCandidate {
        profile: saved_wifi_connection_from_settings(path, settings)?,
        matcher: WifiProfileMatch::from_settings(settings)?,
    })
}

fn saved_wifi_connection_from_settings(
    path: &OwnedObjectPath,
    settings: &ConnectionSettings,
) -> Option<SavedWifiConnection> {
    let connection = settings.get("connection")?;
    let wireless = settings.get("802-11-wireless")?;
    if connection
        .get("type")
        .and_then(|value| setting_value_string(value))
        .is_some_and(|connection_type| connection_type != "802-11-wireless")
    {
        return None;
    }
    let id = setting_text(connection, "id").unwrap_or_else(|| path.to_string());
    let ssid_bytes = wireless
        .get("ssid")
        .and_then(setting_bytes)
        .unwrap_or_default();
    let ssid = display_ssid(&ssid_bytes);
    let autoconnect = connection
        .get("autoconnect")
        .and_then(setting_bool)
        .unwrap_or(true);
    let privacy = privacy_from_settings(settings);
    Some(SavedWifiConnection {
        path: path.to_string(),
        id,
        ssid,
        ssid_bytes,
        remember: None,
        autoconnect,
        casting_enabled: casting_enabled_from_settings(settings),
        privacy,
    })
}

fn wifi_share_payload_for_settings(
    profile: &SavedWifiConnection,
    settings: &ConnectionSettings,
    secrets: Option<&ConnectionSettings>,
) -> WifiSharePayload {
    let hidden = hidden_from_settings(settings);
    let security = settings.get("802-11-wireless-security");
    let key_mgmt = security
        .and_then(|section| setting_text(section, "key-mgmt"))
        .unwrap_or_default();
    if security.is_none() || (key_mgmt.is_empty() && !has_wep_settings(settings, secrets)) {
        return WifiSharePayload::shareable(profile, "nopass", None, hidden);
    }

    share_payload_for_key_mgmt(profile, settings, secrets, hidden, security, &key_mgmt)
}

fn share_payload_for_key_mgmt(
    profile: &SavedWifiConnection,
    settings: &ConnectionSettings,
    secrets: Option<&ConnectionSettings>,
    hidden: bool,
    security: Option<&HashMap<String, OwnedVariant>>,
    key_mgmt: &str,
) -> WifiSharePayload {
    match key_mgmt {
        "wpa-psk" | "sae" => secret_payload(profile, "WPA", "psk", settings, secrets, hidden),
        "none" | "" if has_wep_settings(settings, secrets) => secret_payload(
            profile,
            "WEP",
            wep_secret_key(security),
            settings,
            secrets,
            hidden,
        ),
        "none" | "" => WifiSharePayload::shareable(profile, "nopass", None, hidden),
        "owe" => WifiSharePayload::shareable(profile, "nopass", None, hidden),
        value if value.contains("eap") => {
            unshareable_payload(profile, "enterprise Wi-Fi QR sharing is not supported")
        }
        value => unshareable_payload(
            profile,
            &format!("unsupported Wi-Fi security type: {value}"),
        ),
    }
}

fn hidden_from_settings(settings: &ConnectionSettings) -> bool {
    settings
        .get("802-11-wireless")
        .and_then(|wireless| wireless.get("hidden"))
        .and_then(setting_bool)
        .unwrap_or(false)
}

fn has_wep_settings(settings: &ConnectionSettings, secrets: Option<&ConnectionSettings>) -> bool {
    (0..=3).any(|index| {
        let key = format!("wep-key{index}");
        secret_string(settings, secrets, &key).is_some()
            || section_has_key(
                settings,
                "802-11-wireless-security",
                &format!("{key}-flags"),
            )
    }) || section_has_key(settings, "802-11-wireless-security", "wep-key-flags")
        || section_has_key(settings, "802-11-wireless-security", "wep-key-type")
        || section_has_key(settings, "802-11-wireless-security", "wep-tx-keyidx")
        || section_has_key(settings, "802-11-wireless-security", "auth-alg")
        || settings
            .get("802-11-wireless-security")
            .and_then(|s| setting::<&str>(s, "key-mgmt"))
            == Some("none")
}

fn secret_payload(
    profile: &SavedWifiConnection,
    auth_type: &str,
    secret_key: &str,
    settings: &ConnectionSettings,
    secrets: Option<&ConnectionSettings>,
    hidden: bool,
) -> WifiSharePayload {
    let Some(password) = secret_string(settings, secrets, secret_key) else {
        return unshareable_payload(
            profile,
            &format!("saved {auth_type} password is not readable from NetworkManager"),
        );
    };
    WifiSharePayload::shareable(profile, auth_type, Some(&password), hidden)
}

fn unshareable_payload(profile: &SavedWifiConnection, reason: &str) -> WifiSharePayload {
    WifiSharePayload {
        status: "unavailable",
        shareable: false,
        reason: Some(reason.to_string()),
        path: profile.path.clone(),
        id: profile.id.clone(),
        ssid: profile.ssid.clone(),
        auth_type: None,
        qr_payload: None,
        qr_svg: None,
        password: None,
        version: None,
    }
}

fn secret_string(
    settings: &ConnectionSettings,
    secrets: Option<&ConnectionSettings>,
    key: &str,
) -> Option<String> {
    setting_secret_string(settings, secrets, "802-11-wireless-security", key)
}

pub(super) fn wifi_settings_need_secret_agent(
    settings: &ConnectionSettings,
    secrets: Option<&ConnectionSettings>,
    ap: Option<&AccessPoint>,
) -> bool {
    let Some(security) = settings.get("802-11-wireless-security") else {
        return false;
    };
    match wifi_secret_kind(security, ap) {
        WifiSecretKind::None => false,
        WifiSecretKind::Personal => required_secret_needs_agent(
            settings,
            secrets,
            "802-11-wireless-security",
            "psk",
            "psk-flags",
        ),
        WifiSecretKind::Leap => required_secret_needs_agent(
            settings,
            secrets,
            "802-11-wireless-security",
            "leap-password",
            "leap-password-flags",
        ),
        WifiSecretKind::Wep => wep_secret_needs_agent(settings, secrets, security),
        WifiSecretKind::Enterprise => enterprise_secret_needs_agent(settings, secrets),
    }
}

#[derive(Clone, Copy)]
pub(super) enum WifiSecretKind {
    None,
    Personal,
    Leap,
    Wep,
    Enterprise,
}

pub(super) fn wifi_secret_kind(
    security: &HashMap<String, OwnedVariant>,
    ap: Option<&AccessPoint>,
) -> WifiSecretKind {
    let key_mgmt = setting_text(security, "key-mgmt").unwrap_or_default();
    match key_mgmt.as_str() {
        "owe" => WifiSecretKind::None,
        "wpa-psk" | "sae" => WifiSecretKind::Personal,
        "ieee8021x" if setting_text(security, "auth-alg").is_some_and(|auth| auth == "leap") => {
            WifiSecretKind::Leap
        }
        key_mgmt if key_mgmt.contains("eap") => WifiSecretKind::Enterprise,
        "none" | "" => WifiSecretKind::Wep,
        _ => access_point_secret_kind(ap),
    }
}

fn access_point_secret_kind(ap: Option<&AccessPoint>) -> WifiSecretKind {
    match ap.map(|ap| security_class(ap.flags, ap.wpa_flags, ap.rsn_flags)) {
        Some(SecurityClass::Personal) => WifiSecretKind::Personal,
        Some(SecurityClass::Legacy) => WifiSecretKind::Wep,
        Some(SecurityClass::Enterprise) => WifiSecretKind::Enterprise,
        _ => WifiSecretKind::None,
    }
}

fn wep_secret_key(security: Option<&HashMap<String, OwnedVariant>>) -> &'static str {
    let index = security
        .and_then(|section| setting::<u32>(section, "wep-tx-keyidx"))
        .unwrap_or(0)
        .min(3);
    WEP_KEYS[index as usize]
}

fn wep_secret_needs_agent(
    settings: &ConnectionSettings,
    secrets: Option<&ConnectionSettings>,
    security: &HashMap<String, OwnedVariant>,
) -> bool {
    let key = wep_secret_key(Some(security));
    required_secret_needs_agent(
        settings,
        secrets,
        "802-11-wireless-security",
        key,
        &format!("{key}-flags"),
    )
}

fn wifi_device_for_access_point(access_point: &AccessPoint) -> Option<WifiDevice> {
    let device_path = OwnedObjectPath::try_from(access_point.device_path.as_str()).map_err(|_| {
        tracing::warn!(device_path = %access_point.device_path, ap_path = %access_point.path, "skipping AP profile compatibility check with invalid device path");
    }).ok()?;
    Some(WifiDevice {
        path: device_path,
        iface: access_point.device_iface.clone(),
    })
}

fn section_has_key(settings: &ConnectionSettings, section: &str, key: &str) -> bool {
    settings
        .get(section)
        .is_some_and(|settings| settings.contains_key(key))
}

fn metered_from_settings(connection: &HashMap<String, OwnedVariant>) -> String {
    match connection.get("metered").and_then(setting_u32).unwrap_or(0) {
        1 | 3 => "yes",
        2 | 4 => "no",
        _ => "auto",
    }
    .to_string()
}

fn metered_code(value: &str) -> Result<u32> {
    match value {
        "" | "auto" | "unknown" => Ok(0),
        "yes" | "on" | "true" => Ok(1),
        "no" | "off" | "false" => Ok(2),
        _ => Err(DomainError::validation(
            ErrorOperation::ProfileOperation,
            "metered must be auto, yes, or no",
        )
        .with_detail("field", "metered")
        .with_detail("value", value)
        .into()),
    }
}

fn security_type_from_settings(settings: &ConnectionSettings) -> String {
    let Some(security) = settings.get("802-11-wireless-security") else {
        return "Open".to_string();
    };
    match setting_text(security, "key-mgmt")
        .unwrap_or_default()
        .as_str()
    {
        "wpa-psk" => "WPA/WPA2 Personal",
        "sae" => "WPA3 Personal",
        "owe" => "Enhanced Open (OWE)",
        "none" | "" if has_wep_settings(settings, None) => "WEP",
        value if value.contains("eap") => "WPA Enterprise",
        value if !value.is_empty() => value,
        _ => "Open",
    }
    .to_string()
}

fn profile_ip_settings(settings: &ConnectionSettings, section: &str) -> ProfileIpSettings {
    let empty = HashMap::new();
    let values = settings.get(section).unwrap_or(&empty);
    let text = |key| setting_text(values, key).filter(|value| !value.is_empty());
    let family_i32 = |family, key| {
        (section == family)
            .then(|| setting_i32(values, key))
            .flatten()
    };
    ProfileIpSettings {
        method: setting_text(values, "method").unwrap_or_else(|| "auto".to_string()),
        addresses: values
            .get("address-data")
            .and_then(setting_address_data)
            .unwrap_or_default(),
        gateway: text("gateway"),
        dns: setting_strings(values, "dns-data"),
        routes: values
            .get("route-data")
            .and_then(setting_route_data)
            .unwrap_or_default(),
        ignore_auto_dns: setting(values, "ignore-auto-dns").unwrap_or(false),
        dns_search: setting_strings(values, "dns-search"),
        route_metric: values.get("route-metric").and_then(setting_i64),
        ignore_auto_routes: setting(values, "ignore-auto-routes").unwrap_or(false),
        never_default: setting(values, "never-default").unwrap_or(false),
        may_fail: setting(values, "may-fail").unwrap_or(true),
        dhcp_hostname: text("dhcp-hostname"),
        dhcp_client_id: (section == "ipv4")
            .then(|| text("dhcp-client-id"))
            .flatten(),
        dad_timeout: family_i32("ipv4", "dad-timeout"),
        ip6_privacy: family_i32("ipv6", "ip6-privacy"),
    }
}

fn setting_address_data(value: &OwnedVariant) -> Option<Vec<TargetIpAddress>> {
    Some(
        value_dicts(value)?
            .into_iter()
            .filter_map(|entry| {
                Some(TargetIpAddress {
                    address: setting_value_string(entry.get::<_, &Variant>(&"address").ok()??)?,
                    prefix: entry.get(&"prefix").ok()??,
                })
            })
            .collect(),
    )
}

fn setting_route_data(value: &OwnedVariant) -> Option<Vec<TargetIpRoute>> {
    Some(
        value_dicts(value)?
            .into_iter()
            .filter_map(|entry| {
                Some(TargetIpRoute {
                    dest: setting_value_string(entry.get::<_, &Variant>(&"dest").ok()??)?,
                    prefix: entry.get(&"prefix").ok()??,
                    next_hop: entry
                        .get::<_, &Variant>(&"next-hop")
                        .ok()
                        .flatten()
                        .and_then(setting_value_string)
                        .filter(|value| !value.is_empty()),
                    metric: entry.get(&"metric").ok().flatten(),
                    table: entry.get(&"table").ok().flatten(),
                })
            })
            .collect(),
    )
}

fn setting_string_list(value: &OwnedVariant) -> Option<Vec<String>> {
    crate::variant::value_list(value)
}

pub(super) fn setting_i64(value: &OwnedVariant) -> Option<i64> {
    i64::try_from(value)
        .ok()
        .or_else(|| setting_u32(value).map(i64::from))
}

fn validate_profile_update(update: &WifiProfileUpdate) -> Result<()> {
    if !matches!(
        update.mac_address_policy.as_str(),
        "default" | "stable" | "random" | "permanent"
    ) {
        return Err(DomainError::validation(
            ErrorOperation::ProfileOperation,
            "MAC address policy must be default, stable, random, or permanent",
        )
        .with_detail("field", "mac_address_policy")
        .into());
    }
    metered_code(&update.metered)?;
    validate_ip_settings("ipv4", &update.ipv4, false)?;
    validate_ip_settings("ipv6", &update.ipv6, true)
}

fn validate_ip_settings(section: &str, settings: &TargetIpSettings, ipv6: bool) -> Result<()> {
    validate_ip_method(section, settings)?;
    settings
        .addresses
        .iter()
        .try_for_each(|address| validate_ip_address(section, address, ipv6))?;
    settings
        .gateway
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|gateway| validate_ip_value(section, "gateway", gateway, ipv6))
        .transpose()?;
    settings
        .dns
        .iter()
        .try_for_each(|dns| validate_ip_value(section, "dns", dns, ipv6))
}

fn validate_ip_method(section: &str, settings: &TargetIpSettings) -> Result<()> {
    let method = settings.method.as_deref().unwrap_or("auto");
    if !matches!(method, "auto" | "manual" | "disabled") {
        return Err(DomainError::validation(
            ErrorOperation::ProfileOperation,
            format!("{section} method must be auto, manual, or disabled"),
        )
        .with_detail("field", format!("{section}.method"))
        .into());
    }
    if method == "manual" && settings.addresses.is_empty() {
        return Err(DomainError::validation(
            ErrorOperation::ProfileOperation,
            format!("{section} manual configuration requires an address"),
        )
        .with_detail("field", format!("{section}.addresses"))
        .into());
    }
    Ok(())
}

fn validate_ip_address(section: &str, address: &TargetIpAddress, ipv6: bool) -> Result<()> {
    validate_ip_value(section, "address", &address.address, ipv6)?;
    let max_prefix = if ipv6 { 128 } else { 32 };
    if address.prefix > max_prefix {
        return Err(DomainError::validation(
            ErrorOperation::ProfileOperation,
            format!("{section} prefix must be between 0 and {max_prefix}"),
        )
        .with_detail("field", format!("{section}.prefix"))
        .into());
    }
    Ok(())
}

fn validate_ip_value(section: &str, field: &str, value: &str, ipv6: bool) -> Result<()> {
    let parsed: std::net::IpAddr = value.parse().map_err(|error| {
        DomainError::validation(
            ErrorOperation::ProfileOperation,
            format!("invalid {section} {field}: {value}"),
        )
        .with_detail("field", format!("{section}.{field}"))
        .with_cause(anyhow::Error::new(error))
    })?;
    if parsed.is_ipv6() != ipv6 {
        return Err(DomainError::validation(
            ErrorOperation::ProfileOperation,
            format!("{section} {field} has the wrong address family"),
        )
        .with_detail("field", format!("{section}.{field}"))
        .into());
    }
    Ok(())
}

fn apply_mac_address_policy(settings: &mut ConnectionSettings, policy: &str) -> Result<()> {
    let wireless = settings.entry("802-11-wireless".to_string()).or_default();
    // NetworkManager represents its system default by omitting the property. The literal
    // string "default" is not a valid assigned-mac-address value.
    wireless.remove("assigned-mac-address");
    wireless.remove("cloned-mac-address");
    wireless.remove("mac-address-randomization");
    if policy != "default" {
        wireless.insert(
            "assigned-mac-address".to_string(),
            owned_value(policy.to_string())?,
        );
    }
    Ok(())
}

fn privacy_from_settings(settings: &ConnectionSettings) -> ProfilePrivacy {
    let mac_address_policy = settings
        .get("802-11-wireless")
        .and_then(|wireless| {
            setting_text(wireless, "assigned-mac-address")
                .or_else(|| setting_text(wireless, "cloned-mac-address"))
        })
        .unwrap_or_else(|| "default".to_string());
    let randomized_mac = matches!(mac_address_policy.as_str(), "random" | "stable");
    let ipv4_send_hostname = settings
        .get("ipv4")
        .and_then(|ipv4| ipv4.get("dhcp-send-hostname"))
        .and_then(setting_bool)
        .unwrap_or(true);
    let ipv6_send_hostname = settings
        .get("ipv6")
        .and_then(|ipv6| ipv6.get("dhcp-send-hostname"))
        .and_then(setting_bool)
        .unwrap_or(true);
    ProfilePrivacy {
        mac_address_policy,
        randomized_mac,
        send_hostname: ipv4_send_hostname || ipv6_send_hostname,
    }
}

fn settings_match_wifi_ssid(settings: &ConnectionSettings, ssid_bytes: &[u8]) -> bool {
    let Some(wireless) = wifi_settings_section(settings) else {
        return false;
    };
    wireless
        .get("ssid")
        .and_then(setting_bytes)
        .is_some_and(|saved_ssid| ssid_bytes_match(&saved_ssid, ssid_bytes))
}

fn settings_match_access_point(settings: &ConnectionSettings, ap: &AccessPoint) -> bool {
    WifiProfileMatch::from_settings(settings)
        .is_some_and(|matcher| matcher.matches_access_point(ap))
}

fn ap_matches_band_channel(ap: &AccessPoint, band: Option<&str>, channel: u32) -> bool {
    let actual_band =
        crate::model::WifiBand::from_frequency_label(crate::model::frequency_band(ap.frequency))
            .and_then(crate::model::WifiBand::nm_value);
    // AvailableConnections is device-wide, not AP-specific. A match on band
    // must not skip channel validation; unknown-frequency hidden APs cannot
    // satisfy an explicit band/channel constraint (upstream 99bb1a7809).
    band.is_none_or(|band| Some(band) == actual_band)
        && (channel == 0 || crate::model::frequency_channel(ap.frequency) == channel)
}

fn wifi_settings_section(settings: &ConnectionSettings) -> Option<&HashMap<String, OwnedVariant>> {
    let wireless = settings.get("802-11-wireless")?;
    if settings
        .get("connection")
        .and_then(|connection| setting_text(connection, "type"))
        .is_some_and(|connection_type| connection_type != "802-11-wireless")
    {
        return None;
    }
    Some(wireless)
}

fn setting_bool(value: &OwnedVariant) -> Option<bool> {
    value.try_into().ok()
}

fn setting_u32(value: &OwnedVariant) -> Option<u32> {
    value.try_into().ok()
}

fn setting_bytes(value: &OwnedVariant) -> Option<Vec<u8>> {
    crate::variant::value_list(value)
}

fn ssid_bytes_match(saved_ssid: &[u8], ssid_bytes: &[u8]) -> bool {
    saved_ssid == ssid_bytes
}

fn bssid_bytes_match(saved_bssid: &[u8], ap_bssid: &str) -> bool {
    parse_bssid(ap_bssid).is_some_and(|ap_bssid| saved_bssid == ap_bssid)
}

fn parse_bssid(value: &str) -> Option<Vec<u8>> {
    let bytes: Option<Vec<_>> = value
        .split([':', '-'])
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect();
    bytes.filter(|bytes| bytes.len() == 6)
}

fn root_object_path() -> Result<OwnedObjectPath> {
    OwnedObjectPath::try_from("/").context("create root object path")
}

fn pin_active_profile(
    profiles: &mut Vec<SavedWifiConnection>,
    active: Option<&SavedWifiConnection>,
) {
    match active {
        // Volatile active profiles need not be offered for activation.
        Some(active) => {
            profiles.retain(|profile| profile.path != active.path);
            profiles.insert(0, active.clone());
        }
        // Never offer destructive retention on a guessed active identity.
        None => {
            for profile in profiles {
                profile.remember = None;
            }
        }
    }
}

#[cfg(test)]
#[path = "../../test_support/settings_unit.rs"]
mod tests;
