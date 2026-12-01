//! Optimistic, preserving profile edits. Never call from an unresolved
//! SecretAgent callback: GetSecrets can consult agents.
use std::collections::HashMap;

use crate::sync_dbus::Proxy;
use anyhow::{Context, Result, ensure};
use zbus::{OwnedObjectPath, OwnedVariant};

use super::{ConnectionSettings, Nm, SETTINGS_CONNECTION_IFACE};
use crate::network_credentials::{
    AGENT_OWNED, NOT_SAVED, flags, has_secrets, known_keys, merge_secrets, requires_secrets, text,
};
use crate::variant::{owned_value, setting};

/// No Debug/Serialize: this may hold credentials during an explicit edit.
pub(super) struct ProfileEdit {
    pub(super) settings: ConnectionSettings,
    original: ConnectionSettings,
    version: u64,
    uuid: String,
    owner: String,
    path: OwnedObjectPath,
    explicit_remember: bool,
}

impl Nm {
    pub(super) fn begin_credential_edit(&self, path: &OwnedObjectPath) -> Result<ProfileEdit> {
        self.begin_profile_edit(path, false)
    }

    pub(super) fn begin_remember_edit(&self, path: &OwnedObjectPath) -> Result<ProfileEdit> {
        self.begin_profile_edit(path, true)
    }

    fn begin_profile_edit(
        &self,
        path: &OwnedObjectPath,
        explicit_remember: bool,
    ) -> Result<ProfileEdit> {
        let owner = self.current_owner()?;
        ensure!(
            self.destination() == owner,
            "profile writes require a pinned NM owner"
        );
        let proxy = self.proxy_path(path, SETTINGS_CONNECTION_IFACE)?;
        let version: u64 = proxy.get_property("VersionId")?;
        ensure!(
            version != 0,
            "NetworkManager profile version is unavailable"
        );
        let settings: ConnectionSettings = proxy.call("GetSettings", &())?;
        let uuid = settings
            .get("connection")
            .and_then(|s| setting::<&str>(s, "uuid"))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("profile UUID missing"))?
            .to_string();
        let unsaved: bool = proxy.get_property("Unsaved")?;
        let filename: String = proxy.get_property("Filename")?;
        ensure!(
            (!unsaved && filename.starts_with("/etc/NetworkManager/system-connections/"))
                || (explicit_remember
                    && proxy.get_property::<u32>("Flags")? & 4 != 0
                    && (filename.is_empty()
                        || filename.starts_with("/run/NetworkManager/system-connections/"))),
            "refusing implicit persistence of temporary, staged or unsupported-location profiles"
        );
        ensure!(
            proxy.get_property::<u64>("VersionId")? == version && self.current_owner()? == owner,
            "profile changed during snapshot; retry the explicit edit"
        );
        Ok(ProfileEdit {
            original: settings.clone(),
            settings,
            version,
            uuid,
            owner,
            path: path.clone(),
            explicit_remember,
        })
    }

    pub(super) fn commit_credential_edit(
        &self,
        mut edit: ProfileEdit,
        block_autoconnect: bool,
    ) -> Result<()> {
        let proxy = self.proxy_path(&edit.path, SETTINGS_CONNECTION_IFACE)?;
        self.ensure_edit_current(&proxy, &edit)?;
        validate_policy_changes(&edit.original, &edit.settings)?;
        if has_secrets(&edit.settings) || edit.explicit_remember {
            let running: String = self.root_proxy().get_property("Version")?;
            ensure!(
                crate::networkmanager_compatibility::validated_storage_version(&running),
                "credential writes require a validated NetworkManager version"
            );
            preserve_secrets(&mut edit.settings, &mut edit.version, &proxy)?;
        }
        if edit.explicit_remember {
            promote_cached_credentials(&mut edit.settings)?;
        }
        ensure!(
            self.current_owner()? == edit.owner
                && proxy.get_property::<u64>("VersionId")? == edit.version,
            "profile changed while preserving credentials; no update attempted"
        );
        ensure!(
            edit.explicit_remember || !proxy.get_property::<bool>("Unsaved")?,
            "profile has staged edits; no update attempted"
        );
        let flags = 1u32 | if block_autoconnect { 0x20 } else { 0 }; // TO_DISK
        let args = HashMap::from([("version-id", owned_value(edit.version)?)]);
        let _: HashMap<String, OwnedVariant> = proxy.call("Update2", &(edit.settings, flags, args))
            .map_err(|_| anyhow::anyhow!("NetworkManager did not acknowledge a durable profile update; re-inventory before retrying"))?;
        ensure!(
            self.current_owner()? == edit.owner,
            "NetworkManager changed after write; verification required"
        );
        Ok(())
    }

    /// The edit still targets the pinned NM owner, profile version and UUID.
    fn ensure_edit_current(&self, proxy: &Proxy<'_>, edit: &ProfileEdit) -> Result<()> {
        ensure!(
            self.current_owner()? == edit.owner && self.destination() == edit.owner,
            "NetworkManager changed; edit cancelled"
        );
        ensure!(
            proxy.get_property::<u64>("VersionId")? == edit.version,
            "profile changed; edit cancelled"
        );
        ensure!(
            edit.settings
                .get("connection")
                .and_then(|s| setting::<&str>(s, "uuid"))
                == Some(edit.uuid.as_str()),
            "profile identity changed; edit cancelled"
        );
        Ok(())
    }
}

/// Explicit opt-in may retain cached one-time credentials. Never change
/// ownership or NOT_REQUIRED, nor invent a missing optional credential.
fn promote_cached_credentials(settings: &mut ConnectionSettings) -> Result<()> {
    for (section, key, _) in crate::network_credentials::values(settings)? {
        let old = flags(settings, &section, &key)?;
        ensure!(
            old & AGENT_OWNED == 0,
            "agent-owned credentials require explicit migration"
        );
        settings
            .get_mut(&section)
            .context("secret setting missing")?
            .insert(
                crate::network_credentials::flags_key(&key),
                owned_value(old & !NOT_SAVED)?,
            );
    }
    Ok(())
}

fn preserve_secrets(
    settings: &mut ConnectionSettings,
    version: &mut u64,
    proxy: &Proxy<'_>,
) -> Result<()> {
    // Read every supported secret-bearing setting. Never reinterpret an
    // authorization/lookup error as an empty destination.
    let patch = settings.clone();
    for (section, _) in patch
        .iter()
        .filter(|(name, data)| requires_secrets(name, data))
    {
        let secrets: ConnectionSettings = proxy
            .call_with_timeout(
                "GetSecrets",
                &(section,),
                crate::sync_dbus::SECRETS_METHOD_TIMEOUT,
            )
            .map_err(|_| {
                anyhow::anyhow!("cannot preserve existing credentials; no update attempted")
            })?;
        // Reviewed NM versions perform exactly one internal settings update
        // per successful GetSecrets (even cache hits). An external edit adds
        // another increment and must abort; never adopt an arbitrary version.
        let expected = version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("profile version exhausted"))?;
        ensure!(
            proxy.get_property::<u64>("VersionId")? == expected,
            "profile changed during secret retrieval; no update attempted"
        );
        *version = expected;
        validate_secret_reply(&secrets)?;
        merge_secrets(settings, secrets)?;
    }
    // Overlay only the intended secrets, never public/nested peer settings.
    merge_secrets(settings, patch)
}

fn validate_secret_reply(reply: &ConnectionSettings) -> Result<()> {
    for (section, values) in reply {
        for key in values.keys() {
            ensure!(
                known_keys(section).contains(&key.as_str())
                    || (section == "vpn" && key == "secrets")
                    || (section == "wireguard" && key == "peers"),
                "unknown secret schema; no update attempted"
            );
        }
    }
    Ok(())
}

fn validate_policy_changes(
    original: &ConnectionSettings,
    edited: &ConnectionSettings,
) -> Result<()> {
    for section in original.keys().filter(|s| edited.contains_key(*s)) {
        for key in known_keys(section) {
            let before = flags(original, section, key)?;
            let after = flags(edited, section, key)?;
            ensure!(
                before & NOT_SAVED == 0 || after & NOT_SAVED != 0,
                "refusing to make an existing temporary credential persistent"
            );
            ensure!(
                after & AGENT_OWNED == 0 || before & AGENT_OWNED != 0,
                "new agent-owned storage is unsupported"
            );
            ensure!(
                before & 4 == 0 || after & 4 != 0,
                "NOT_REQUIRED policy must be preserved during credential replacement"
            );
            if before & AGENT_OWNED != 0 && after & AGENT_OWNED == 0 {
                // Shared WEP flags do not tell us which optional slots exist
                // in an external agent. A normal prompt may return only one.
                // Require explicit source inventory rather than silently making
                // omitted agent-owned slots inaccessible by changing the group.
                ensure!(
                    !key.starts_with("wep-key"),
                    "shared WEP agent ownership requires explicit migration"
                );
                let supplied = text(edited, section, key).is_some();
                ensure!(
                    supplied,
                    "ownership conversion requires a supplied credential; use explicit migration"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
