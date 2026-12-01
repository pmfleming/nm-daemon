//! Explicit legacy credential inventory and opt-in exact-item disposal.
//! Never run at daemon startup. Never read secret values or unlock a vault.
use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result};
use serde::Serialize;
use zbus::{Connection, OwnedObjectPath, Proxy};

use crate::network_credentials::flag_inventory;
use crate::variant::{ConnectionSettings, setting, setting_strings};

const NM: &str = "org.freedesktop.NetworkManager";
const PROFILE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const SECRET: &str = "org.freedesktop.secrets";

#[cfg(test)]
mod disposal_tests;
#[cfg(test)]
mod inventory_tests;

#[derive(Serialize)]
struct Inventory {
    schema: u32,
    read_only: bool,
    secret_values_read: bool,
    networkmanager_version: String,
    profiles: Vec<Profile>,
    legacy: Legacy,
}

#[derive(Serialize)]
struct Profile {
    uuid: String,
    name: String,
    kind: String,
    path: String,
    filename: String,
    unsaved: bool,
    version: u64,
    permissions: Vec<String>,
    autoconnect: bool,
    secret_flags: BTreeMap<String, u32>,
    legacy_items: Vec<String>,
}

#[derive(Default, Serialize)]
struct Legacy {
    available: bool,
    error: Option<String>,
    items: Vec<LegacyItem>,
}

#[derive(Serialize)]
struct LegacyItem {
    path: String,
    locked: bool,
    // Locked providers may hide attributes; UUID queries still find matches.
    attributes_visible: bool,
    uuid: Option<String>,
    setting: Option<String>,
    key: Option<String>,
    legacy_path_only: bool,
    matched_profiles: Vec<String>,
}

pub async fn run() -> Result<()> {
    let inventory = inventory().await?;
    println!("{}", serde_json::to_string_pretty(&inventory)?);
    Ok(())
}

/// Destructive opt-in: the caller explicitly accepts losing this credential.
/// This is not migration and does not claim an NM replacement exists.
pub async fn discard_legacy(item: &str, uuid: &str, setting: &str, key: &str) -> Result<()> {
    let connection = zbus::connection::Builder::session()
        .method_timeout(std::time::Duration::from_secs(5))
        .build()
        .await?;
    discard_on(&connection, item, uuid, setting, key).await?;
    println!("Deleted one verified nm-daemon credential; no password was read or copied.");
    Ok(())
}

async fn discard_on(
    connection: &Connection,
    path: &str,
    uuid: &str,
    setting: &str,
    key: &str,
) -> Result<()> {
    anyhow::ensure!(
        !uuid.is_empty() && !setting.is_empty() && !key.is_empty(),
        "exact item identity is required"
    );
    let provider = SecretProvider::pin(connection).await?;
    let owner = &provider.owner;
    let expected = HashMap::from([
        ("application", "nm-daemon"),
        ("uuid", uuid),
        ("setting", setting),
        ("key", key),
    ]);
    let search = async || {
        provider
            .search(&expected)
            .await
            .map_err(|_| anyhow::anyhow!("legacy metadata search failed"))
    };
    let (unlocked, locked) = search().await?;
    anyhow::ensure!(
        unlocked.iter().any(|p| p.as_str() == path) && !locked.iter().any(|p| p.as_str() == path),
        "exact item is absent or locked; no deletion attempted"
    );
    let item = zbus::proxy::Builder::<Proxy>::new(connection)
        .destination(owner.as_str())
        .path(path)
        .interface("org.freedesktop.Secret.Item")
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let snapshot = checked_item(&item, &expected).await?;
    anyhow::ensure!(
        checked_item(&item, &expected).await? == snapshot && provider.still_owner().await?,
        "item/provider changed; no deletion attempted"
    );
    let prompt: OwnedObjectPath = item.call("Delete", &()).await.map_err(|_| {
        anyhow::anyhow!("item deletion not acknowledged; re-inventory before retrying")
    })?;
    anyhow::ensure!(
        prompt.as_str() == "/",
        "deletion requires a provider prompt; completion unconfirmed, no prompt presented or dismissed"
    );
    let (unlocked, locked) = search().await?;
    anyhow::ensure!(
        !unlocked.iter().chain(&locked).any(|p| p.as_str() == path)
            && provider.still_owner().await?,
        "deletion outcome unconfirmed; re-inventory before retrying"
    );
    Ok(())
}

type SearchResult = (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>);

/// The Secret Service owner at first contact, pinned so every later step can
/// fence a provider replacement. Never activates an absent provider.
struct SecretProvider<'c> {
    bus: zbus::fdo::DBusProxy<'c>,
    owner: String,
    service: Proxy<'c>,
}

impl<'c> SecretProvider<'c> {
    async fn pin(connection: &'c Connection) -> Result<Self> {
        let bus = zbus::fdo::DBusProxy::new(connection).await?;
        let owner = bus.get_name_owner(SECRET.try_into()?).await?.to_string();
        let service = Proxy::new(
            connection,
            owner.clone(),
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
        )
        .await?;
        Ok(Self {
            bus,
            owner,
            service,
        })
    }

    async fn still_owner(&self) -> Result<bool> {
        Ok(self.bus.get_name_owner(SECRET.try_into()?).await?.as_str() == self.owner)
    }

    /// (unlocked, locked) item paths matching every attribute.
    async fn search(&self, attributes: &HashMap<&str, &str>) -> zbus::Result<SearchResult> {
        self.service.call("SearchItems", &(attributes,)).await
    }

    async fn search_app(&self, uuid: Option<&str>) -> Result<SearchResult> {
        let mut attributes = HashMap::from([("application", "nm-daemon")]);
        if let Some(uuid) = uuid {
            attributes.insert("uuid", uuid);
        }
        Ok(self.search(&attributes).await?)
    }
}

/// The entire metadata snapshot must remain stable, not only the four identity
/// attributes. The caller's uncached, owner-pinned proxy must be used for both reads.
async fn checked_item(
    item: &Proxy<'_>,
    expected: &HashMap<&str, &str>,
) -> Result<(HashMap<String, String>, u64)> {
    let attributes: HashMap<String, String> = item.get_property("Attributes").await?;
    anyhow::ensure!(
        expected
            .iter()
            .all(|(key, value)| attributes.get(*key).map(String::as_str) == Some(*value)),
        "item ownership/identity mismatch; no deletion attempted"
    );
    anyhow::ensure!(
        !item.get_property::<bool>("Locked").await?,
        "item is locked; no deletion attempted"
    );
    Ok((attributes, item.get_property("Modified").await?))
}

async fn inventory() -> Result<Inventory> {
    let connection = Connection::system()
        .await
        .context("connect to NetworkManager bus")?;
    let bus = zbus::fdo::DBusProxy::new(&connection).await?;
    let owner = bus.get_name_owner(NM.try_into()?).await?.to_string();
    let root = Proxy::new(
        &connection,
        owner.as_str(),
        "/org/freedesktop/NetworkManager",
        NM,
    )
    .await?;
    let version = root.get_property("Version").await?;
    let settings = Proxy::new(
        &connection,
        owner.as_str(),
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
    )
    .await?;
    let paths: Vec<OwnedObjectPath> = settings.call("ListConnections", &()).await?;
    let mut profiles = Vec::new();
    for path in paths {
        let profile = Proxy::new(&connection, owner.as_str(), path.as_str(), PROFILE).await?;
        let settings: ConnectionSettings = profile.call("GetSettings", &()).await?;
        let metadata = settings
            .get("connection")
            .context("profile has no identity")?;
        let text = |key| {
            setting::<&str>(metadata, key)
                .unwrap_or_default()
                .to_string()
        };
        profiles.push(Profile {
            uuid: text("uuid"),
            name: text("id"),
            kind: text("type"),
            path: path.to_string(),
            filename: profile.get_property("Filename").await?,
            unsaved: profile.get_property("Unsaved").await?,
            version: profile.get_property("VersionId").await?,
            permissions: setting_strings(metadata, "permissions"),
            autoconnect: setting(metadata, "autoconnect").unwrap_or(true),
            secret_flags: flag_inventory(&settings)?,
            legacy_items: Vec::new(),
        });
    }
    profiles.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    let legacy = legacy_inventory(&mut profiles)
        .await
        .unwrap_or_else(|_| Legacy {
            error: Some(
                "Legacy metadata unavailable; inventory is incomplete (no unlock attempted)".into(),
            ),
            ..Default::default()
        });
    anyhow::ensure!(
        bus.get_name_owner(NM.try_into()?).await?.as_str() == owner,
        "NetworkManager changed during inventory; retry"
    );
    Ok(Inventory {
        schema: 1,
        read_only: true,
        secret_values_read: false,
        networkmanager_version: version,
        profiles,
        legacy,
    })
}

async fn legacy_inventory(profiles: &mut [Profile]) -> Result<Legacy> {
    let connection = zbus::connection::Builder::session()
        .method_timeout(std::time::Duration::from_secs(5))
        .build()
        .await?;
    legacy_inventory_on(&connection, profiles).await
}

async fn legacy_inventory_on(connection: &Connection, profiles: &mut [Profile]) -> Result<Legacy> {
    let provider = SecretProvider::pin(connection).await?;
    let mut items = legacy_items(connection, &provider).await?;
    let mut associations = Vec::with_capacity(profiles.len());
    for profile in profiles.iter() {
        let (unlocked, locked) = provider.search_app(Some(&profile.uuid)).await?;
        let mut paths = Vec::new();
        for path in unlocked.into_iter().chain(locked) {
            let item = items
                .get_mut(&path)
                .context("legacy item appeared during inventory")?;
            item.matched_profiles.push(profile.uuid.clone());
            paths.push(path.to_string());
        }
        paths.sort();
        associations.push(paths);
    }
    anyhow::ensure!(provider.still_owner().await?, "provider replaced");
    // Publish only after every query and the owner fence succeeds. Otherwise the
    // caller's unavailable Legacy result must not expose partially linked profiles.
    for (profile, paths) in profiles.iter_mut().zip(associations) {
        profile.legacy_items = paths;
    }
    let mut items: Vec<_> = items.into_values().collect();
    items.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Legacy {
        available: true,
        error: None,
        items,
    })
}

async fn legacy_items(
    connection: &Connection,
    provider: &SecretProvider<'_>,
) -> Result<HashMap<OwnedObjectPath, LegacyItem>> {
    let (unlocked, locked) = provider.search_app(None).await?;
    let mut items = HashMap::new();
    for (path, locked) in unlocked
        .into_iter()
        .map(|p| (p, false))
        .chain(locked.into_iter().map(|p| (p, true)))
    {
        let item = legacy_item(connection, &provider.owner, &path, locked).await?;
        anyhow::ensure!(
            items.insert(path, item).is_none(),
            "duplicate legacy item identity"
        );
    }
    Ok(items)
}

async fn legacy_item(
    connection: &Connection,
    owner: &str,
    path: &OwnedObjectPath,
    locked: bool,
) -> Result<LegacyItem> {
    let item = Proxy::new(
        connection,
        owner,
        path.as_str(),
        "org.freedesktop.Secret.Item",
    )
    .await?;
    let attributes: HashMap<String, String> = item.get_property("Attributes").await?;
    Ok(LegacyItem {
        path: path.to_string(),
        locked,
        attributes_visible: !attributes.is_empty(),
        uuid: attributes.get("uuid").cloned(),
        setting: attributes.get("setting").cloned(),
        key: attributes.get("key").cloned(),
        legacy_path_only: attributes.contains_key("connection_path")
            && !attributes.contains_key("uuid"),
        matched_profiles: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::flag_inventory;
    use crate::variant::{ConnectionSettings, owned_value, value_map};
    use anyhow::Result;
    use std::collections::HashMap;

    #[test]
    fn inventory_only_serializes_flag_values_not_passwords_or_plugin_data() -> Result<()> {
        let settings = ConnectionSettings::from([
            (
                "802-11-wireless-security".into(),
                value_map([("psk", "do-not-print".into()), ("psk-flags", 0u32.into())])?,
            ),
            (
                "vpn".into(),
                HashMap::from([(
                    "data".into(),
                    owned_value(HashMap::from([
                        ("password-flags".to_string(), "1".to_string()),
                        ("invalid-flags".into(), "no".into()),
                        ("negative-flags".into(), "-1".into()),
                        ("cookie".into(), "do-not-print".into()),
                    ]))?,
                )]),
            ),
        ]);
        let encoded = serde_json::to_string(&flag_inventory(&settings)?)?;
        assert!(!encoded.contains("do-not-print"));
        assert!(!encoded.contains("cookie"));
        assert!(encoded.contains("vpn.data.password-flags"));
        assert_eq!(flag_inventory(&settings)?.len(), 2);
        Ok(())
    }
}
