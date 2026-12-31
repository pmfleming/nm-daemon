mod actions;
mod activation;
mod app;
mod application;
mod auth;
mod cache;
mod cast_policy;
mod cli;
mod client;
mod command;
mod connect;
mod connect_cancel;
mod connect_error;
mod connect_wait;
mod contract;
mod credential_migration;
mod daemon;
mod daemon_band;
mod daemon_connect;
mod daemon_dispatch;
mod daemon_event;
mod daemon_forward;
mod daemon_hotspot;
mod daemon_methods;
mod daemon_qr;
mod daemon_runtime;
mod daemon_scan;
mod daemon_secret;
mod daemon_statistics;
mod daemon_status;
mod daemon_vpn;
mod deadline;
mod diagnose;
mod discovery;
mod dns_probe;
mod error;
mod forget;
mod generated {
    include!(concat!(env!("OUT_DIR"), "/generated_config.rs"));
}
mod log_store;
mod logging;
mod model;
mod network_credentials;
mod networkmanager_compatibility;
mod nl80211;
mod nm;
mod output;
mod portal;
mod protocol;
mod qr;
mod random;
mod sync_dbus;
mod variant;

#[cfg(test)]
mod test_support;

pub use app::{report_error, run};
pub use cast_policy::run as run_cast_policy;
pub use credential_migration::{
    discard_legacy as discard_legacy_credential, run as credential_inventory,
};
