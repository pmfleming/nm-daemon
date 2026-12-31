use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use super::{EmptyParams, parse_params, parse_required_params, wrong_dispatch_group};
use crate::daemon_methods::{
    SetEnabledParams, call_discovery_services, call_network_activate_profile,
    call_network_deactivate, call_networks, call_profile_operation, call_request_status,
};
use crate::daemon_runtime::DaemonRuntime;
use crate::protocol::{Method, ParameterKind};

pub(super) fn dispatch(
    method: Method,
    params_json: &str,
    owner: Option<&str>,
    runtime: &Arc<DaemonRuntime>,
) -> Result<Value> {
    match method.spec().parameters {
        ParameterKind::Empty => dispatch_empty(method, params_json, runtime),
        ParameterKind::Enabled => dispatch_radio(method, params_json, runtime),
        _ => dispatch_params(method, params_json, owner, runtime),
    }
}

fn dispatch_params(
    method: Method,
    params_json: &str,
    owner: Option<&str>,
    runtime: &Arc<DaemonRuntime>,
) -> Result<Value> {
    match method {
        Method::NetworkPortalPrepare => {
            let params = parse_required_params(params_json)?;
            crate::portal::log_refusal("prepare", crate::portal::prepare(runtime, owner, params))
        }
        Method::NetworkPortalClaim => {
            let params = parse_required_params(params_json)?;
            crate::portal::log_refusal("claim", crate::portal::claim(runtime, owner, params))
        }
        Method::NetworkPortalComplete => {
            let params = parse_required_params(params_json)?;
            crate::portal::log_refusal("complete", crate::portal::complete(owner, params))
        }
        Method::WifiQrRender => crate::daemon_qr::call_render(parse_required_params(params_json)?),
        Method::WifiQrParse => crate::daemon_qr::call_parse(parse_required_params(params_json)?),
        Method::NetworkActivateProfile => {
            call_network_activate_profile(runtime, parse_required_params(params_json)?)
        }
        Method::VpnDisconnect => {
            crate::daemon_vpn::call_disconnect(runtime, parse_params(params_json)?)
        }
        Method::NetworkDeactivate => {
            call_network_deactivate(runtime, parse_required_params(params_json)?)
        }
        Method::WifiNetworks => call_networks(runtime, parse_params(params_json)?),
        Method::DiscoveryServices => {
            call_discovery_services(runtime, parse_required_params(params_json)?)
        }
        Method::WifiBandStatus => {
            crate::daemon_band::status(runtime, parse_required_params(params_json)?)
        }
        Method::WifiProfileOperation => {
            call_profile_operation(runtime, parse_required_params(params_json)?)
        }
        Method::WifiSecretCapabilities => {
            crate::daemon_secret::capabilities(parse_params(params_json)?)
        }
        Method::WifiSecretProvide => {
            crate::daemon_secret::provide(owner, parse_required_params(params_json)?)
        }
        Method::OperationStatus => {
            call_request_status(runtime, parse_required_params(params_json)?, owner)
        }
        _ => Err(wrong_dispatch_group(method)),
    }
}

fn dispatch_empty(
    method: Method,
    params_json: &str,
    runtime: &Arc<DaemonRuntime>,
) -> Result<Value> {
    parse_params::<EmptyParams>(params_json)?;
    match method {
        Method::WifiStatus => runtime.call_status(),
        Method::NetworkConnectivity => runtime.call_application(method, |app| app.connectivity()),
        Method::NetworkInventory => runtime.call_application(method, |app| app.network_inventory()),
        Method::NetworkDevices => runtime.call_application(method, |app| app.network_devices()),
        Method::NetworkConnections => {
            runtime.call_application(method, |app| app.network_connections())
        }
        Method::NetworkState => runtime.call_application(method, |app| app.network_state()),
        Method::HotspotCapabilities => {
            runtime.call_application(method, |app| app.hotspot_capabilities())
        }
        Method::HotspotStatus => runtime.call_application(method, |app| app.hotspot_status()),
        Method::HotspotStop => runtime.call_application(method, |app| app.stop_hotspot()),
        Method::VpnList => runtime.call_application(method, |app| app.vpn_profiles()),
        Method::VpnStatus => runtime.call_application(method, |app| app.vpn_status()),
        Method::WifiDisconnect => runtime.call_application(method, |app| app.disconnect()),
        Method::WifiSaved => runtime.call_application(method, |app| app.saved_profiles()),
        _ => Err(wrong_dispatch_group(method)),
    }
}

fn dispatch_radio(
    method: Method,
    params_json: &str,
    runtime: &Arc<DaemonRuntime>,
) -> Result<Value> {
    let SetEnabledParams { enabled } = parse_required_params(params_json)?;
    match method {
        Method::WifiSetEnabled => {
            runtime.call_application(method, move |app| app.set_wifi_enabled(enabled))
        }
        Method::RadioSetWwanEnabled => {
            runtime.call_application(method, move |app| app.set_wwan_enabled(enabled))
        }
        Method::RadioSetAirplaneMode => {
            runtime.call_application(method, move |app| app.set_airplane_mode(enabled))
        }
        _ => Err(wrong_dispatch_group(method)),
    }
}
