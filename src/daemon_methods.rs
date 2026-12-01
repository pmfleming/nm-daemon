use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::application::{Application, NetworksRequest, ProfileOperation, ProfileOperationResult};
use crate::daemon_runtime::DaemonRuntime;
use crate::discovery::{AddressFamily, ServiceQuery};
use crate::error::{DomainError, ErrorOperation};
use crate::model::{ActiveConnectionSelector, ProfileSelector, SelectionKind};
use crate::model::{
    NmObjectPath, WifiConnectTarget, WifiProfileUpdate, connect_target_for_network_key,
};
use crate::output::api_data_value;
use crate::protocol::Method;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestStatusParams {
    request_id: String,
}

pub(crate) fn call_request_status(
    runtime: &Arc<DaemonRuntime>,
    params: RequestStatusParams,
    owner: Option<&str>,
) -> Result<Value> {
    if params.request_id.trim().is_empty() {
        return Err(DomainError::validation(
            ErrorOperation::Status,
            "request_id must not be empty",
        )
        .into());
    }
    api_data_value(
        Method::OperationStatus.spec().response_key,
        &runtime.request_status(&params.request_id, owner),
        "serialize daemon request status JSON",
    )
}

pub(crate) fn call_discovery_services(
    runtime: &Arc<DaemonRuntime>,
    params: DiscoveryServicesParams,
) -> Result<Value> {
    let query = ServiceQuery::new(
        params.service_type,
        params.name,
        params.interface_index,
        params.family,
    )?;
    runtime.call_application(Method::DiscoveryServices, move |application| {
        application.discover_services(&query)
    })
}

pub(crate) fn call_network_activate_profile(
    runtime: &Arc<DaemonRuntime>,
    params: ActivateProfileParams,
) -> Result<Value> {
    let selector = params.into_selector()?;
    runtime.call_application(Method::NetworkActivateProfile, move |application| {
        application.activate_network_profile(&selector)
    })
}

pub(crate) fn call_network_deactivate(
    runtime: &Arc<DaemonRuntime>,
    params: DeactivateParams,
) -> Result<Value> {
    let selector = params.into_selector()?;
    runtime.call_application(Method::NetworkDeactivate, move |application| {
        application.deactivate_network_connection(&selector)
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ActivateProfileParams {
    uuid: Option<String>,
    path: Option<String>,
    device: Option<String>,
}

impl ActivateProfileParams {
    fn into_selector(self) -> Result<ProfileSelector> {
        let selector = ProfileSelector {
            uuid: nonempty(self.uuid),
            path: nonempty(self.path),
            device: nonempty(self.device),
        };
        SelectionKind::Profile.validate(selector.uuid.as_deref(), selector.path.as_deref())?;
        Ok(selector)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct DeactivateParams {
    path: Option<String>,
    uuid: Option<String>,
}

impl DeactivateParams {
    fn into_selector(self) -> Result<ActiveConnectionSelector> {
        let selector = ActiveConnectionSelector {
            path: nonempty(self.path),
            uuid: nonempty(self.uuid),
        };
        SelectionKind::Active.validate(selector.uuid.as_deref(), selector.path.as_deref())?;
        Ok(selector)
    }
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

pub(crate) fn call_networks(runtime: &Arc<DaemonRuntime>, params: NetworksParams) -> Result<Value> {
    let background_scans = Arc::clone(runtime);
    runtime.call_read(ErrorOperation::Networks, move |nm| {
        let application = Application::new(nm);
        let result = application
            .with_background_scans(&background_scans)
            .networks(NetworksRequest::new(
                params.cached,
                params.refresh_cache,
                Duration::from_secs(
                    params
                        .refresh_timeout
                        .unwrap_or(crate::generated::SCAN_DEFAULT_TIMEOUT.as_secs()),
                ),
            ))?;
        let mut response = api_data_value(
            Method::WifiNetworks.spec().response_key,
            &result.networks,
            "serialize network response JSON",
        )?;
        response["data"]["snapshot"] = serde_json::to_value(&result.snapshot)?;
        Ok(response)
    })
}

pub(crate) fn call_profile_operation(
    runtime: &Arc<DaemonRuntime>,
    params: ProfileOperationParams,
) -> Result<Value> {
    let operation = match params {
        ProfileOperationParams::Details { path } => ProfileOperation::Details { path },
        ProfileOperationParams::Update { path, settings } => {
            ProfileOperation::Update { path, settings }
        }
        ProfileOperationParams::RevealSecret { path } => ProfileOperation::RevealSecret { path },
        ProfileOperationParams::Delete { path } => ProfileOperation::Delete { path },
        ProfileOperationParams::Forget {
            request_id,
            key,
            target,
        } => {
            let target = forget_target(key, target)?;
            let result = crate::forget::execute(runtime, request_id, target)?;
            return serialize_forget_result(&result);
        }
        ProfileOperationParams::SetRemember { path, enabled } => {
            ProfileOperation::SetRemember { path, enabled }
        }
        ProfileOperationParams::SetAutoconnect { path, enabled } => {
            ProfileOperation::SetAutoconnect { path, enabled }
        }
        ProfileOperationParams::SetCasting { path, enabled } => {
            ProfileOperation::SetCasting { path, enabled }
        }
        ProfileOperationParams::SetMacRandomization { path, randomized } => {
            ProfileOperation::SetMacRandomization { path, randomized }
        }
        ProfileOperationParams::Share { path } => ProfileOperation::Share { path },
        ProfileOperationParams::SetSendHostname { path, enabled } => {
            ProfileOperation::SetSendHostname { path, enabled }
        }
    };
    runtime.call(ErrorOperation::ProfileOperation, move |nm| {
        serialize_profile_result(Application::new(nm).profile_operation(operation)?)
    })
}

fn serialize_forget_result(result: &crate::forget::ForgetResult) -> Result<Value> {
    api_data_value(
        Method::WifiProfileOperation.spec().response_key,
        result,
        "serialize forget response JSON",
    )
}

fn serialize_profile_result(result: ProfileOperationResult) -> Result<Value> {
    let result = match result {
        ProfileOperationResult::Updated { message } => {
            json!({ "status": "ok", "message": message })
        }
        ProfileOperationResult::Details(details) => serde_json::to_value(details)?,
        ProfileOperationResult::Secret(secret) => serde_json::to_value(secret)?,
        ProfileOperationResult::Share(payload) => serde_json::to_value(payload)?,
    };
    api_data_value(
        Method::WifiProfileOperation.spec().response_key,
        &result,
        "serialize profile operation response JSON",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetEnabledParams {
    pub(crate) enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiscoveryServicesParams {
    service_type: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    interface_index: Option<i32>,
    #[serde(default)]
    family: AddressFamily,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct NetworksParams {
    cached: bool,
    refresh_cache: bool,
    refresh_timeout: Option<u64>,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum ProfileOperationParams {
    Details {
        path: NmObjectPath,
    },
    Update {
        path: NmObjectPath,
        settings: Box<WifiProfileUpdate>,
    },
    RevealSecret {
        path: NmObjectPath,
    },
    Delete {
        path: NmObjectPath,
    },
    Forget {
        #[serde(default)]
        request_id: String,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        target: Option<Box<WifiConnectTarget>>,
    },
    SetRemember {
        path: NmObjectPath,
        enabled: bool,
    },
    SetAutoconnect {
        path: NmObjectPath,
        enabled: bool,
    },
    SetCasting {
        path: NmObjectPath,
        enabled: bool,
    },
    SetMacRandomization {
        path: NmObjectPath,
        randomized: bool,
    },
    Share {
        path: NmObjectPath,
    },
    SetSendHostname {
        path: NmObjectPath,
        enabled: bool,
    },
}

fn forget_target(
    key: Option<String>,
    target: Option<Box<WifiConnectTarget>>,
) -> Result<Box<WifiConnectTarget>> {
    let result = match (key, target) {
        (Some(key), None) => connect_target_for_network_key(&key, None).map(Box::new),
        (None, Some(target)) => Ok(target),
        (Some(_), Some(_)) => Err(anyhow::anyhow!(
            "forget request must provide either key or target, not both"
        )),
        (None, None) => Err(anyhow::anyhow!("forget request must provide key or target")),
    };
    result.map_err(|error| {
        DomainError::validation(ErrorOperation::ProfileOperation, &error)
            .with_cause(error)
            .into()
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ActivateProfileParams, DeactivateParams, ErrorOperation, connect_target_for_network_key,
        forget_target,
    };

    const PROFILE_PATH: &str = "/org/freedesktop/NetworkManager/Settings/1";

    #[test]
    fn blank_selectors_are_absent_and_forget_needs_exactly_one_target() {
        let selector = ActivateProfileParams {
            uuid: Some("  ".into()),
            path: Some(PROFILE_PATH.into()),
            device: Some(String::new()),
        }
        .into_selector()
        .unwrap();
        assert_eq!(selector.uuid, None);
        assert_eq!(selector.path.as_deref(), Some(PROFILE_PATH));
        assert_eq!(selector.device, None);
        assert!(ActivateProfileParams::default().into_selector().is_err());
        let blank = DeactivateParams {
            path: Some(" ".into()),
            uuid: Some("\t".into()),
        };
        assert!(blank.into_selector().is_err());

        let key = || Some("ssid-hex:4578616d706c65|security:personal".to_string());
        let target = || connect_target_for_network_key("ssid-hex:4c6162", None).ok();
        assert_eq!(forget_target(key(), None).unwrap().ssid.as_str(), "Example");
        assert_eq!(
            forget_target(None, target().map(Box::new))
                .unwrap()
                .ssid
                .as_str(),
            "Lab"
        );
        for (key, target) in [(key(), target()), (None, None), (Some("bad".into()), None)] {
            let error = forget_target(key, target.map(Box::new)).unwrap_err();
            let report =
                crate::error::ErrorReport::from_error(&error, ErrorOperation::ProfileOperation);
            assert_eq!(report.code, crate::error::ErrorCode::ValidationError);
        }
    }
}
