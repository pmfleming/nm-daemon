use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use anyhow::Error;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::model::ConnectFailureReason;

/// Recover runtime bookkeeping after a worker panic, retaining the diagnostic.
pub(crate) fn recover_lock<'a, T>(mutex: &'a Mutex<T>, name: &str) -> MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(resource = name, "recovering poisoned daemon runtime lock");
            poisoned.into_inner()
        }
    }
}

pub(crate) struct ErrorChain<'a, E: ?Sized>(&'a E);

impl<E> fmt::Display for ErrorChain<'_, E>
where
    E: fmt::Display + ?Sized,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:#}", self.0)
    }
}

pub(crate) fn err_chain<E>(error: &E) -> ErrorChain<'_, E>
where
    E: fmt::Display + ?Sized,
{
    ErrorChain(error)
}

pub(crate) fn cancellation_requested(cancellation: Option<&AtomicBool>) -> bool {
    cancellation.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

pub(crate) fn check_cancellation(
    cancellation: Option<&AtomicBool>,
    operation: ErrorOperation,
    message: &str,
) -> anyhow::Result<()> {
    if cancellation_requested(cancellation) {
        Err(DomainError::cancelled_operation(operation, message).into())
    } else {
        Ok(())
    }
}

pub(crate) fn best_effort<T>(
    context: impl fmt::Display,
    operation: impl FnOnce() -> anyhow::Result<T>,
) -> Option<T> {
    match operation() {
        Ok(value) => Some(value),
        Err(error) => {
            tracing::warn!(error = %err_chain(&error), "{context}");
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ErrorCode {
    ValidationError,
    NetworkmanagerUnavailable,
    Conflict,
    AuthorizationRequired,
    NotFound,
    Timeout,
    OutcomeUnknown,
    Cancelled,
    SecretRequired,
    WrongPassword,
    PasswordUnavailable,
    UnsupportedAuth,
    DhcpFailed,
    ActivationFailed,
    SubprocessFailed,
    InternalError,
    Unknown,
}

impl From<ConnectFailureReason> for ErrorCode {
    fn from(reason: ConnectFailureReason) -> Self {
        match reason {
            ConnectFailureReason::SecretRequired => Self::SecretRequired,
            ConnectFailureReason::WrongPassword => Self::WrongPassword,
            ConnectFailureReason::PasswordUnavailable => Self::PasswordUnavailable,
            ConnectFailureReason::AuthorizationRequired => Self::AuthorizationRequired,
            ConnectFailureReason::UnsupportedAuth => Self::UnsupportedAuth,
            ConnectFailureReason::ValidationError => Self::ValidationError,
            ConnectFailureReason::NotFound => Self::NotFound,
            ConnectFailureReason::Timeout => Self::Timeout,
            ConnectFailureReason::DhcpFailed => Self::DhcpFailed,
            ConnectFailureReason::ActivationFailed => Self::ActivationFailed,
            ConnectFailureReason::Unknown => Self::Unknown,
        }
    }
}

impl ErrorCode {
    pub(crate) fn connect_reason(self) -> Option<ConnectFailureReason> {
        Some(match self {
            Self::ValidationError => ConnectFailureReason::ValidationError,
            Self::AuthorizationRequired => ConnectFailureReason::AuthorizationRequired,
            Self::NotFound => ConnectFailureReason::NotFound,
            Self::Timeout => ConnectFailureReason::Timeout,
            Self::Cancelled | Self::ActivationFailed | Self::SubprocessFailed => {
                ConnectFailureReason::ActivationFailed
            }
            Self::SecretRequired => ConnectFailureReason::SecretRequired,
            Self::WrongPassword => ConnectFailureReason::WrongPassword,
            Self::PasswordUnavailable => ConnectFailureReason::PasswordUnavailable,
            Self::UnsupportedAuth => ConnectFailureReason::UnsupportedAuth,
            Self::DhcpFailed => ConnectFailureReason::DhcpFailed,
            Self::Conflict
            | Self::OutcomeUnknown
            | Self::NetworkmanagerUnavailable
            | Self::InternalError
            | Self::Unknown => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ErrorOperation {
    Initialize,
    ParseRequest,
    ConnectSystemBus,
    CreateDbusProxy,
    Status,
    Connectivity,
    Discovery,
    Inventory,
    Statistics,
    HotspotOperation,
    VpnOperation,
    QrOperation,
    Networks,
    BandOperation,
    Scan,
    Connect,
    Disconnect,
    ProfileOperation,
    Subscribe,
    SecretOperation,
    SerializeResponse,
    EmitEvent,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ErrorSource {
    Validation,
    Dbus,
    Io,
    Subprocess,
    Serialization,
    NetworkManager,
    Cancellation,
    Internal,
}

#[derive(Debug)]
pub(crate) enum DomainError {
    Validation(DomainErrorContext),
    Dbus(DomainErrorContext),
    Io(DomainErrorContext),
    Subprocess(DomainErrorContext),
    Serialization(DomainErrorContext),
    NetworkManager(DomainErrorContext),
    Cancellation(DomainErrorContext),
    Internal(DomainErrorContext),
}

#[derive(Debug)]
pub(crate) struct DomainErrorContext {
    code: ErrorCode,
    operation: ErrorOperation,
    message: String,
    details: Map<String, Value>,
    cause: Option<Error>,
}

impl DomainError {
    pub(crate) fn new(
        code: ErrorCode,
        operation: ErrorOperation,
        source_kind: ErrorSource,
        message: impl Into<String>,
    ) -> Self {
        let context = DomainErrorContext {
            code,
            operation,
            message: message.into(),
            details: Map::new(),
            cause: None,
        };
        match source_kind {
            ErrorSource::Validation => Self::Validation(context),
            ErrorSource::Dbus => Self::Dbus(context),
            ErrorSource::Io => Self::Io(context),
            ErrorSource::Subprocess => Self::Subprocess(context),
            ErrorSource::Serialization => Self::Serialization(context),
            ErrorSource::NetworkManager => Self::NetworkManager(context),
            ErrorSource::Cancellation => Self::Cancellation(context),
            ErrorSource::Internal => Self::Internal(context),
        }
    }

    pub(crate) fn with_detail(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.context_mut().details.insert(key.into(), value.into());
        self
    }

    pub(crate) fn with_cause(mut self, cause: Error) -> Self {
        self.context_mut().cause = Some(cause);
        self
    }

    pub(crate) fn validation(operation: ErrorOperation, error: impl fmt::Display) -> Self {
        Self::new(
            ErrorCode::ValidationError,
            operation,
            ErrorSource::Validation,
            error.to_string(),
        )
    }

    pub(crate) fn connect(reason: ConnectFailureReason, message: impl Into<String>) -> Self {
        Self::new(
            reason.into(),
            ErrorOperation::Connect,
            ErrorSource::NetworkManager,
            message,
        )
    }

    pub(crate) fn connect_from_error(
        reason: ConnectFailureReason,
        message: impl Into<String>,
        cause: Error,
    ) -> Self {
        let report = ErrorReport::from_error(&cause, ErrorOperation::Connect);
        let mut error = Self::new(
            reason.into(),
            ErrorOperation::Connect,
            report.source,
            message,
        );
        error.context_mut().details = report.details;
        error.context_mut().cause = Some(cause);
        error
    }

    pub(crate) fn internal(operation: ErrorOperation, message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::InternalError,
            operation,
            ErrorSource::Internal,
            message,
        )
    }

    pub(crate) fn cancelled(message: impl Into<String>) -> Self {
        Self::cancelled_operation(ErrorOperation::Connect, message)
    }

    pub(crate) fn cancelled_operation(
        operation: ErrorOperation,
        message: impl Into<String>,
    ) -> Self {
        Self::new(
            ErrorCode::Cancelled,
            operation,
            ErrorSource::Cancellation,
            message,
        )
    }

    pub(crate) fn timeout(operation: ErrorOperation, message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::Timeout,
            operation,
            ErrorSource::NetworkManager,
            message,
        )
    }

    /// The caller's view of a resource is stale; reload and retry.
    pub(crate) fn conflict(operation: ErrorOperation, message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::Conflict,
            operation,
            ErrorSource::Validation,
            message,
        )
    }

    pub(crate) fn not_found(operation: ErrorOperation, message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::NotFound,
            operation,
            ErrorSource::NetworkManager,
            message,
        )
    }

    pub(crate) fn code(&self) -> ErrorCode {
        self.context().code
    }

    pub(crate) fn operation(&self) -> ErrorOperation {
        self.context().operation
    }

    pub(crate) fn source_kind(&self) -> ErrorSource {
        match self {
            Self::Validation(_) => ErrorSource::Validation,
            Self::Dbus(_) => ErrorSource::Dbus,
            Self::Io(_) => ErrorSource::Io,
            Self::Subprocess(_) => ErrorSource::Subprocess,
            Self::Serialization(_) => ErrorSource::Serialization,
            Self::NetworkManager(_) => ErrorSource::NetworkManager,
            Self::Cancellation(_) => ErrorSource::Cancellation,
            Self::Internal(_) => ErrorSource::Internal,
        }
    }

    pub(crate) fn message(&self) -> &str {
        &self.context().message
    }

    pub(crate) fn details(&self) -> &Map<String, Value> {
        &self.context().details
    }

    fn context(&self) -> &DomainErrorContext {
        match self {
            Self::Validation(context)
            | Self::Dbus(context)
            | Self::Io(context)
            | Self::Subprocess(context)
            | Self::Serialization(context)
            | Self::NetworkManager(context)
            | Self::Cancellation(context)
            | Self::Internal(context) => context,
        }
    }

    fn context_mut(&mut self) -> &mut DomainErrorContext {
        match self {
            Self::Validation(context)
            | Self::Dbus(context)
            | Self::Io(context)
            | Self::Subprocess(context)
            | Self::Serialization(context)
            | Self::NetworkManager(context)
            | Self::Cancellation(context)
            | Self::Internal(context) => context,
        }
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DomainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.context().cause.as_ref().map(|cause| cause.as_ref())
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ErrorReport {
    pub(crate) code: ErrorCode,
    pub(crate) operation: ErrorOperation,
    pub(crate) source: ErrorSource,
    pub(crate) message: String,
    pub(crate) details: Map<String, Value>,
}

impl ErrorReport {
    pub(crate) fn from_error(error: &Error, fallback_operation: ErrorOperation) -> Self {
        if let Some(domain) = find_domain_error(error) {
            return Self {
                code: domain.code(),
                operation: domain.operation(),
                source: domain.source_kind(),
                message: domain.message().to_string(),
                details: domain.details().clone(),
            };
        }

        let (code, source) = classify_concrete_source(error, fallback_operation);
        Self {
            code,
            operation: fallback_operation,
            source,
            message: format!("{error:#}"),
            details: concrete_source_details(error),
        }
    }

    pub(crate) fn api_details(&self) -> Value {
        let mut details = self.details.clone();
        details.insert("operation".to_string(), json!(self.operation));
        details.insert("source".to_string(), json!(self.source));
        Value::Object(details)
    }
}

pub(crate) fn find_domain_error(error: &Error) -> Option<&DomainError> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<DomainError>())
}

pub(crate) fn ensure_domain(operation: ErrorOperation, error: Error) -> Error {
    if find_domain_error(&error).is_some() {
        return error;
    }
    let message = format!("{error:#}");
    let (code, source_kind) = classify_concrete_source(&error, operation);
    let mut domain = DomainError::new(code, operation, source_kind, message);
    domain.context_mut().details = concrete_source_details(&error);
    domain.with_cause(error).into()
}

pub(crate) fn operation_result<T>(
    operation: ErrorOperation,
    result: anyhow::Result<T>,
) -> anyhow::Result<T> {
    result.map_err(|error| ensure_domain(operation, error))
}

fn classify_concrete_source(error: &Error, operation: ErrorOperation) -> (ErrorCode, ErrorSource) {
    if let Some(classification) = classify_zbus_source(error, operation) {
        return classification;
    }
    if let Some(classification) = classify_io_source(error) {
        return classification;
    }
    if contains_json_error(error) {
        return json_source_classification(operation);
    }
    (ErrorCode::InternalError, ErrorSource::Internal)
}

fn classify_zbus_source(
    error: &Error,
    operation: ErrorOperation,
) -> Option<(ErrorCode, ErrorSource)> {
    let error = find_cause::<zbus::Error>(error)?;
    if crate::sync_dbus::is_no_runtime(error) {
        return Some((ErrorCode::InternalError, ErrorSource::Internal));
    }
    Some((zbus_error_code(error, operation), ErrorSource::Dbus))
}

fn classify_io_source(error: &Error) -> Option<(ErrorCode, ErrorSource)> {
    let error = find_cause::<io::Error>(error)?;
    let code = if error.kind() == io::ErrorKind::TimedOut {
        ErrorCode::Timeout
    } else {
        ErrorCode::InternalError
    };
    Some((code, ErrorSource::Io))
}

fn contains_json_error(error: &Error) -> bool {
    find_cause::<serde_json::Error>(error).is_some()
}

fn json_source_classification(operation: ErrorOperation) -> (ErrorCode, ErrorSource) {
    if operation == ErrorOperation::ParseRequest {
        (ErrorCode::ValidationError, ErrorSource::Validation)
    } else {
        (ErrorCode::InternalError, ErrorSource::Serialization)
    }
}

fn find_cause<E>(error: &Error) -> Option<&E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    error.chain().find_map(|cause| cause.downcast_ref::<E>())
}

fn concrete_source_details(error: &Error) -> Map<String, Value> {
    if let Some(error) = find_cause::<zbus::Error>(error) {
        return zbus_source_details(error);
    }
    if let Some(error) = find_cause::<io::Error>(error) {
        return io_source_details(error);
    }
    find_cause::<serde_json::Error>(error)
        .map(json_source_details)
        .unwrap_or_default()
}

fn zbus_source_details(error: &zbus::Error) -> Map<String, Value> {
    if let Some(name) = dbus_error_name(error) {
        return Map::from_iter([("dbus_error_name".to_string(), json!(name))]);
    }
    match error {
        zbus::Error::InputOutput(error) => io_source_details(error),
        _ => Map::from_iter([("dbus_error_kind".to_string(), json!(format!("{error:?}")))]),
    }
}

/// The name of a D-Bus error reply. zbus 6 reports the names that `fdo::Error`
/// defines (AccessDenied, ServiceUnknown, UnknownObject, ...) as `Error::FDO`;
/// every other domain, NetworkManager's included, still as `MethodError`.
fn dbus_error_name(error: &zbus::Error) -> Option<String> {
    match error {
        zbus::Error::MethodError(name, _, _) => Some(name.to_string()),
        zbus::Error::FDO(error) => Some(zbus::DBusError::name(error.as_ref()).to_string()),
        _ => None,
    }
}

fn io_source_details(error: &io::Error) -> Map<String, Value> {
    let mut details =
        Map::from_iter([("io_kind".to_string(), json!(format!("{:?}", error.kind())))]);
    if let Some(code) = error.raw_os_error() {
        details.insert("os_error".to_string(), json!(code));
    }
    details
}

fn json_source_details(error: &serde_json::Error) -> Map<String, Value> {
    Map::from_iter([
        ("line".to_string(), json!(error.line())),
        ("column".to_string(), json!(error.column())),
        (
            "json_error_category".to_string(),
            json!(format!("{:?}", error.classify()).to_lowercase()),
        ),
    ])
}

fn zbus_error_code(error: &zbus::Error, operation: ErrorOperation) -> ErrorCode {
    match error {
        _ if dbus_error_name(error)
            .as_deref()
            .is_some_and(dbus_name_is_authorization) =>
        {
            ErrorCode::AuthorizationRequired
        }
        _ if dbus_error_name(error)
            .as_deref()
            .is_some_and(dbus_name_is_not_found) =>
        {
            ErrorCode::NotFound
        }
        // NetworkManager stopped answering: the same transient condition as it
        // being absent, not an operation deadline that a caller may retry into.
        zbus::Error::InputOutput(error)
            if crate::sync_dbus::is_no_reply(error) && networkmanager_operation(operation) =>
        {
            ErrorCode::NetworkmanagerUnavailable
        }
        zbus::Error::InputOutput(error) if error.kind() == io::ErrorKind::TimedOut => {
            ErrorCode::Timeout
        }
        zbus::Error::Unsupported if operation == ErrorOperation::Connect => {
            ErrorCode::UnsupportedAuth
        }
        _ if networkmanager_operation(operation) => ErrorCode::NetworkmanagerUnavailable,
        _ => ErrorCode::InternalError,
    }
}

fn networkmanager_operation(operation: ErrorOperation) -> bool {
    matches!(
        operation,
        ErrorOperation::ConnectSystemBus
            | ErrorOperation::CreateDbusProxy
            | ErrorOperation::Status
            | ErrorOperation::Connectivity
            | ErrorOperation::Inventory
            | ErrorOperation::Statistics
            | ErrorOperation::HotspotOperation
            | ErrorOperation::VpnOperation
            | ErrorOperation::Networks
            | ErrorOperation::Scan
            | ErrorOperation::Connect
            | ErrorOperation::Disconnect
            | ErrorOperation::ProfileOperation
    )
}

fn dbus_name_is_authorization(name: &str) -> bool {
    matches!(
        name,
        "org.freedesktop.NetworkManager.Settings.PermissionDenied"
            | "org.freedesktop.NetworkManager.PermissionDenied"
            | "org.freedesktop.DBus.Error.AccessDenied"
            | "org.freedesktop.PolicyKit1.Error.Failed"
    )
}

fn dbus_name_is_not_found(name: &str) -> bool {
    matches!(
        name,
        "org.freedesktop.DBus.Error.NameHasNoOwner"
            | "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.UnknownObject"
            | "org.freedesktop.NetworkManager.UnknownConnection"
            | "org.freedesktop.NetworkManager.UnknownDevice"
    )
}

#[cfg(test)]
mod tests {
    use super::{DomainError, ErrorCode, ErrorOperation, ErrorReport, ErrorSource, ensure_domain};
    #[test]
    fn reports_preserve_typed_errors_and_classify_sources_in_operation_context() {
        let cases: [(ErrorOperation, anyhow::Error, ErrorCode, ErrorSource); 4] = [
            (
                ErrorOperation::ParseRequest,
                DomainError::validation(ErrorOperation::ParseRequest, "missing field `target`")
                    .with_detail("field", "target")
                    .into(),
                ErrorCode::ValidationError,
                ErrorSource::Validation,
            ),
            (
                ErrorOperation::Networks,
                std::io::Error::new(std::io::ErrorKind::TimedOut, "arbitrary").into(),
                ErrorCode::Timeout,
                ErrorSource::Io,
            ),
            (
                ErrorOperation::Status,
                zbus::Error::Failure("arbitrary".into()).into(),
                ErrorCode::NetworkmanagerUnavailable,
                ErrorSource::Dbus,
            ),
            (
                ErrorOperation::EmitEvent,
                zbus::Error::Failure("NetworkManager D-Bus timeout".into()).into(),
                ErrorCode::InternalError,
                ErrorSource::Dbus,
            ),
        ];
        for (operation, error, code, source) in cases {
            let report =
                ErrorReport::from_error(&ensure_domain(operation, error), ErrorOperation::Unknown);
            assert_eq!(report.code, code, "{operation:?}");
            assert_eq!(report.operation, operation);
            assert_eq!(report.source, source);
            if operation == ErrorOperation::ParseRequest {
                assert_eq!(report.details["field"], "target");
            }
        }
    }

    #[test]
    fn a_connection_built_off_the_runtime_is_an_internal_error() {
        // No Tokio runtime on this test thread; build fails before any I/O.
        let error = crate::sync_dbus::connection::Builder::system()
            .build()
            .map(drop)
            .unwrap_err();
        assert!(crate::sync_dbus::is_no_runtime(&error));
        for operation in [ErrorOperation::Connect, ErrorOperation::Status] {
            let report = ErrorReport::from_error(
                &ensure_domain(operation, error.clone().into()),
                ErrorOperation::Unknown,
            );
            assert_eq!(report.code, ErrorCode::InternalError, "{operation:?}");
            assert_eq!(report.source, ErrorSource::Internal, "{operation:?}");
        }
    }

    #[test]
    fn fdo_named_error_replies_keep_their_dbus_classification() {
        // zbus 6 delivers these replies as Error::FDO instead of MethodError.
        use zbus::fdo::Error as Fdo;
        for (error, code, name) in [
            (
                Fdo::AccessDenied("denied".into()),
                ErrorCode::AuthorizationRequired,
                "org.freedesktop.DBus.Error.AccessDenied",
            ),
            (
                Fdo::ServiceUnknown("absent".into()),
                ErrorCode::NotFound,
                "org.freedesktop.DBus.Error.ServiceUnknown",
            ),
            (
                Fdo::UnknownObject("gone".into()),
                ErrorCode::NotFound,
                "org.freedesktop.DBus.Error.UnknownObject",
            ),
        ] {
            let error = zbus::Error::FDO(Box::new(error));
            let report = ErrorReport::from_error(
                &ensure_domain(ErrorOperation::Status, error.into()),
                ErrorOperation::Unknown,
            );
            assert_eq!(report.code, code, "{name}");
            assert_eq!(report.source, ErrorSource::Dbus);
            assert_eq!(report.details["dbus_error_name"], name);
        }
    }
}
