use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use shelllist_daemon_core::{ApiError, Correlation, wire::Event};
// Keep existing domain-worker signatures; this destination is transport-neutral.
use shelllist_daemon_tokio::EventEmitter as SignalEmitter;

use crate::error::{DomainError, ErrorCode, ErrorOperation, ErrorReport, best_effort};
use crate::output::api_data_value;
use crate::protocol::{Method, Stream};

pub(crate) fn event_value(
    stream: Stream,
    request_id: Option<&str>,
    event: &str,
    mut data: Value,
) -> Value {
    let mut error = None;
    if let Some(code) = data.get("code").and_then(Value::as_str) {
        error = Some(
            ApiError::new(code, data["message"].as_str().unwrap_or("Operation failed"))
                .with_details(data["details"].clone()),
        );
    }
    // Correlation is envelope-owned. Domain IDs must not override it.
    if let Some(object) = data.as_object_mut() {
        object.remove("request_id");
    }
    let mut envelope = Event::new(
        crate::output::API,
        stream.as_str(),
        event,
        request_id.map_or(Correlation::None, Correlation::Request),
        data,
    );
    if let Some(error) = error {
        envelope = envelope.with_error(error);
    }
    envelope.into_value().expect("NM event is JSON")
}

pub(crate) fn subscription_event_value(
    stream: Stream,
    subscription_id: &str,
    event: &str,
    data: Value,
) -> Value {
    Event::new(
        crate::output::API,
        stream.as_str(),
        event,
        Correlation::Subscription(subscription_id),
        data,
    )
    .into_value()
    .expect("NM subscription event is JSON")
}

pub(crate) fn emit_subscription_event_nonfatal(
    emitter: &SignalEmitter<'_>,
    stream: Stream,
    subscription_id: &str,
    event: &str,
    data: Value,
) {
    let value = subscription_event_value(stream, subscription_id, event, data);
    best_effort(
        format!("failed to emit subscription event {stream}.{event}"),
        || emit_prepared_event(emitter, stream, value),
    );
}

pub(crate) fn emit_json_event(
    emitter: &SignalEmitter<'_>,
    stream: Stream,
    request_id: Option<&str>,
    event: &str,
    data: Value,
) -> Result<()> {
    emit_prepared_event(
        emitter,
        stream,
        event_value(stream, request_id, event, data),
    )
}

/// Stored operation results are already envelopes; never wrap them a second time.
pub(crate) fn emit_prepared_event(
    emitter: &SignalEmitter<'_>,
    stream: Stream,
    value: Value,
) -> Result<()> {
    let event = value["event"].as_str().unwrap_or("");
    if !stream.spec().events.contains(&event) {
        return Err(DomainError::internal(
            ErrorOperation::EmitEvent,
            format!("event '{event}' is not registered for stream '{stream}'"),
        )
        .with_detail("stream", stream.as_str())
        .with_detail("event", event)
        .into());
    }
    crate::daemon::emit_event_signal(emitter, stream, value)
}

pub(crate) fn emit_json_event_nonfatal(
    emitter: &SignalEmitter<'_>,
    stream: Stream,
    request_id: Option<&str>,
    event: &str,
    data: Value,
) {
    best_effort(
        format!("failed to emit registered JSON event {stream}.{event}"),
        || emit_json_event(emitter, stream, request_id, event, data),
    );
}

pub(crate) fn started_response(
    method: Method,
    stream: Stream,
    request_id: &str,
    message: &str,
    mut details: Value,
) -> Result<Value> {
    let object = details.as_object_mut().ok_or_else(|| {
        DomainError::internal(
            ErrorOperation::SerializeResponse,
            "operation start response details must be a JSON object",
        )
    })?;
    object.insert("status".into(), json!("started"));
    object.insert("request_id".into(), json!(request_id));
    object.insert("stream".into(), json!(stream));
    object.insert("message".into(), json!(message));
    api_data_value(
        method.spec().response_key,
        &details,
        "serialize operation start response JSON",
    )
}

pub(crate) struct OperationEvents<'a, 'e> {
    emitter: &'a SignalEmitter<'e>,
    stream: Stream,
    request_id: &'a str,
}

impl<'a, 'e> OperationEvents<'a, 'e> {
    pub(crate) fn new(emitter: &'a SignalEmitter<'e>, stream: Stream, request_id: &'a str) -> Self {
        Self {
            emitter,
            stream,
            request_id,
        }
    }

    pub(crate) fn event(&self, event: &str, data: Value) {
        emit_json_event_nonfatal(
            self.emitter,
            self.stream,
            Some(self.request_id),
            event,
            data,
        );
    }

    pub(crate) fn phase(&self, event: &str, phase: &str) {
        self.event(
            event,
            json!({ "request_id": self.request_id, "phase": phase }),
        );
    }

    pub(crate) fn succeeded(&self, result: &impl Serialize) {
        self.event(
            "succeeded",
            json!({ "request_id": self.request_id, "phase": "complete", "result": result }),
        );
    }

    pub(crate) fn cancelled(&self, message: &str) {
        self.event(
            "cancelled",
            json!({ "request_id": self.request_id, "phase": "cancelled", "message": message }),
        );
    }

    /// Publish an operation's terminal event. A success that lands after
    /// cancellation is rolled back first and reported as cancelled.
    pub(crate) fn finish<T: Serialize>(
        &self,
        result: Result<T>,
        cancellation: &std::sync::atomic::AtomicBool,
        rollback: impl FnOnce(&T),
        operation: ErrorOperation,
        cancellation_message: &str,
    ) {
        match result {
            Ok(result) if cancellation.load(std::sync::atomic::Ordering::Relaxed) => {
                rollback(&result);
                self.cancelled(cancellation_message);
            }
            Ok(result) => self.succeeded(&result),
            Err(error) => self.error(&error, operation, cancellation_message),
        }
    }

    pub(crate) fn error(
        &self,
        error: &anyhow::Error,
        operation: ErrorOperation,
        cancellation_message: &str,
    ) {
        let report = ErrorReport::from_error(error, operation);
        if report.code == ErrorCode::Cancelled {
            tracing::info!(request_id = self.request_id, stream = %self.stream, "emitting operation cancellation");
            self.cancelled(cancellation_message);
        } else {
            tracing::warn!(
                request_id = self.request_id,
                stream = %self.stream,
                code = ?report.code,
                message = %report.message,
                "emitting operation failure"
            );
            self.event(
                "failed",
                json!({
                    "request_id": self.request_id,
                    "phase": "failed",
                    "code": report.code,
                    "message": report.message,
                    "details": report.api_details(),
                }),
            );
        }
    }
}
