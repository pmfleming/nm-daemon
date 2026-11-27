//! A failed wait is not evidence that an effect was never dispatched.
use std::io;

use anyhow::Result;
use futures::StreamExt;
use serde_json::{Value, json};
use zbus::message::Type;
use zbus::{Message, MessageStream, Proxy, names::OwnedUniqueName};

use super::parse_response;
use crate::error::{DomainError, ErrorCode, ErrorSource};
use crate::protocol::{DBUS_INTERFACE, DBUS_OBJECT_PATH, Method, Stream};

pub(super) struct Reply {
    pub body: String,
    pub owner: Option<OwnedUniqueName>,
}

/// None is reserved for a broker-authenticated pre-dispatch failure. Never
/// infer safety from timeout text, a preflight owner lookup, or a daemon error.
pub(super) async fn call(proxy: &Proxy<'_>, method: Method, params: &str) -> Result<Option<Reply>> {
    match call_keeping_error_reply(proxy, &(method.as_str(), params)).await {
        Ok(message) if message.message_type() == Type::MethodReturn => Ok(Some(Reply {
            body: message
                .body()
                .deserialize::<String>()
                .map_err(|error| unknown(method, None, error.into()))?,
            owner: message
                .header()
                .sender()
                .map(|owner| owner.to_owned().into()),
        })),
        Ok(error) if not_dispatched(&error) => {
            tracing::debug!(%method, "session bus could not dispatch daemon call; direct fallback is safe");
            Ok(None)
        }
        Ok(error) => Err(unknown(method, None, zbus::Error::from(error).into())),
        Err(error) => Err(unknown(method, None, error.into())),
    }
}

/// `Proxy::call_method`, except that an error reply comes back as the message.
/// zbus 6 turns a reply named by `fdo::Error` (ServiceUnknown, NameHasNoOwner)
/// into `Error::FDO`, which no longer carries the sender `not_dispatched` checks.
/// The connection's method timeout still applies, as it does to `call_method`.
async fn call_keeping_error_reply<B>(proxy: &Proxy<'_>, body: &B) -> zbus::Result<Message>
where
    B: serde::Serialize + zbus::DynamicType,
{
    let connection = proxy.connection();
    let mut call = Message::method_call(proxy.path(), "Call")
        .destination(proxy.destination())
        .interface(proxy.interface());
    if let Some(sender) = connection.unique_name() {
        call = call.sender(sender);
    }
    let call = call.build(body)?;
    let serial = call.primary_header().serial_num();
    // Subscribed before sending, so the reply cannot arrive unobserved.
    let mut messages = MessageStream::from(connection);
    connection.send(&call).await?;
    let reply = async {
        while let Some(message) = messages.next().await {
            let message = message?;
            if matches!(message.message_type(), Type::MethodReturn | Type::Error)
                && message.header().reply_serial() == Some(serial)
            {
                return Ok(message);
            }
        }
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "socket closed").into())
    };
    match connection.method_timeout() {
        Some(timeout) => tokio::time::timeout(timeout, reply)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out"))?,
        None => reply.await,
    }
}

fn not_dispatched(reply: &Message) -> bool {
    let header = reply.header();
    header
        .sender()
        .is_some_and(|sender| sender.as_str() == "org.freedesktop.DBus")
        && header.error_name().is_some_and(|name| {
            matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.NameHasNoOwner"
            )
        })
}

pub(super) fn unknown(
    method: Method,
    request_id: Option<&str>,
    cause: anyhow::Error,
) -> anyhow::Error {
    let mut error = DomainError::new(
        ErrorCode::OutcomeUnknown,
        method.spec().operation,
        ErrorSource::Dbus,
        "Daemon command outcome unknown; command was not retried. Check current network state before trying again.",
    )
    .with_detail("method", method.as_str())
    .with_detail("retryable", false)
    .with_cause(cause);
    if let Some(request_id) = request_id {
        error = error.with_detail("request_id", request_id);
    }
    error.into()
}

/// Wi-Fi connect retains terminal results. Read once on the original caller's
/// connection, pinned to the daemon that acknowledged the operation. A new
/// daemon can reuse request IDs, so the well-known destination is unsafe here.
pub(super) async fn recover_terminal(
    proxy: &Proxy<'_>,
    method: Method,
    stream: Stream,
    request_id: &str,
    owner: Option<&OwnedUniqueName>,
) -> Option<Value> {
    if method != Method::WifiConnectTarget {
        return None;
    }
    let owner = owner?;
    let recovery = Proxy::new(
        proxy.connection(),
        owner.as_str(),
        DBUS_OBJECT_PATH,
        DBUS_INTERFACE,
    )
    .await
    .ok()?;
    let params = json!({ "request_id": request_id }).to_string();
    let response: String = recovery
        .call("Call", &(Method::OperationStatus.as_str(), params))
        .await
        .ok()?;
    let response = parse_response(&response).ok()?;
    let status = response.pointer("/data/result")?;
    let event = status.get("event")?;
    (response["ok"] == true
        && status["request_id"] == request_id
        && status["status"] == "finished"
        && status["stream"] == stream.as_str()
        && event["protocol"] == crate::output::API_PROTOCOL
        && event["version"] == crate::output::API_VERSION
        && event["request_id"] == request_id
        && event["stream"] == stream.as_str()
        && matches!(
            event["event"].as_str(),
            Some("succeeded" | "failed" | "cancelled")
        ))
    .then(|| event.clone())
}
