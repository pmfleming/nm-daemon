//! Direct in-process ingress to the same object exported on D-Bus. No proxy.
#[cfg(test)]
mod tests;
use super::{DBUS_OBJECT_PATH, NmDaemonInterface};
use anyhow::Result;
use shelllist_daemon_tokio::{
    JsonlListener, JsonlSocketConfig, SocketSession, TextJsonlService, TextService,
};
use std::sync::Arc;
use zbus::object_server::InterfaceRef;

/// Parameters reach `call_owned` as the client's text and its reply text is
/// written as is: the socket adds no JSON round trip of its own.
pub(super) struct Service {
    interface: InterfaceRef<NmDaemonInterface>,
}
impl Service {
    /// The interface must already be exported; it is resolved once, not per call.
    pub(super) async fn new(connection: &zbus::Connection) -> Result<TextService<Self>> {
        let interface = connection
            .object_server()
            .interface::<_, NmDaemonInterface>(DBUS_OBJECT_PATH)
            .await?;
        Ok(TextService(Self { interface }))
    }
}
impl TextJsonlService for Service {
    async fn call(
        &self,
        session: &SocketSession,
        method: &str,
        params_json: &str,
    ) -> Result<String> {
        let daemon = self.interface.get().await;
        Ok(daemon
            .call_owned(
                method,
                params_json,
                Some(session.owner().into()),
                session.clone().into(),
            )
            .await)
    }
    async fn subscribe(&self, session: &SocketSession, streams: Vec<String>) -> Result<String> {
        let daemon = self.interface.get().await;
        Ok(daemon
            .subscribe_owned(
                streams,
                Some(session.owner().into()),
                session.clone().into(),
            )
            .await)
    }
    async fn cancel(&self, session: &SocketSession, id: &str) -> Result<String> {
        let daemon = self.interface.get().await;
        Ok(daemon
            .cancel_owned(id, Some(session.owner().into()), session.clone().into())
            .await)
    }
    async fn disconnected(&self, session: &SocketSession) {
        let daemon = self.interface.get().await;
        // Idempotent, owner-scoped task cancellation, activation abort, health
        // feedback and subscription cleanup. Also repeated after late work.
        daemon.runtime.drop_owner(session.owner().into()).await;
    }
}

pub(super) async fn listen(
    connection: zbus::Connection,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .ok_or_else(|| anyhow::anyhow!("XDG_RUNTIME_DIR is required for the NM socket"))?;
    let listener = JsonlListener::bind(std::path::Path::new(&runtime), "nm-daemon").await?;
    listener
        .serve(
            Arc::new(Service::new(&connection).await?),
            crate::client::NmCorrelation,
            JsonlSocketConfig::default(),
            stop,
        )
        .await
}
