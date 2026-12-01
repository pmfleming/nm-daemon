use std::os::unix::net::UnixStream;

pub(crate) mod bus;
pub(crate) mod performance;
pub(crate) mod workflows;

use crate::sync_dbus::Connection;
use zbus::Guid;

struct TestEndpoint;

#[zbus::interface(name = "org.laufan.NmDaemon.TestEndpoint")]
impl TestEndpoint {
    fn echo(&self, value: u32) -> u32 {
        value
    }
}

pub(crate) struct TestPeer {
    pub(crate) server: Connection,
    pub(crate) client: Connection,
    _runtime: tokio::runtime::Runtime,
}

impl TestPeer {
    pub(crate) fn on_bus(bus: &bus::TestBus) -> anyhow::Result<Self> {
        let runtime = tokio::runtime::Runtime::new()?;
        let (server, client) = {
            let _entered = runtime.enter();
            (bus.connect()?, bus.connect()?)
        };
        server.request_name(crate::nm::NM_DEST)?;
        Ok(Self {
            server,
            client,
            _runtime: runtime,
        })
    }

    pub(crate) fn new(server_name: &str, client_name: &str) -> Self {
        let (server_socket, client_socket) =
            UnixStream::pair().expect("create test peer socket pair");
        server_socket
            .set_nonblocking(true)
            .expect("configure test server socket");
        client_socket
            .set_nonblocking(true)
            .expect("configure test client socket");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build test peer Tokio runtime");
        let guid = Guid::generate();

        // Build both authenticated ends concurrently: each side waits for the
        // peer's D-Bus handshake. A real Unix socket also exercises zbus's
        // production transport instead of the release-build-sensitive in-memory channel.
        // Bootstrap both object servers with serve_at: Builder::build waits for
        // their method-call subscriptions before starting the socket readers.
        // Lazy object_server().at() alone can lose the first request if the
        // reader runs before the dispatch task has subscribed (zbus 5.16).
        let server = zbus::connection::Builder::unix_stream(server_socket)
            .server(guid)
            .p2p()
            .unique_name(server_name)
            .serve_at("/", TestEndpoint)
            .build();
        let client = zbus::connection::Builder::unix_stream(client_socket)
            .p2p()
            .unique_name(client_name)
            .serve_at("/", TestEndpoint)
            .build();
        let (server, client) = runtime
            .block_on(async { tokio::try_join!(server, client) })
            .expect("build test peer connections");
        let _entered = runtime.enter();
        let server = Connection::from_async(server).expect("wrap test peer server");
        let client = Connection::from_async(client).expect("wrap test peer client");
        drop(_entered);

        Self {
            server,
            client,
            _runtime: runtime,
        }
    }
}

/// A P2P signal emitter and the stream receiving what it emits; both
/// connections stay alive with the returned stream.
pub(crate) async fn p2p_signal_capture() -> (
    zbus::object_server::SignalEmitter<'static>,
    zbus::MessageStream,
    zbus::Connection,
) {
    use zbus::connection::Builder;
    let (server, client) = UnixStream::pair().unwrap();
    let (server, client) = tokio::try_join!(
        Builder::unix_stream(server)
            .server(Guid::generate())
            .p2p()
            .build(),
        Builder::unix_stream(client).p2p().build(),
    )
    .unwrap();
    let emitter =
        zbus::object_server::SignalEmitter::new(&server, crate::protocol::DBUS_OBJECT_PATH)
            .unwrap()
            .into_owned();
    (emitter, zbus::MessageStream::from(&client), server)
}

/// The next `count` daemon `Event` signal payloads, all on `stream`.
pub(crate) async fn next_events(
    events: &mut zbus::MessageStream,
    stream: &str,
    count: usize,
) -> Vec<serde_json::Value> {
    use futures::StreamExt;
    let collect = async {
        let mut values = Vec::new();
        while values.len() < count {
            let message = events.next().await.unwrap().unwrap();
            if message
                .header()
                .member()
                .is_some_and(|name| name.as_str() == "Event")
            {
                let (actual, body): (String, String) = message.body().deserialize().unwrap();
                assert_eq!(actual, stream);
                values.push(serde_json::from_str(&body).unwrap());
            }
        }
        values
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), collect)
        .await
        .unwrap()
}
