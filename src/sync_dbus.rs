//! Synchronous access to async zbus for the code that runs on blocking threads.
//!
//! zbus 6 has no blocking API. NetworkManager work deliberately runs on the
//! daemon's bounded blocking lanes (Tokio `spawn_blocking` threads) and in the
//! CLI's blocking command task, where it holds std locks and condvars across
//! D-Bus round trips. These wrappers keep that code synchronous.
//!
//! A [`Connection`] remembers the Tokio runtime current when it was built, and
//! every call is `Handle::block_on` on that runtime. The connection's socket and
//! dispatch tasks keep running on that runtime's workers; the calling thread
//! only waits for the reply. This is not `zbus::block_on`, whose single-threaded
//! runtime would only make progress while some thread is inside it. Tokio panics
//! if a call is made from inside an async task, as zbus 5's blocking API did, so
//! a misplaced call fails loudly instead of stalling a worker.
use std::future::Future;
use std::{fmt, io};

use serde::{Serialize, de::DeserializeOwned};
use tokio::runtime::Handle;
use zbus::names::{BusName, InterfaceName, MemberName};
use zbus::{ObjectPath, OwnedGuid};

/// A connection was built off a Tokio runtime thread. This is a bug in the
/// caller, never a D-Bus, NetworkManager or authentication condition, so
/// `error.rs` reports it as an internal error.
#[derive(Debug)]
pub(crate) struct NoRuntime;
impl fmt::Display for NoRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sync D-Bus connection built outside a Tokio runtime")
    }
}
impl std::error::Error for NoRuntime {}

pub(crate) fn is_no_runtime(error: &zbus::Error) -> bool {
    matches!(
        error,
        zbus::Error::InputOutput(error)
            if error.get_ref().is_some_and(|inner| inner.is::<NoRuntime>())
    )
}

fn current_runtime() -> zbus::Result<Handle> {
    Handle::try_current().map_err(|_| io::Error::other(NoRuntime).into())
}

#[derive(Clone, Debug)]
pub(crate) struct Connection {
    inner: zbus::Connection,
    runtime: Handle,
}

impl Connection {
    pub(crate) fn system() -> zbus::Result<Self> {
        connection::Builder::system().build()
    }

    pub(crate) fn inner(&self) -> &zbus::Connection {
        &self.inner
    }

    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    pub(crate) fn runtime(&self) -> &Handle {
        &self.runtime
    }

    pub(crate) fn server_guid(&self) -> &OwnedGuid {
        self.inner.server_guid()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Proxy<'a> {
    inner: zbus::Proxy<'a>,
    runtime: Handle,
}

impl<'a> Proxy<'a> {
    pub(crate) fn new<D, P, I>(
        connection: &Connection,
        destination: D,
        path: P,
        interface: I,
    ) -> zbus::Result<Self>
    where
        D: TryInto<BusName<'a>>,
        P: TryInto<ObjectPath<'a>>,
        I: TryInto<InterfaceName<'a>>,
        D::Error: Into<zbus::Error>,
        P::Error: Into<zbus::Error>,
        I::Error: Into<zbus::Error>,
    {
        proxy::Builder::new(connection)
            .destination(destination)
            .path(path)
            .interface(interface)
            .build()
    }

    pub(crate) fn into_inner(self) -> zbus::Proxy<'a> {
        self.inner
    }

    pub(crate) fn get_property<T>(&self, name: &str) -> zbus::Result<T>
    where
        T: DeserializeOwned + zbus::Type,
    {
        self.runtime.block_on(self.inner.get_property(name))
    }

    pub(crate) fn set_property<T>(&self, name: &str, value: T) -> zbus::fdo::Result<()>
    where
        T: Serialize + zbus::Type,
    {
        self.runtime.block_on(self.inner.set_property(name, value))
    }

    pub(crate) fn call<'m, M, B, R>(&self, method: M, body: &B) -> zbus::Result<R>
    where
        M: TryInto<MemberName<'m>>,
        M::Error: Into<zbus::Error>,
        B: Serialize + zbus::DynamicType,
        R: for<'d> zbus::wire::DynamicDeserialize<'d>,
    {
        self.runtime.block_on(self.inner.call(method, body))
    }
}

pub(crate) mod connection {
    use super::{Connection, current_runtime};

    #[must_use]
    pub(crate) struct Builder<'a>(pub(super) zbus::connection::Builder<'a>);

    impl Builder<'_> {
        pub(crate) fn system() -> Self {
            Self(zbus::connection::Builder::system())
        }

        /// The connection runs on the Tokio runtime current on this thread.
        pub(crate) fn build(self) -> zbus::Result<Connection> {
            let runtime = current_runtime()?;
            let inner = runtime.block_on(self.0.build())?;
            Ok(Connection { inner, runtime })
        }
    }
}

pub(crate) mod proxy {
    use tokio::runtime::Handle;
    use zbus::names::{BusName, InterfaceName};
    use zbus::proxy::CacheProperties;

    use super::{Connection, Proxy};

    #[must_use]
    pub(crate) struct Builder<'a> {
        inner: zbus::proxy::Builder<'a, zbus::Proxy<'a>>,
        runtime: Handle,
    }

    impl<'a> Builder<'a> {
        pub(crate) fn new(connection: &Connection) -> Self {
            Self {
                inner: zbus::proxy::Builder::new(connection.inner()),
                runtime: connection.runtime().clone(),
            }
        }

        pub(crate) fn destination<D>(self, destination: D) -> Self
        where
            D: TryInto<BusName<'a>>,
            D::Error: Into<zbus::Error>,
        {
            Self {
                inner: self.inner.destination(destination),
                ..self
            }
        }

        pub(crate) fn path<P>(self, path: P) -> Self
        where
            P: TryInto<zbus::ObjectPath<'a>>,
            P::Error: Into<zbus::Error>,
        {
            Self {
                inner: self.inner.path(path),
                ..self
            }
        }

        pub(crate) fn interface<I>(self, interface: I) -> Self
        where
            I: TryInto<InterfaceName<'a>>,
            I::Error: Into<zbus::Error>,
        {
            Self {
                inner: self.inner.interface(interface),
                ..self
            }
        }

        pub(crate) fn cache_properties(self, cache: CacheProperties) -> Self {
            Self {
                inner: self.inner.cache_properties(cache),
                ..self
            }
        }

        pub(crate) fn build(self) -> zbus::Result<Proxy<'a>> {
            let inner = self.runtime.block_on(self.inner.build())?;
            Ok(Proxy {
                inner,
                runtime: self.runtime,
            })
        }
    }
}

pub(crate) mod fdo {
    use zbus::names::{BusName, OwnedUniqueName};

    use super::Connection;

    pub(crate) struct DBusProxy<'c> {
        inner: zbus::fdo::DBusProxy<'static>,
        connection: &'c Connection,
    }

    impl<'c> DBusProxy<'c> {
        pub(crate) fn new(connection: &'c Connection) -> zbus::Result<Self> {
            let inner = connection.block_on(zbus::fdo::DBusProxy::new(connection.inner()))?;
            Ok(Self { inner, connection })
        }

        pub(crate) fn get_name_owner(
            &self,
            name: BusName<'_>,
        ) -> zbus::fdo::Result<OwnedUniqueName> {
            self.connection.block_on(self.inner.get_name_owner(name))
        }
    }
}

#[cfg(test)]
pub(crate) use test_support::SignalIterator;

/// What only the test fixtures drive synchronously.
#[cfg(test)]
mod test_support {
    use futures::StreamExt;
    use zbus::names::{MemberName, OwnedUniqueName, WellKnownName};
    use zbus::object_server::Interface;

    use super::{Connection, Proxy, connection, current_runtime};

    impl Connection {
        /// Wrap a connection that runs on the current Tokio runtime.
        pub(crate) fn from_async(inner: zbus::Connection) -> zbus::Result<Self> {
            Ok(Self {
                inner,
                runtime: current_runtime()?,
            })
        }

        pub(crate) fn unique_name(&self) -> Option<&OwnedUniqueName> {
            self.inner.unique_name()
        }

        pub(crate) fn request_name<'w, W>(&self, name: W) -> zbus::Result<()>
        where
            W: TryInto<WellKnownName<'w>>,
            W::Error: Into<zbus::Error>,
        {
            self.block_on(self.inner.request_name(name))
        }

        pub(crate) fn release_name<'w, W>(&self, name: W) -> zbus::Result<bool>
        where
            W: TryInto<WellKnownName<'w>>,
            W::Error: Into<zbus::Error>,
        {
            self.block_on(self.inner.release_name(name))
        }

        pub(crate) fn close(self) -> zbus::Result<()> {
            self.runtime.block_on(self.inner.close())
        }

        pub(crate) fn object_server(&self) -> ObjectServer<'_> {
            ObjectServer {
                inner: self.inner.object_server(),
                connection: self,
            }
        }
    }

    pub(crate) struct ObjectServer<'c> {
        inner: &'c zbus::ObjectServer,
        connection: &'c Connection,
    }

    impl ObjectServer<'_> {
        /// `Some` hands `iface` back when the path already had an interface of its name.
        pub(crate) fn at<'p, P, I>(&self, path: P, iface: I) -> zbus::Result<Option<I>>
        where
            I: Interface,
            P: TryInto<zbus::ObjectPath<'p>>,
            P::Error: Into<zbus::Error>,
        {
            self.connection.block_on(self.inner.at(path, iface))
        }

        pub(crate) fn remove<'p, I, P>(&self, path: P) -> zbus::Result<bool>
        where
            I: Interface,
            P: TryInto<zbus::ObjectPath<'p>>,
            P::Error: Into<zbus::Error>,
        {
            self.connection.block_on(self.inner.remove::<I, P>(path))
        }
    }

    impl<'a> Proxy<'a> {
        pub(crate) fn inner(&self) -> &zbus::Proxy<'a> {
            &self.inner
        }

        pub(crate) fn receive_signal<'m, M>(&self, signal: M) -> zbus::Result<SignalIterator<'m>>
        where
            M: TryInto<MemberName<'m>>,
            M::Error: Into<zbus::Error>,
        {
            let stream = self.runtime.block_on(self.inner.receive_signal(signal))?;
            Ok(SignalIterator {
                stream,
                runtime: self.runtime.clone(),
            })
        }
    }

    /// Blocks for each signal. Ends once the connection closes.
    pub(crate) struct SignalIterator<'m> {
        stream: zbus::proxy::SignalStream<'m>,
        runtime: tokio::runtime::Handle,
    }

    impl Iterator for SignalIterator<'_> {
        type Item = zbus::Message;

        fn next(&mut self) -> Option<Self::Item> {
            self.runtime.block_on(self.stream.next())
        }
    }

    impl<'a> connection::Builder<'a> {
        pub(crate) fn address<A>(address: A) -> Self
        where
            A: TryInto<zbus::Address>,
            A::Error: Into<zbus::Error>,
        {
            Self(zbus::connection::Builder::address(address))
        }

        pub(crate) fn method_timeout(self, timeout: std::time::Duration) -> Self {
            Self(self.0.method_timeout(timeout))
        }

        pub(crate) fn name<W>(self, name: W) -> Self
        where
            W: TryInto<WellKnownName<'a>>,
            W::Error: Into<zbus::Error>,
        {
            Self(self.0.name(name))
        }

        pub(crate) fn serve_at<P, I>(self, path: P, iface: I) -> Self
        where
            I: Interface,
            P: TryInto<zbus::ObjectPath<'a>>,
            P::Error: Into<zbus::Error>,
        {
            Self(self.0.serve_at(path, iface))
        }
    }
}
