//! Ask DNS servers one question and report which of them reply at all.
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};

const DNS_PORT: u16 = 53;
const RESEND: Duration = Duration::from_millis(750);
const HEADER_LEN: usize = 12;

/// Where the servers live: queries never leave through another interface, such
/// as a wired link or VPN that could make a dead Wi-Fi resolver look alive.
pub(crate) struct Link<'a> {
    pub(crate) interface: &'a str,
    pub(crate) index: u32,
}

impl Link<'_> {
    fn address(&self, ip: IpAddr) -> SocketAddr {
        match ip {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => {
                SocketAddrV6::new(ip, DNS_PORT, 0, self.index).into()
            }
            ip => SocketAddr::new(ip, DNS_PORT),
        }
    }

    /// The first server to reply within `wait`, whatever its answer says.
    pub(crate) async fn first_reply(
        &self,
        servers: &[IpAddr],
        name: &str,
        wait: Duration,
    ) -> Result<Option<IpAddr>> {
        let addresses = servers
            .iter()
            .map(|ip| self.address(*ip))
            .collect::<Vec<_>>();
        Ok(first_reply(self.interface, &addresses, name, wait)
            .await?
            .map(|address| address.ip()))
    }
}

async fn first_reply(
    interface: &str,
    servers: &[SocketAddr],
    name: &str,
    wait: Duration,
) -> Result<Option<SocketAddr>> {
    let deadline = Instant::now() + wait;
    let mut queries = FuturesUnordered::new();
    for server in servers {
        let query = Query::new(name)?;
        // A probe that cannot be sent on this link proves nothing about the server.
        let socket = bind(interface, *server)
            .await
            .with_context(|| format!("open DNS probe on {interface}"))?;
        queries.push(async move {
            match timeout_at(deadline, query.reply(&socket, *server)).await {
                Ok(()) => Some(*server),
                Err(_) => None,
            }
        });
    }
    while let Some(replied) = queries.next().await {
        if replied.is_some() {
            return Ok(replied);
        }
    }
    Ok(None)
}

async fn bind(interface: &str, server: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0_u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.bind_device(Some(interface.as_bytes()))?;
    Ok(socket)
}

struct Query {
    id: [u8; 2],
    packet: Vec<u8>,
}

impl Query {
    fn new(name: &str) -> Result<Self> {
        let id: [u8; 2] = crate::random::random_bytes(2)?
            .try_into()
            .expect("two random bytes");
        let mut packet = Vec::with_capacity(HEADER_LEN + name.len() + 6);
        packet.extend(id);
        // Recursion desired, one question.
        packet.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.trim_end_matches('.').split('.') {
            ensure!(
                (1..=63).contains(&label.len()) && label.is_ascii(),
                "DNS probe name is not a host name"
            );
            packet.push(label.len() as u8);
            packet.extend(label.as_bytes());
        }
        // Root label, type A, class IN.
        packet.extend([0, 0, 1, 0, 1]);
        Ok(Self { id, packet })
    }

    fn answered_by(&self, reply: &[u8]) -> bool {
        reply.len() >= HEADER_LEN && reply[..2] == self.id && reply[2] & 0x80 != 0
    }

    /// Resolves once `server` replies. Send and receive errors (unreachable,
    /// refused) mean no reply yet; the caller's deadline ends the wait.
    async fn reply(&self, socket: &UdpSocket, server: SocketAddr) {
        let mut buffer = [0_u8; 1500];
        loop {
            let _ = socket.send_to(&self.packet, server).await;
            let resend = Instant::now() + RESEND;
            while let Some(left) = resend.checked_duration_since(Instant::now()) {
                match timeout(left, socket.recv_from(&mut buffer)).await {
                    Ok(Ok((length, from)))
                        if from.ip() == server.ip()
                            && from.port() == server.port()
                            && self.answered_by(&buffer[..length]) =>
                    {
                        return;
                    }
                    Ok(Ok(_)) => {}
                    // Do not spin on an error that repeats at once.
                    Ok(Err(_)) => tokio::time::sleep_until(resend).await,
                    Err(_) => break,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, HEADER_LEN, Query, SocketAddr, UdpSocket, first_reply};

    async fn server(reply: impl Fn(Vec<u8>) -> Vec<u8> + Send + 'static) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 1500];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let reply = reply(buffer[..length].to_vec());
                if !reply.is_empty() {
                    socket.send_to(&reply, from).await.unwrap();
                }
            }
        });
        address
    }

    #[test]
    fn a_question_is_one_recursive_a_lookup() {
        let query = Query::new("nmcheck.gnome.org").unwrap();
        assert_eq!(query.packet[..2], query.id);
        assert_eq!(query.packet[2..HEADER_LEN], [1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &query.packet[HEADER_LEN..],
            b"\x07nmcheck\x05gnome\x03org\x00\x00\x01\x00\x01"
        );
        for name in ["", "a..b", "caf\u{e9}.example"] {
            assert!(Query::new(name).is_err(), "{name}");
        }
    }

    #[tokio::test]
    async fn any_genuine_reply_counts_and_silence_or_noise_does_not() {
        let wait = Duration::from_millis(400);
        let silent = server(|_| Vec::new()).await;
        // Same bytes back: the response bit is not set.
        let echo = server(|query| query).await;
        let stranger = server(|mut query| {
            query[0] ^= 0xff;
            query[2] |= 0x80;
            query
        })
        .await;
        let refused = server(|mut query| {
            query[2] |= 0x80;
            query[3] |= 5;
            query
        })
        .await;
        let ask = |servers: Vec<SocketAddr>| async move {
            first_reply("lo", &servers, "example.org", wait)
                .await
                .unwrap()
        };
        assert_eq!(ask(vec![silent, echo, stranger]).await, None);
        assert_eq!(ask(vec![silent, refused]).await, Some(refused));
        assert_eq!(ask(vec![]).await, None);
        assert!(
            first_reply("no-such-link", &[refused], "example.org", wait)
                .await
                .is_err(),
            "a probe that was never sent is not silence"
        );
    }
}
