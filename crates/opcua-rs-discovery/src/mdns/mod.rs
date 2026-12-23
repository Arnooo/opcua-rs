//! Multicast discovery (feature `mdns`): announcement and search of `_opcua-tcp._tcp.local`
//! services (OPC 10000-12 §4.3.4 and Annex C, RFC 6762, RFC 6763), over IPv4.
//!
//! mDNS has no authentication: any machine of the local network can announce anything, hide or
//! imitate a service. What is found is only a hint; the certificate of a server is verified
//! when connecting to it.
//!
//! A [`DiscoveryServer`](crate::DiscoveryServer) uses it through
//! [`DiscoveryServerBuilder::mdns`](crate::DiscoveryServerBuilder::mdns); [`Mdns`] alone lets a
//! server announce itself without any discovery server (node-opcua `registerServerMethod:
//! MDNS`):
//!
//! ```no_run
//! use opcua_rs_discovery::mdns::{Mdns, MdnsOptions, ServiceAnnouncement};
//! # async fn f() -> std::io::Result<()> {
//! let mdns = Mdns::start(MdnsOptions::new([192, 168, 1, 10].into()))?;
//! let url = "opc.tcp://192.168.1.10:4840/UA/MyServer";
//! mdns.set("my-server", ServiceAnnouncement::new("MyServer", url, ["DA"]).into_iter().collect());
//! // ...
//! mdns.shutdown().await;
//! # Ok(()) }
//! ```

mod engine;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use opcua_rs_crypto::random_bytes;
use opcua_rs_transport::parse_endpoint_url;
use opcua_rs_types::ServerOnNetwork;
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::network::NetworkServer;
use engine::Engine;

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;
/// Larger packets are cut, thus ignored.
const MAX_PACKET: usize = 4_096;
/// Packets handled per second, the others are dropped.
const MAX_PACKETS_PER_SECOND: u32 = 200;

/// Options of the multicast discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MdnsOptions {
    /// Address of the network interface to use. No other interface sends or receives
    /// anything.
    pub interface: Ipv4Addr,
    /// Host name to announce (default: the name of the machine).
    pub host_name: Option<String>,
    /// Services announced, and services of the network remembered (default 500 each).
    pub max_servers: usize,
    /// Longest time between two searches (default 60 s).
    pub search_interval: Duration,
}

impl MdnsOptions {
    /// On the interface that has the address `interface`.
    pub fn new(interface: Ipv4Addr) -> Self {
        Self {
            interface,
            host_name: None,
            max_servers: 500,
            search_interval: Duration::from_secs(60),
        }
    }
}

/// A service to announce.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceAnnouncement {
    /// Instance name (at most 63 bytes, cut otherwise).
    pub name: String,
    /// Host name, or address of the interface.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Resource path of the discovery URL, empty or starting with `/`.
    pub path: String,
    /// Capability identifiers (OPC 10000-12 Annex D).
    pub capabilities: Vec<String>,
}

impl ServiceAnnouncement {
    /// For the server at `discovery_url`; `None` when it is not a valid `opc.tcp` URL.
    pub fn new<S: Into<String>>(
        name: &str,
        discovery_url: &str,
        capabilities: impl IntoIterator<Item = S>,
    ) -> Option<Self> {
        let address = parse_endpoint_url(discovery_url).ok()?;
        let rest = discovery_url.get("opc.tcp://".len()..)?;
        let path = rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("");
        Some(Self {
            name: name.to_owned(),
            host: address.host,
            port: address.port,
            path: path.to_owned(),
            capabilities: capabilities.into_iter().map(Into::into).collect(),
        })
    }

    pub(crate) fn from_server(s: &NetworkServer) -> Option<Self> {
        Self::new(&s.name, &s.discovery_url, s.capabilities.iter().cloned())
    }
}

/// A server announced by another machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FoundServer {
    /// Instance name, in lower case.
    pub key: String,
    pub server: NetworkServer,
}

#[derive(Debug)]
struct Shared {
    engine: Mutex<Engine>,
    /// Services to announce changed.
    wake: Notify,
    stop: CancellationToken,
    /// Incremented when the servers found change.
    changes: watch::Sender<u64>,
}

/// The multicast discovery, running in the background until it is shut down or dropped.
#[derive(Debug)]
pub struct Mdns {
    shared: Arc<Shared>,
    task: Mutex<Option<JoinHandle<()>>>,
}

fn socket(interface: Ipv4Addr) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_nonblocking(true)?;
    // shared with the other mDNS responders of the machine
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    // bound to the group: packets sent to the unicast address of the machine, which may come
    // from anywhere, are not received
    #[cfg(unix)]
    let address = GROUP;
    #[cfg(not(unix))]
    let address = interface;
    s.bind(&SocketAddr::from((address, PORT)).into())?;
    // only what comes from the chosen interface
    #[cfg(target_os = "linux")]
    s.set_multicast_all_v4(false)?;
    s.join_multicast_v4(&GROUP, &interface)?;
    s.set_multicast_if_v4(&interface)?;
    s.set_multicast_ttl_v4(255)?;
    s.set_multicast_loop_v4(true)?;
    UdpSocket::from_std(s.into())
}

impl Mdns {
    /// Joins the multicast group on the chosen interface. Must be called in a tokio runtime.
    pub fn start(options: MdnsOptions) -> io::Result<Self> {
        if options.interface.is_unspecified() || options.interface.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the address of one network interface is needed",
            ));
        }
        let host = options.host_name.unwrap_or_else(crate::lds::machine_name);
        let engine = Engine::new(
            &host,
            options.interface,
            options.max_servers,
            options.search_interval.max(Duration::from_secs(1)),
        );
        let socket = socket(options.interface)?;
        let shared = Arc::new(Shared {
            engine: Mutex::new(engine),
            wake: Notify::new(),
            stop: CancellationToken::new(),
            changes: watch::channel(0).0,
        });
        let task = tokio::spawn(run(shared.clone(), socket));
        Ok(Self {
            shared,
            task: Mutex::new(Some(task)),
        })
    }

    /// Replaces the services announced for `origin` (any key); none withdraws them.
    pub fn set(&self, origin: &str, services: Vec<ServiceAnnouncement>) {
        self.shared.engine.lock().set(origin, services);
        self.shared.wake.notify_one();
    }

    pub(crate) fn servers(&self) -> Vec<FoundServer> {
        self.shared.engine.lock().servers()
    }

    /// The servers of the other machines (RecordId is not set). Untrusted.
    pub fn found_servers(&self) -> Vec<ServerOnNetwork> {
        self.servers()
            .into_iter()
            .map(|f| ServerOnNetwork {
                record_id: 0,
                server_name: f.server.name.as_str().into(),
                discovery_url: f.server.discovery_url.as_str().into(),
                server_capabilities: Some(f.server.capabilities.iter().map(|c| c.as_str().into()).collect()),
            })
            .collect()
    }

    /// Notified when the servers found change.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.shared.changes.subscribe()
    }

    /// Withdraws the announcements and leaves the multicast group.
    pub async fn shutdown(&self) {
        self.shared.stop.cancel();
        let task = self.task.lock().take();
        if let Some(t) = task {
            let _ = t.await;
        }
    }
}

impl Drop for Mdns {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

async fn send(socket: &UdpSocket, packets: Vec<Vec<u8>>) {
    for p in packets {
        if let Err(error) = socket.send_to(&p, SocketAddrV4::new(GROUP, PORT)).await {
            tracing::debug!(%error, "mDNS packet not sent");
        }
    }
}

async fn run(shared: Arc<Shared>, socket: UdpSocket) {
    let mut buffer = vec![0u8; MAX_PACKET];
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut room = MAX_PACKETS_PER_SECOND;
    // answers wait 20 to 120 ms, so that the machines do not answer all together
    let mut answers: Vec<Vec<u8>> = Vec::new();
    let mut answer_at = tokio::time::Instant::now();
    loop {
        let outcome = tokio::select! {
            _ = shared.stop.cancelled() => break,
            _ = tick.tick() => {
                room = MAX_PACKETS_PER_SECOND;
                shared.engine.lock().tick(Instant::now())
            }
            _ = shared.wake.notified() => shared.engine.lock().tick(Instant::now()),
            _ = tokio::time::sleep_until(answer_at), if !answers.is_empty() => {
                send(&socket, std::mem::take(&mut answers)).await;
                continue;
            }
            r = socket.recv_from(&mut buffer) => {
                let data = match &r {
                    Ok((n, _)) => buffer.get(..*n).unwrap_or_default(),
                    Err(error) => {
                        tracing::debug!(%error, "mDNS reception failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if room == 0 {
                    continue;
                }
                room -= 1;
                let mut o = shared.engine.lock().handle(data, Instant::now());
                if !o.send.is_empty() {
                    if answers.is_empty() {
                        let r = random_bytes(1).first().copied().unwrap_or(0);
                        answer_at = tokio::time::Instant::now() + Duration::from_millis(20 + u64::from(r) * 100 / 255);
                    }
                    answers.append(&mut o.send);
                }
                o
            }
        };
        if outcome.changed {
            shared.changes.send_modify(|n| *n = n.wrapping_add(1));
        }
        send(&socket, outcome.send).await;
    }
    // goodbyes
    let last = {
        let mut engine = shared.engine.lock();
        engine.clear();
        engine.goodbye()
    };
    send(&socket, last).await;
}

/// Input of [`fuzz_packets`]: the packets of two machines.
#[doc(hidden)]
pub fn fuzz_seed() -> Vec<u8> {
    let now = Instant::now();
    let mut out = Vec::new();
    for (host, name) in [("other", "c"), ("another", "a")] {
        let mut engine = Engine::new(host, Ipv4Addr::new(10, 0, 0, 2), 8, Duration::from_secs(60));
        let s = ServiceAnnouncement::new(name, "opc.tcp://10.0.0.2:4841/UA", ["DA", "HD"]);
        engine.set(name, s.into_iter().collect());
        let mut packets = engine.tick(now).send;
        engine.clear();
        packets.extend(engine.goodbye());
        for p in packets {
            out.extend(u16::try_from(p.len()).unwrap_or(0).to_be_bytes());
            out.extend(p);
        }
    }
    out
}

/// Entry point of the fuzz target: `data` as successive packets (length on two bytes) received
/// by a machine announcing two services.
#[doc(hidden)]
pub fn fuzz_packets(mut data: &[u8]) {
    let mut engine = Engine::new("fuzz", Ipv4Addr::new(10, 0, 0, 1), 8, Duration::from_secs(60));
    let mut now = Instant::now();
    for i in ["a", "b"] {
        let s = ServiceAnnouncement::new(i, "opc.tcp://10.0.0.1:4840/UA", ["DA"]);
        engine.set(i, s.into_iter().collect());
    }
    while let Some(([a, b], rest)) = data.split_first_chunk() {
        let n = usize::from(u16::from_be_bytes([*a, *b])).min(rest.len());
        let (packet, rest) = rest.split_at(n);
        data = rest;
        now += Duration::from_millis(700);
        let sent = [engine.handle(packet, now).send, engine.tick(now).send].concat();
        assert!(engine.servers().len() <= 8);
        // what is sent is always readable
        for p in sent {
            assert!(simple_dns::Packet::parse(&p).is_ok());
        }
    }
}
