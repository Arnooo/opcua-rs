//! The mDNS protocol without sockets nor clock: packets in, packets out.
//!
//! What is implemented of RFC 6762 / 6763: the announcement of `_opcua-tcp._tcp.local`
//! services with their PTR, SRV, TXT and A records, the answers to queries (known answers
//! suppressed, each record at most once per second), goodbyes, renaming on conflict, and the
//! search of the services of the other machines. Not implemented: probing before the
//! first announcement, unicast answers.
//!
//! Every packet comes from an untrusted network. Only names, hosts, ports, paths and
//! capabilities of a plausible form are kept, at most `max_servers` services.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use simple_dns::rdata::{A, PTR, RData, SRV, TXT};
use simple_dns::{
    CLASS, CharacterString, Label, Name, Packet, QCLASS, QTYPE, Question, ResourceRecord, TYPE,
};

use super::{FoundServer, ServiceAnnouncement};
use crate::network::NetworkServer;
use crate::registry::{MAX_MDNS_NAME, NO_CAPABILITIES, is_capability, truncate_name};

const SERVICE: [&str; 3] = ["_opcua-tcp", "_tcp", "local"];
const META: [&str; 4] = ["_services", "_dns-sd", "_udp", "local"];
/// TTLs recommended by RFC 6762 §10, in seconds.
const TTL_HOST: u32 = 120;
const TTL_OTHER: u32 = 4_500;
/// Shortest time an announcement of the network is kept, whatever its TTL: a service cannot
/// come and go at each packet.
const MIN_TTL: u32 = 10;
/// Questions and records examined in one packet.
const MAX_QUESTIONS: usize = 32;
const MAX_RECORDS: usize = 256;
/// Approximate size at which an answer is split.
const PACKET_SIZE: usize = 1_200;
const MAX_CAPABILITIES: usize = 32;
/// Longest string of a TXT record.
const MAX_TXT: usize = 255;
/// A record is not sent again before (RFC 6762 §6).
const REPEAT: Duration = Duration::from_secs(1);
/// Queries sent for a service announced without its address.
const MAX_LOOKUPS: u8 = 3;
/// Lookups in one packet.
const LOOKUPS_PER_PACKET: usize = 10;
const ANNOUNCEMENTS: u8 = 2;

/// A service of this machine.
#[derive(Debug, Clone, PartialEq)]
struct Own {
    announcement: ServiceAnnouncement,
    /// Instance name used: the announced one, or another after a conflict.
    name: String,
    /// Host of the SRV record.
    target: String,
    renamed: bool,
    announcements_left: u8,
    sent: Option<Instant>,
}

/// A service of the network.
#[derive(Debug, Clone)]
struct Found {
    name: String,
    /// End of the validity of the PTR record.
    until: Instant,
    location: Option<Location>,
    path: String,
    capabilities: Vec<String>,
    lookups: u8,
}

#[derive(Debug, Clone, PartialEq)]
struct Location {
    host: String,
    port: u16,
    until: Instant,
}

/// Effect of a packet.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// Packets to multicast.
    pub send: Vec<Vec<u8>>,
    /// The list of the services found changed.
    pub changed: bool,
}

#[derive(Debug)]
pub(crate) struct Engine {
    machine: String,
    interface: Ipv4Addr,
    max_servers: usize,
    max_query_interval: Duration,
    own: BTreeMap<String, Vec<Own>>,
    goodbyes: Vec<Own>,
    found: HashMap<String, Found>,
    next_query: Option<Instant>,
    query_interval: Duration,
    meta_sent: Option<Instant>,
}

fn is_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn is_path(p: &str) -> bool {
    p.is_empty() || (p.starts_with('/') && p.bytes().all(|b| b.is_ascii_graphic()))
}

/// First label of a host name, as a valid label.
fn machine_label(host: &str) -> String {
    let label: String = host
        .split('.')
        .next()
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    if label.trim_matches('-').is_empty() {
        "opcua-host".into()
    } else {
        label
    }
}

fn labels_match(labels: &[Label<'_>], expected: &[&str]) -> bool {
    labels.len() == expected.len()
        && labels
            .iter()
            .zip(expected)
            .all(|(l, e)| l.as_ref().eq_ignore_ascii_case(e.as_bytes()))
}

/// The instance name of `<instance>._opcua-tcp._tcp.local`.
fn instance<'a>(name: &'a Name<'_>) -> Option<&'a str> {
    let (first, rest) = name.get_labels().split_first()?;
    if !labels_match(rest, &SERVICE) {
        return None;
    }
    let s = std::str::from_utf8(first.as_ref()).ok()?;
    (!s.is_empty() && !s.chars().any(char::is_control)).then_some(s)
}

fn host_text(name: &Name<'_>) -> Option<String> {
    let mut out = String::new();
    for l in name.get_labels() {
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(l.as_ref()).ok()?);
    }
    is_host(&out).then_some(out)
}

fn label(s: &str) -> Label<'_> {
    Label::new_unchecked(Cow::Borrowed(s.as_bytes()))
}

fn service_name() -> Name<'static> {
    Name::new_with_labels(&SERVICE.map(label))
}

fn host_name(host: &str) -> Name<'_> {
    let labels: Vec<Label<'_>> = host.split('.').map(label).collect();
    Name::new_with_labels(&labels)
}

fn instance_name(name: &str) -> Name<'_> {
    let labels: Vec<Label<'_>> = std::iter::once(name).chain(SERVICE).map(label).collect();
    Name::new_with_labels(&labels)
}

fn key(name: &str) -> String {
    name.to_ascii_lowercase()
}

fn encode(packet: &Packet<'_>) -> Option<Vec<u8>> {
    // built from checked labels: cannot fail
    packet
        .build_bytes_vec_compressed()
        .inspect_err(|error| tracing::debug!(%error, "mDNS packet not built"))
        .ok()
}

impl Own {
    fn size(&self) -> usize {
        let a = &self.announcement;
        let caps: usize = a.capabilities.iter().map(|c| c.len() + 1).sum();
        80 + 2 * self.name.len() + self.target.len() + a.path.len() + caps
    }

    fn pointer(&self, ttl: u32) -> ResourceRecord<'_> {
        let rdata = RData::PTR(PTR(instance_name(&self.name)));
        ResourceRecord::new(service_name(), CLASS::IN, ttl, rdata)
    }

    /// SRV, TXT and A records.
    fn details(&self, address: Option<Ipv4Addr>, goodbye: bool) -> Vec<ResourceRecord<'_>> {
        let ttl = |t| if goodbye { 0 } else { t };
        let a = &self.announcement;
        let name = instance_name(&self.name);
        let srv = SRV {
            priority: 0,
            weight: 0,
            port: a.port,
            target: host_name(&self.target),
        };
        let mut caps = String::from("caps=");
        for (i, c) in a.capabilities.iter().enumerate() {
            if caps.len() + c.len() < MAX_TXT {
                if i > 0 {
                    caps.push(',');
                }
                caps.push_str(c);
            }
        }
        let mut txt = TXT::new();
        for s in [format!("path={}", a.path), caps] {
            // the lengths are checked
            if let Ok(s) = CharacterString::new(s.as_bytes()) {
                txt.add_char_string(s.into_owned());
            }
        }
        let record =
            |ttl, rdata| ResourceRecord::new(name.clone(), CLASS::IN, ttl, rdata).with_cache_flush(true);
        let mut out = vec![
            record(ttl(TTL_HOST), RData::SRV(srv)),
            record(ttl(TTL_OTHER), RData::TXT(txt)),
        ];
        if let Some(address) = address.filter(|_| !goodbye) {
            let rdata = RData::A(A::from(address));
            out.push(
                ResourceRecord::new(host_name(&self.target), CLASS::IN, TTL_HOST, rdata)
                    .with_cache_flush(true),
            );
        }
        out
    }
}

impl Engine {
    pub fn new(host: &str, interface: Ipv4Addr, max_servers: usize, max_query_interval: Duration) -> Self {
        Self {
            machine: format!("{}.local", machine_label(host)),
            interface,
            max_servers,
            max_query_interval,
            own: BTreeMap::new(),
            goodbyes: Vec::new(),
            found: HashMap::new(),
            next_query: None,
            query_interval: Duration::from_secs(1),
            meta_sent: None,
        }
    }

    /// Host of the SRV record; `None` when the other machines cannot use the address.
    fn target(&self, host: &str) -> Option<String> {
        let on_loopback = self.interface.is_loopback();
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            let own = ip == IpAddr::V4(self.interface) || (ip.is_loopback() && on_loopback);
            return own.then(|| self.machine.clone());
        }
        if host.eq_ignore_ascii_case("localhost") {
            return on_loopback.then(|| self.machine.clone());
        }
        let host = host.trim_end_matches('.');
        if !is_host(host) {
            return None;
        }
        Some(if host.contains('.') {
            host.to_owned()
        } else {
            format!("{host}.local")
        })
    }

    fn address(&self, own: &Own) -> Option<Ipv4Addr> {
        own.target
            .eq_ignore_ascii_case(&self.machine)
            .then_some(self.interface)
    }

    /// Replaces the services announced for `origin`.
    pub fn set(&mut self, origin: &str, services: Vec<ServiceAnnouncement>) {
        let old = self.own.remove(origin).unwrap_or_default();
        let count: usize = self.own.values().map(Vec::len).sum();
        let mut new: Vec<Own> = Vec::new();
        for a in services.into_iter().take(self.max_servers.saturating_sub(count)) {
            if let Some(o) = old.iter().find(|o| o.announcement == a) {
                new.push(o.clone());
                continue;
            }
            let Some(target) = self.target(&a.host) else {
                tracing::debug!(host = ?a.host, "not announced with mDNS: host not reachable from the network");
                continue;
            };
            let name = truncate_name(&a.name);
            if name.is_empty() || !is_path(&a.path) || a.path.len() + 5 > MAX_TXT || a.port == 0 {
                continue;
            }
            new.push(Own {
                name,
                target,
                renamed: false,
                announcements_left: ANNOUNCEMENTS,
                sent: None,
                announcement: a,
            });
        }
        for o in old {
            if o.sent.is_some() && !new.iter().any(|n| key(&n.name) == key(&o.name)) {
                self.goodbyes.push(o);
            }
        }
        for n in &new {
            self.found.remove(&key(&n.name));
        }
        if !new.is_empty() {
            self.own.insert(origin.to_owned(), new);
        }
    }

    /// Withdraws everything.
    pub fn clear(&mut self) {
        for origin in self.own.keys().cloned().collect::<Vec<_>>() {
            self.set(&origin, Vec::new());
        }
    }

    /// The goodbyes not sent yet.
    pub fn goodbye(&mut self) -> Vec<Vec<u8>> {
        let goodbyes = std::mem::take(&mut self.goodbyes);
        self.packets(goodbyes.iter(), true)
    }

    /// The services found, resolved ones only.
    pub fn servers(&self) -> Vec<FoundServer> {
        self.found
            .iter()
            .filter_map(|(key, f)| {
                let l = f.location.as_ref()?;
                Some(FoundServer {
                    key: key.clone(),
                    server: NetworkServer {
                        name: f.name.clone(),
                        discovery_url: format!("opc.tcp://{}:{}{}", l.host, l.port, f.path),
                        capabilities: f.capabilities.clone(),
                    },
                })
            })
            .collect()
    }

    /// Packets for the services `selected`, split by size.
    fn packets<'a>(&self, selected: impl Iterator<Item = &'a Own>, goodbye: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut packet = Packet::new_reply(0);
        packet.set_flags(simple_dns::PacketFlag::AUTHORITATIVE_ANSWER);
        let empty = packet.clone();
        let mut size = 0;
        for o in selected {
            if size > 0 && size + o.size() > PACKET_SIZE {
                out.extend(encode(&packet));
                packet = empty.clone();
                size = 0;
            }
            size += o.size();
            packet
                .answers
                .push(o.pointer(if goodbye { 0 } else { TTL_OTHER }));
            for r in o.details(self.address(o), goodbye) {
                if !packet.additional_records.contains(&r) {
                    packet.additional_records.push(r);
                }
            }
        }
        if size > 0 {
            out.extend(encode(&packet));
        }
        out
    }

    /// Time passes: announcements, goodbyes, queries, expiry. To be called every second, and
    /// after [`set`](Self::set).
    pub fn tick(&mut self, now: Instant) -> Outcome {
        let mut out = Outcome::default();
        out.send.extend(self.goodbye());
        // announcements
        let mut due: Vec<Own> = Vec::new();
        for o in self.own.values_mut().flatten() {
            if o.announcements_left > 0 && o.sent.is_none_or(|t| now.saturating_duration_since(t) >= REPEAT) {
                o.announcements_left -= 1;
                o.sent = Some(now);
                due.push(o.clone());
            }
        }
        out.send.extend(self.packets(due.iter(), false));
        // expiry
        let before = self.found.len();
        let resolved = |f: &Found| f.location.is_some();
        self.found.retain(|_, f| {
            if f.location.as_ref().is_some_and(|l| l.until <= now) {
                return false;
            }
            f.until > now && (resolved(f) || f.lookups <= MAX_LOOKUPS)
        });
        out.changed = self.found.len() != before;
        // lookups of the incomplete services, and of those about to expire
        let mut questions: Vec<Question<'_>> = Vec::new();
        let refresh = Duration::from_secs(u64::from(TTL_HOST / 5));
        for f in self.found.values_mut() {
            if questions.len() >= LOOKUPS_PER_PACKET {
                break;
            }
            let wanted = match &f.location {
                None => {
                    f.lookups = f.lookups.saturating_add(1);
                    f.lookups <= MAX_LOOKUPS
                }
                // once: the answer resets the counter
                Some(l) => {
                    let soon = f.lookups == 0 && l.until.saturating_duration_since(now) < refresh;
                    f.lookups += u8::from(soon);
                    soon
                }
            };
            if wanted {
                let (t, c) = (QTYPE::ANY, QCLASS::CLASS(CLASS::IN));
                questions.push(Question::new(instance_name(&f.name).into_owned(), t, c, false));
            }
        }
        if self.next_query.is_none_or(|t| t <= now) {
            self.next_query = Some(now + self.query_interval);
            self.query_interval = (self.query_interval * 2).min(self.max_query_interval);
            let (t, c) = (QTYPE::TYPE(TYPE::PTR), QCLASS::CLASS(CLASS::IN));
            questions.push(Question::new(service_name(), t, c, false));
        }
        if !questions.is_empty() {
            let mut query = Packet::new_query(0);
            query.questions = questions;
            out.send.extend(encode(&query));
        }
        out
    }

    /// Handles a packet of the network.
    pub fn handle(&mut self, data: &[u8], now: Instant) -> Outcome {
        let Ok(packet) = Packet::parse(data) else {
            return Outcome::default();
        };
        if packet.has_flags(simple_dns::PacketFlag::RESPONSE) {
            self.response(&packet, now)
        } else {
            Outcome {
                send: self.query(&packet, now),
                changed: false,
            }
        }
    }

    fn query(&mut self, packet: &Packet<'_>, now: Instant) -> Vec<Vec<u8>> {
        let (mut all, mut meta) = (false, false);
        let mut names: Vec<String> = Vec::new();
        for q in packet.questions.iter().take(MAX_QUESTIONS) {
            let labels = q.qname.get_labels();
            let pointer = matches!(q.qtype, QTYPE::ANY | QTYPE::TYPE(TYPE::PTR));
            let host = matches!(q.qtype, QTYPE::ANY | QTYPE::TYPE(TYPE::A));
            if labels_match(labels, &SERVICE) {
                all |= pointer;
            } else if labels_match(labels, &META) {
                meta |= pointer;
            } else if let Some(i) = instance(&q.qname) {
                names.push(key(i));
            } else if host && host_text(&q.qname).is_some_and(|h| h.eq_ignore_ascii_case(&self.machine)) {
                // the A record comes with any service on this host
                let machine = &self.machine;
                let own = self.own.values().flatten().find(|o| o.target == *machine);
                names.extend(own.map(|o| key(&o.name)));
            }
        }
        // instances the requester already knows
        let known: Vec<String> = packet
            .answers
            .iter()
            .take(MAX_RECORDS)
            .filter(|r| r.ttl > TTL_OTHER / 2)
            .filter_map(|r| match &r.rdata {
                RData::PTR(p) => instance(&p.0).map(key),
                _ => None,
            })
            .collect();
        let mut selected = Vec::new();
        for o in self.own.values_mut().flatten() {
            let k = key(&o.name);
            let asked = (all && !known.contains(&k)) || names.contains(&k);
            // sent less than one second ago: the requester heard it
            if asked && o.sent.is_some_and(|t| now.saturating_duration_since(t) >= REPEAT) {
                o.sent = Some(now);
                selected.push(o.clone());
            }
        }
        let mut out = self.packets(selected.iter(), false);
        let due = self
            .meta_sent
            .is_none_or(|t| now.saturating_duration_since(t) >= REPEAT);
        if meta && due && !self.own.is_empty() {
            self.meta_sent = Some(now);
            let mut p = Packet::new_reply(0);
            p.set_flags(simple_dns::PacketFlag::AUTHORITATIVE_ANSWER);
            p.answers.push(ResourceRecord::new(
                Name::new_with_labels(&META.map(label)),
                CLASS::IN,
                TTL_OTHER,
                RData::PTR(PTR(service_name())),
            ));
            out.extend(encode(&p));
        }
        out
    }

    /// The entry of a service of the network, created when there is room.
    fn entry(&mut self, name: &str, now: Instant) -> Option<&mut Found> {
        let k = key(name);
        if !self.found.contains_key(&k) && self.found.len() >= self.max_servers {
            tracing::debug!("mDNS cache full: service ignored");
            return None;
        }
        Some(self.found.entry(k).or_insert_with(|| Found {
            name: name.to_owned(),
            until: now + Duration::from_secs(u64::from(TTL_HOST)),
            location: None,
            path: String::new(),
            capabilities: vec![NO_CAPABILITIES.into()],
            lookups: 0,
        }))
    }

    fn response(&mut self, packet: &Packet<'_>, now: Instant) -> Outcome {
        let mut out = Outcome::default();
        let records = packet.answers.iter().chain(&packet.additional_records);
        for r in records.take(MAX_RECORDS) {
            if r.class != CLASS::IN {
                continue;
            }
            let ttl = Duration::from_secs(u64::from(r.ttl.clamp(MIN_TTL, TTL_OTHER)));
            let until = now + ttl;
            let subject = match &r.rdata {
                RData::PTR(p) if labels_match(r.name.get_labels(), &SERVICE) => instance(&p.0),
                RData::SRV(_) | RData::TXT(_) => instance(&r.name),
                _ => None,
            };
            let Some(name) = subject else { continue };
            if self.own.values().flatten().any(|o| key(&o.name) == key(name)) {
                if let RData::SRV(srv) = &r.rdata
                    && r.ttl > 0
                {
                    self.conflict(name, srv);
                }
                continue;
            }
            if r.ttl == 0 {
                // goodbye
                let gone = !matches!(r.rdata, RData::TXT(_)) && self.found.remove(&key(name)).is_some();
                out.changed |= gone;
                continue;
            }
            match &r.rdata {
                RData::PTR(_) => {
                    if let Some(f) = self.entry(name, now) {
                        f.until = until;
                    }
                }
                RData::SRV(srv) => {
                    let Some(host) = host_text(&srv.target).filter(|_| srv.port != 0) else {
                        continue;
                    };
                    if let Some(f) = self.entry(name, now) {
                        let port = srv.port;
                        let same = |l: &Location| l.host == host && l.port == port;
                        out.changed |= !f.location.as_ref().is_some_and(same);
                        f.location = Some(Location { host, port, until });
                        f.lookups = 0;
                    }
                }
                RData::TXT(txt) => {
                    let (path, capabilities) = attributes(txt);
                    if let Some(f) = self.entry(name, now)
                        && (f.path != path || f.capabilities != capabilities)
                    {
                        (f.path, f.capabilities) = (path, capabilities);
                        out.changed |= f.location.is_some();
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Another machine has a service of the same name: the lower of the two locations takes
    /// another name, once, then gives up.
    fn conflict(&mut self, name: &str, other: &SRV<'_>) {
        let theirs = (
            other.port,
            host_text(&other.target).unwrap_or_default().to_ascii_lowercase(),
        );
        let machine = self.machine.trim_end_matches(".local").to_owned();
        for list in self.own.values_mut() {
            list.retain_mut(|o| {
                let ours = (o.announcement.port, o.target.to_ascii_lowercase());
                if key(&o.name) != key(name) || ours == theirs {
                    return true;
                }
                if ours > theirs {
                    // the other one will change: remind it that the name is taken
                    o.announcements_left = o.announcements_left.max(1);
                    return true;
                }
                if o.renamed {
                    tracing::warn!(name = ?o.name, "mDNS name conflict: service not announced any more");
                    return false;
                }
                let suffix = format!(" ({machine}-{})", o.announcement.port);
                let mut base = o.name.clone();
                while base.len() + suffix.len() > MAX_MDNS_NAME && base.pop().is_some() {}
                let new = truncate_name(&(base + &suffix));
                tracing::info!(old = ?o.name, ?new, "mDNS name conflict: service renamed");
                o.name = new;
                o.renamed = true;
                o.announcements_left = ANNOUNCEMENTS;
                o.sent = None;
                true
            });
        }
        self.own.retain(|_, l| !l.is_empty());
    }
}

/// `path` and `caps` of a TXT record, when they are well formed.
fn attributes(txt: &TXT<'_>) -> (String, Vec<String>) {
    let (mut path, mut capabilities) = (String::new(), Vec::new());
    for (k, v) in txt.iter_raw().take(MAX_CAPABILITIES) {
        let Some(v) = v.and_then(|v| std::str::from_utf8(v).ok()) else {
            continue;
        };
        if k.eq_ignore_ascii_case(b"path") {
            if is_path(v) {
                path = v.to_owned();
            }
        } else if k.eq_ignore_ascii_case(b"caps") {
            capabilities = v
                .split(',')
                .filter(|c| is_capability(c))
                .take(MAX_CAPABILITIES)
                .map(str::to_ascii_uppercase)
                .collect();
        }
    }
    if capabilities.is_empty() {
        capabilities.push(NO_CAPABILITIES.into());
    }
    (path, capabilities)
}
