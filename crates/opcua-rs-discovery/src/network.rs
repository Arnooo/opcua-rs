//! Records of FindServersOnNetwork (Part 4 §5.5.3): one per DiscoveryUrl, numbered in the
//! order of their creation or change.

use std::collections::{BTreeMap, HashMap};

use opcua_rs_types::{DateTime, FindServersOnNetworkRequest, ServerOnNetwork};

/// Server found, without its record id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkServer {
    pub name: String,
    pub discovery_url: String,
    pub capabilities: Vec<String>,
}

/// Who a record comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Origin {
    /// A registration, by ServerUri.
    Registration(String),
    /// The multicast search, by instance name.
    #[cfg_attr(not(feature = "mdns"), allow(dead_code))]
    Multicast(String),
}

#[derive(Debug)]
pub(crate) struct NetworkRecords {
    /// By record id. Bounded by the bounds of the origins.
    records: BTreeMap<u32, NetworkServer>,
    ids: HashMap<Origin, Vec<u32>>,
    last_id: u32,
    reset_time: DateTime,
}

impl NetworkRecords {
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            ids: HashMap::new(),
            last_id: 0,
            reset_time: DateTime::now(),
        }
    }

    /// Replaces the records of `origin`. The ids are kept when nothing changed.
    pub fn set(&mut self, origin: Origin, servers: Vec<NetworkServer>) {
        let old = self.ids.get(&origin).map(Vec::as_slice).unwrap_or_default();
        if old.len() == servers.len()
            && old
                .iter()
                .zip(&servers)
                .all(|(id, s)| self.records.get(id) == Some(s))
        {
            return;
        }
        self.remove(&origin);
        let mut ids = Vec::with_capacity(servers.len());
        for s in servers {
            let id = self.next_id();
            self.records.insert(id, s);
            ids.push(id);
        }
        if !ids.is_empty() {
            self.ids.insert(origin, ids);
        }
    }

    pub fn remove(&mut self, origin: &Origin) {
        for id in self.ids.remove(origin).into_iter().flatten() {
            self.records.remove(&id);
        }
    }

    /// Origins of the records found by the multicast search.
    #[cfg(feature = "mdns")]
    pub fn multicast_origins(&self) -> Vec<Origin> {
        self.ids
            .keys()
            .filter(|o| matches!(o, Origin::Multicast(_)))
            .cloned()
            .collect()
    }

    /// Never 0. When the counter is exhausted it restarts, with every record renumbered and a
    /// new LastCounterResetTime.
    fn next_id(&mut self) -> u32 {
        if self.last_id == u32::MAX {
            let mut renumbered = HashMap::new();
            self.last_id = 0;
            for (old, s) in std::mem::take(&mut self.records) {
                self.last_id += 1;
                renumbered.insert(old, self.last_id);
                self.records.insert(self.last_id, s);
            }
            for id in self.ids.values_mut().flatten() {
                *id = renumbered.get(id).copied().unwrap_or(0);
            }
            self.reset_time = DateTime::now();
        }
        self.last_id += 1;
        self.last_id
    }

    /// FindServersOnNetwork, at most `max` records.
    pub fn find(&self, r: &FindServersOnNetworkRequest, max: usize) -> (DateTime, Vec<ServerOnNetwork>) {
        let wanted: Vec<&str> = r
            .server_capability_filter
            .iter()
            .flatten()
            .map(|c| c.as_str())
            .filter(|c| !c.is_empty())
            .collect();
        let limit = match usize::try_from(r.max_records_to_return) {
            Ok(0) | Err(_) => max,
            Ok(n) => n.min(max),
        };
        let has = |s: &NetworkServer, c: &str| s.capabilities.iter().any(|x| x.eq_ignore_ascii_case(c));
        let found = match r.starting_record_id.checked_add(1) {
            None => Vec::new(),
            Some(first) => self
                .records
                .range(first..)
                .filter(|(_, s)| wanted.iter().all(|c| has(s, c)))
                .take(limit)
                .map(|(id, s)| ServerOnNetwork {
                    record_id: *id,
                    server_name: s.name.as_str().into(),
                    discovery_url: s.discovery_url.as_str().into(),
                    server_capabilities: Some(s.capabilities.iter().map(|c| c.as_str().into()).collect()),
                })
                .collect(),
        };
        (self.reset_time, found)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn server(name: &str, caps: &[&str]) -> NetworkServer {
        NetworkServer {
            name: name.into(),
            discovery_url: format!("opc.tcp://{name}:4840"),
            capabilities: caps.iter().map(|c| (*c).into()).collect(),
        }
    }

    fn origin(name: &str) -> Origin {
        Origin::Registration(name.into())
    }

    fn ids(r: &NetworkRecords, start: u32, max: u32, caps: &[&str]) -> Vec<u32> {
        let request = FindServersOnNetworkRequest {
            starting_record_id: start,
            max_records_to_return: max,
            server_capability_filter: Some(caps.iter().map(|c| (*c).into()).collect()),
            ..Default::default()
        };
        r.find(&request, 1000).1.iter().map(|s| s.record_id).collect()
    }

    #[test]
    fn ids_grow_and_are_kept_when_nothing_changes() {
        let mut r = NetworkRecords::new();
        r.set(origin("a"), vec![server("a", &["DA"]), server("a2", &["DA"])]);
        r.set(origin("b"), vec![server("b", &["DA", "HD"])]);
        assert_eq!(ids(&r, 0, 0, &[]), [1, 2, 3]);
        r.set(origin("a"), vec![server("a", &["DA"]), server("a2", &["DA"])]);
        assert_eq!(ids(&r, 0, 0, &[]), [1, 2, 3]);
        r.set(origin("a"), vec![server("a", &["AC"])]);
        assert_eq!(ids(&r, 0, 0, &[]), [3, 4]);
        r.remove(&origin("b"));
        assert_eq!(ids(&r, 0, 0, &[]), [4]);
        assert_eq!(ids(&r, u32::MAX, 0, &[]), [0u32; 0]);
    }

    #[test]
    fn paging_and_filter() {
        let mut r = NetworkRecords::new();
        for i in 0..5 {
            let caps: &[&str] = if i % 2 == 0 { &["DA", "HD"] } else { &["DA"] };
            let n = format!("s{i}");
            r.set(origin(&n), vec![server(&n, caps)]);
        }
        assert_eq!(ids(&r, 0, 2, &[]), [1, 2]);
        assert_eq!(ids(&r, 2, 2, &[]), [3, 4]);
        assert_eq!(ids(&r, 0, 0, &["hd"]), [1, 3, 5]);
        assert_eq!(ids(&r, 0, 0, &["da", "Hd"]), [1, 3, 5]);
        assert_eq!(ids(&r, 0, 0, &["LDS"]), [0u32; 0]);
        // the bound of the server applies whatever the client asks
        assert_eq!(r.find(&FindServersOnNetworkRequest::default(), 3).1.len(), 3);
    }

    #[test]
    fn counter_restarts() {
        let mut r = NetworkRecords::new();
        r.set(origin("a"), vec![server("a", &[])]);
        r.set(origin("b"), vec![server("b", &[])]);
        r.last_id = u32::MAX;
        let before = r.reset_time;
        std::thread::sleep(std::time::Duration::from_millis(5));
        r.set(origin("c"), vec![server("c", &[])]);
        assert_eq!(ids(&r, 0, 0, &[]), [1, 2, 3]);
        assert!(r.reset_time > before);
        r.remove(&origin("a"));
        assert_eq!(ids(&r, 0, 0, &[]), [2, 3]);
    }
}
