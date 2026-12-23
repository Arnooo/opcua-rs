//! The registered servers: validation of the registrations, expiry, FindServers.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use opcua_rs_transport::parse_endpoint_url;
use opcua_rs_types::{
    ApplicationDescription, ApplicationType, ExtensionObject, LocalizedText, MdnsDiscoveryConfiguration,
    RegisteredServer, StatusCode, UaString,
};

use crate::network::NetworkServer;

/// Capability of the servers that gave none (OPC 10000-12 Annex D).
pub(crate) const NO_CAPABILITIES: &str = "NA";
/// Longest name announced with mDNS (one DNS label).
pub(crate) const MAX_MDNS_NAME: usize = 63;
const MAX_CAPABILITIES: usize = 32;
const MAX_CAPABILITY_LENGTH: usize = 32;
/// Mdns configurations of a RegisterServer2.
const MAX_CONFIGURATIONS: usize = 4;

/// Bounds of the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryLimits {
    /// Registered servers (default 1000); more are refused with `BadResourceUnavailable`.
    pub max_registrations: usize,
    /// ServerNames of a registration (default 10).
    pub max_server_names: usize,
    /// DiscoveryUrls of a registration (default 10).
    pub max_discovery_urls: usize,
    /// Total size of the texts of a registration (default 4 KiB): each FindServers returns them.
    pub max_registration_bytes: usize,
    /// Records in one answer to FindServersOnNetwork (default 1000): clients ask for the
    /// following ones with StartingRecordId.
    pub max_records_returned: usize,
}

impl Default for RegistryLimits {
    fn default() -> Self {
        Self {
            max_registrations: 1_000,
            max_server_names: 10,
            max_discovery_urls: 10,
            max_registration_bytes: 4_096,
            max_records_returned: 1_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MdnsConfiguration {
    name: String,
    capabilities: Vec<String>,
}

#[derive(Debug, Clone)]
struct Entry {
    server: RegisteredServer,
    configurations: Vec<MdnsConfiguration>,
    renewed: Instant,
    /// The registration holds as long as this file exists.
    semaphore: Option<PathBuf>,
}

/// What a registration changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Added,
    Renewed,
    Removed,
    /// Offline registration of an unknown server.
    Nothing,
}

#[derive(Debug)]
pub(crate) struct Registry {
    entries: BTreeMap<String, Entry>,
    limits: RegistryLimits,
    lifetime: Duration,
}

/// Text usable in a URL or a name without surprise for the clients displaying it.
fn is_clean(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

/// `true` for the URL of a discovery endpoint a client can use.
fn is_discovery_url(url: &str) -> bool {
    let printable = url.bytes().all(|b| b.is_ascii_graphic());
    let starts = |scheme: &str| {
        url.get(..scheme.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
            && url.len() > scheme.len()
    };
    printable
        && (parse_endpoint_url(url).is_ok()
            || ["opc.https://", "https://", "opc.wss://", "wss://"]
                .iter()
                .any(|s| starts(s)))
}

/// A capability identifier: a short word, so that it can be put in a TXT record.
pub(crate) fn is_capability(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= MAX_CAPABILITY_LENGTH
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// At most [`MAX_MDNS_NAME`] bytes of `name`.
pub(crate) fn truncate_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_MDNS_NAME {
            break;
        }
        out.push(c);
    }
    out
}

fn configuration(c: &ExtensionObject, default_name: &str) -> Result<MdnsConfiguration, StatusCode> {
    let c = c
        .inner_as::<MdnsDiscoveryConfiguration>()
        .ok_or(StatusCode::BAD_NOT_SUPPORTED)?;
    let name = c.mdns_server_name.as_str();
    if name.len() > MAX_MDNS_NAME || !is_clean(name) {
        return Err(StatusCode::BAD_INVALID_ARGUMENT);
    }
    let mut capabilities: Vec<String> = c
        .server_capabilities
        .iter()
        .flatten()
        .map(|c| c.as_str().to_owned())
        .collect();
    if capabilities.len() > MAX_CAPABILITIES || !capabilities.iter().all(|c| is_capability(c)) {
        return Err(StatusCode::BAD_INVALID_ARGUMENT);
    }
    if capabilities.is_empty() {
        capabilities.push(NO_CAPABILITIES.into());
    }
    Ok(MdnsConfiguration {
        name: if name.is_empty() {
            truncate_name(default_name)
        } else {
            name.into()
        },
        capabilities,
    })
}

/// The name for the first locale found: same locale, then same language; the first name by
/// default (Part 4 §5.4).
fn name_for<'a>(names: &'a [LocalizedText], locales: &[&str]) -> Option<&'a LocalizedText> {
    fn language(l: &str) -> &str {
        l.split('-').next().unwrap_or(l)
    }
    let find = |f: &dyn Fn(&str, &str) -> bool, wanted: &str| {
        names
            .iter()
            .find(|n| !n.locale.as_str().is_empty() && f(n.locale.as_str(), wanted))
    };
    locales
        .iter()
        .find_map(|l| {
            find(&|a, b| a.eq_ignore_ascii_case(b), l)
                .or_else(|| find(&|a, b| language(a).eq_ignore_ascii_case(language(b)), l))
        })
        .or_else(|| names.first())
}

impl Registry {
    pub fn new(limits: RegistryLimits, lifetime: Duration) -> Self {
        Self {
            entries: BTreeMap::new(),
            limits,
            lifetime,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn servers(&self) -> Vec<RegisteredServer> {
        self.entries.values().map(|e| e.server.clone()).collect()
    }

    fn check(&self, s: &RegisteredServer) -> Result<(), StatusCode> {
        let l = &self.limits;
        let names = s.server_names.as_deref().unwrap_or_default();
        let urls = s.discovery_urls.as_deref().unwrap_or_default();
        if s.server_type == ApplicationType::Client {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        }
        if names.first().is_none_or(|n| n.text.as_str().is_empty()) {
            return Err(StatusCode::BAD_SERVER_NAME_MISSING);
        }
        if urls.first().is_none_or(|u| u.as_str().is_empty()) {
            return Err(StatusCode::BAD_DISCOVERY_URL_MISSING);
        }
        if names.len() > l.max_server_names || urls.len() > l.max_discovery_urls {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        }
        let texts = || {
            names
                .iter()
                .flat_map(|n| [&n.text, &n.locale])
                .chain([
                    &s.server_uri,
                    &s.product_uri,
                    &s.gateway_server_uri,
                    &s.semaphore_file_path,
                ])
                .chain(urls)
        };
        if texts().map(|t| t.as_str().len()).sum::<usize>() > l.max_registration_bytes
            || !texts().all(|t| is_clean(t.as_str()))
            || !urls.iter().all(|u| is_discovery_url(u.as_str()))
        {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        }
        Ok(())
    }

    /// Applies a registration whose ServerUri was authenticated. Returns the status of each
    /// configuration.
    pub fn register(
        &mut self,
        server: RegisteredServer,
        configurations: Option<&[ExtensionObject]>,
        semaphore: Option<PathBuf>,
        now: Instant,
    ) -> Result<(Vec<StatusCode>, Change), StatusCode> {
        let given = configurations.unwrap_or_default();
        if given.len() > MAX_CONFIGURATIONS {
            return Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        let uri = server.server_uri.as_str().to_owned();
        if uri.is_empty() {
            return Err(StatusCode::BAD_SERVER_URI_INVALID);
        }
        if !server.is_online {
            let change = match self.entries.remove(&uri) {
                Some(_) => Change::Removed,
                None => Change::Nothing,
            };
            return Ok((vec![StatusCode::GOOD; given.len()], change));
        }
        self.check(&server)?;
        let known = self.entries.contains_key(&uri);
        if !known && self.entries.len() >= self.limits.max_registrations {
            return Err(StatusCode::BAD_RESOURCE_UNAVAILABLE);
        }
        let default_name = server
            .server_names
            .iter()
            .flatten()
            .next()
            .map_or("", |n| n.text.as_str());
        let mut results = Vec::with_capacity(given.len());
        let mut accepted = Vec::new();
        for c in given {
            match configuration(c, default_name) {
                Ok(c) => {
                    results.push(StatusCode::GOOD);
                    accepted.push(c);
                }
                Err(status) => results.push(status),
            }
        }
        if accepted.is_empty() {
            accepted.push(MdnsConfiguration {
                name: truncate_name(default_name),
                capabilities: vec![NO_CAPABILITIES.into()],
            });
        }
        self.entries.insert(
            uri,
            Entry {
                server,
                configurations: accepted,
                renewed: now,
                semaphore,
            },
        );
        Ok((results, if known { Change::Renewed } else { Change::Added }))
    }

    /// What FindServersOnNetwork and mDNS tell about a server.
    pub fn network_servers(&self, uri: &str) -> Vec<NetworkServer> {
        let Some(e) = self.entries.get(uri) else {
            return Vec::new();
        };
        let urls = || {
            e.server
                .discovery_urls
                .iter()
                .flatten()
                .map(|u| u.as_str())
                .filter(|u| parse_endpoint_url(u).is_ok())
        };
        e.configurations
            .iter()
            .flat_map(|c| {
                urls().map(|u| NetworkServer {
                    name: c.name.clone(),
                    discovery_url: u.to_owned(),
                    capabilities: c.capabilities.clone(),
                })
            })
            .collect()
    }

    /// Removes the registrations that were not renewed; returns their ServerUris.
    pub fn expire(&mut self, now: Instant) -> Vec<String> {
        let lifetime = self.lifetime;
        let mut expired = Vec::new();
        self.entries.retain(|uri, e| {
            let keep = e.semaphore.is_some() || now.saturating_duration_since(e.renewed) < lifetime;
            if !keep {
                expired.push(uri.clone());
            }
            keep
        });
        expired
    }

    /// The semaphore files to check.
    pub fn semaphores(&self) -> Vec<(String, PathBuf)> {
        self.entries
            .iter()
            .filter_map(|(uri, e)| Some((uri.clone(), e.semaphore.clone()?)))
            .collect()
    }

    /// Removes a server whose semaphore file is gone, unless it registered again with another
    /// file.
    pub fn remove_semaphore(&mut self, uri: &str, path: &PathBuf) -> bool {
        let gone = self
            .entries
            .get(uri)
            .is_some_and(|e| e.semaphore.as_ref() == Some(path));
        if gone {
            self.entries.remove(uri);
        }
        gone
    }

    /// FindServers: `own` first, then the registered servers.
    pub fn find(
        &self,
        own: ApplicationDescription,
        uris: &[UaString],
        locales: &[UaString],
    ) -> Vec<ApplicationDescription> {
        let locales: Vec<&str> = locales.iter().map(|l| l.as_str()).collect();
        let describe = |e: &Entry| {
            let s = &e.server;
            ApplicationDescription {
                application_uri: s.server_uri.clone(),
                product_uri: s.product_uri.clone(),
                application_name: name_for(s.server_names.as_deref().unwrap_or_default(), &locales)
                    .cloned()
                    .unwrap_or_default(),
                application_type: s.server_type,
                gateway_server_uri: s.gateway_server_uri.clone(),
                discovery_profile_uri: UaString::null(),
                discovery_urls: s.discovery_urls.clone(),
            }
        };
        if uris.is_empty() {
            return std::iter::once(own)
                .chain(self.entries.values().map(describe))
                .collect();
        }
        // each server once, whatever the request repeats
        let wanted: std::collections::BTreeSet<&str> = uris.iter().map(|u| u.as_str()).collect();
        let mut out = Vec::new();
        if wanted.contains(own.application_uri.as_str()) {
            out.push(own);
        }
        out.extend(wanted.iter().filter_map(|u| self.entries.get(*u)).map(describe));
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const LIFETIME: Duration = Duration::from_secs(600);

    fn registry() -> Registry {
        let limits = RegistryLimits {
            max_registrations: 3,
            ..Default::default()
        };
        Registry::new(limits, LIFETIME)
    }

    fn server(uri: &str) -> RegisteredServer {
        RegisteredServer {
            server_uri: uri.into(),
            product_uri: "urn:product".into(),
            server_names: Some(vec![
                LocalizedText::new("en", "Pump"),
                LocalizedText::new("fr-FR", "Pompe"),
            ]),
            discovery_urls: Some(vec!["opc.tcp://host:4841/UA".into()]),
            is_online: true,
            ..Default::default()
        }
    }

    fn add(r: &mut Registry, s: RegisteredServer) -> Result<Change, StatusCode> {
        r.register(s, None, None, Instant::now()).map(|(_, c)| c)
    }

    fn uris(v: &[ApplicationDescription]) -> Vec<&str> {
        v.iter().map(|a| a.application_uri.as_str()).collect()
    }

    fn own() -> ApplicationDescription {
        ApplicationDescription {
            application_uri: "urn:lds".into(),
            ..Default::default()
        }
    }

    #[test]
    fn add_renew_remove() {
        let mut r = registry();
        assert_eq!(add(&mut r, server("urn:a")), Ok(Change::Added));
        assert_eq!(add(&mut r, server("urn:a")), Ok(Change::Renewed));
        let offline = RegisteredServer {
            server_uri: "urn:a".into(),
            ..Default::default()
        };
        assert_eq!(add(&mut r, offline.clone()), Ok(Change::Removed));
        assert_eq!(add(&mut r, offline), Ok(Change::Nothing));
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn invalid_registrations() {
        use StatusCode as S;
        type Edit = fn(&mut RegisteredServer);
        let cases: [(Edit, S); 14] = [
            (|s| s.server_uri = UaString::null(), S::BAD_SERVER_URI_INVALID),
            (
                |s| s.server_type = ApplicationType::Client,
                S::BAD_INVALID_ARGUMENT,
            ),
            (|s| s.server_names = None, S::BAD_SERVER_NAME_MISSING),
            (
                |s| s.server_names = Some(vec![LocalizedText::null()]),
                S::BAD_SERVER_NAME_MISSING,
            ),
            (|s| s.discovery_urls = Some(vec![]), S::BAD_DISCOVERY_URL_MISSING),
            (
                |s| s.discovery_urls = Some(vec!["".into()]),
                S::BAD_DISCOVERY_URL_MISSING,
            ),
            (
                |s| s.discovery_urls = Some(vec!["file:///etc/passwd".into()]),
                S::BAD_INVALID_ARGUMENT,
            ),
            (
                |s| s.discovery_urls = Some(vec!["https://".into()]),
                S::BAD_INVALID_ARGUMENT,
            ),
            (
                |s| s.discovery_urls = Some(vec!["opc.tcp://a:1/\n".into()]),
                S::BAD_INVALID_ARGUMENT,
            ),
            (
                |s| s.discovery_urls = Some(vec!["opc.tcp://a:1".into(); 11]),
                S::BAD_INVALID_ARGUMENT,
            ),
            (
                |s| s.server_names = Some(vec![LocalizedText::text("n"); 11]),
                S::BAD_INVALID_ARGUMENT,
            ),
            (
                |s| s.server_names = Some(vec![LocalizedText::text("a\u{1b}[2J")]),
                S::BAD_INVALID_ARGUMENT,
            ),
            (
                |s| s.product_uri = "x".repeat(5000).as_str().into(),
                S::BAD_INVALID_ARGUMENT,
            ),
            (|s| s.gateway_server_uri = "a\0b".into(), S::BAD_INVALID_ARGUMENT),
        ];
        for (i, (edit, status)) in cases.into_iter().enumerate() {
            let mut r = registry();
            let mut s = server("urn:a");
            edit(&mut s);
            assert_eq!(add(&mut r, s), Err(status), "case {i}");
            assert_eq!(r.len(), 0);
        }
    }

    #[test]
    fn full_registry_keeps_the_known_servers() {
        let mut r = registry();
        for u in ["urn:a", "urn:b", "urn:c"] {
            assert_eq!(add(&mut r, server(u)), Ok(Change::Added));
        }
        assert_eq!(
            add(&mut r, server("urn:d")),
            Err(StatusCode::BAD_RESOURCE_UNAVAILABLE)
        );
        assert_eq!(add(&mut r, server("urn:b")), Ok(Change::Renewed));
        assert_eq!(r.servers().len(), 3);
    }

    #[test]
    fn expiry() {
        let mut r = registry();
        let t = Instant::now();
        r.register(server("urn:a"), None, None, t).unwrap();
        r.register(server("urn:b"), None, None, t + LIFETIME / 2).unwrap();
        let file = PathBuf::from("/run/c");
        r.register(server("urn:c"), None, Some(file.clone()), t).unwrap();
        assert!(r.expire(t + LIFETIME - Duration::from_secs(1)).is_empty());
        assert_eq!(r.expire(t + LIFETIME), ["urn:a"]);
        assert_eq!(r.expire(t + 10 * LIFETIME), ["urn:b"]);
        // held by its file
        assert_eq!(r.semaphores(), [("urn:c".to_owned(), file.clone())]);
        assert!(!r.remove_semaphore("urn:c", &PathBuf::from("/run/other")));
        assert!(r.remove_semaphore("urn:c", &file));
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn find_filters_and_locales() {
        let mut r = registry();
        add(&mut r, server("urn:a")).unwrap();
        add(&mut r, server("urn:b")).unwrap();
        assert_eq!(uris(&r.find(own(), &[], &[])), ["urn:lds", "urn:a", "urn:b"]);
        let wanted = ["urn:b".into(), "urn:b".into(), "urn:x".into()];
        assert_eq!(uris(&r.find(own(), &wanted, &[])), ["urn:b"]);
        assert_eq!(uris(&r.find(own(), &["urn:lds".into()], &[])), ["urn:lds"]);
        let name = |locales: &[&str]| {
            let l: Vec<UaString> = locales.iter().map(|l| (*l).into()).collect();
            r.find(own(), &["urn:a".into()], &l)[0]
                .application_name
                .text
                .as_str()
                .to_owned()
        };
        assert_eq!(name(&[]), "Pump");
        assert_eq!(name(&["fr-FR"]), "Pompe");
        assert_eq!(name(&["FR"]), "Pompe");
        assert_eq!(name(&["de", "fr-CA", "en"]), "Pompe");
        assert_eq!(name(&["de"]), "Pump");
        assert_eq!(name(&["", "é"]), "Pump");
    }

    #[test]
    fn mdns_configurations() {
        let c = |name: &str, caps: &[&str]| {
            ExtensionObject::from_value(MdnsDiscoveryConfiguration {
                mdns_server_name: name.into(),
                server_capabilities: Some(caps.iter().map(|c| (*c).into()).collect()),
            })
        };
        let mut r = registry();
        let given = [
            c("pump-1", &["DA", "HD"]),
            c("", &[]),
            c(&"n".repeat(64), &[]),
            ExtensionObject::null(),
        ];
        let (results, _) = r
            .register(server("urn:a"), Some(&given), None, Instant::now())
            .unwrap();
        assert_eq!(
            results,
            [
                StatusCode::GOOD,
                StatusCode::GOOD,
                StatusCode::BAD_INVALID_ARGUMENT,
                StatusCode::BAD_NOT_SUPPORTED
            ]
        );
        let found = r.network_servers("urn:a");
        assert_eq!(found.len(), 2);
        assert_eq!(
            (found[0].name.as_str(), found[0].capabilities.len()),
            ("pump-1", 2)
        );
        assert_eq!(
            (found[1].name.as_str(), found[1].capabilities[0].as_str()),
            ("Pump", "NA")
        );
        let bad = [c("x", &["DA,HD"])];
        let (results, _) = r
            .register(server("urn:a"), Some(&bad), None, Instant::now())
            .unwrap();
        assert_eq!(results, [StatusCode::BAD_INVALID_ARGUMENT]);
        let many = vec![c("x", &[]); 5];
        assert_eq!(
            r.register(server("urn:a"), Some(&many), None, Instant::now()),
            Err(StatusCode::BAD_TOO_MANY_OPERATIONS)
        );
    }

    #[test]
    fn names_are_cut_on_a_character() {
        assert_eq!(truncate_name(&"é".repeat(40)).len(), 62);
        assert_eq!(truncate_name("a\u{7}b"), "ab");
    }
}
