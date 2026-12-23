//! Crawler, proxy and helpers against a local address space, and against a hostile server.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use futures::StreamExt;
use opcua_rs_address_space::{
    AccessContext, AddressSpace, MethodOptions, ObjectOptions, VariableOptions, VariableValue,
};
use opcua_rs_client::crawler::{CrawlLimit, CrawlOptions, Crawler};
use opcua_rs_client::proxy::NodeProxy;
use opcua_rs_client::pseudo_session::{OperationLimits, ValueType};
use opcua_rs_client::{ClientError, ClientResult, LocalSession, PseudoSession};
use opcua_rs_types::*;
use parking_lot::RwLock;

fn argument(name: &str, t: DataTypeId, rank: i32) -> Argument {
    Argument {
        name: name.into(),
        data_type: t.into(),
        value_rank: rank,
        ..Default::default()
    }
}

/// `Objects/1:Boiler` with `1:Level`, `1:SetPoint` (writable), property `1:Unit`, `1:Fill(volume,
/// tags) -> duration`, and a loop `Boiler -> Pump -> Boiler`.
fn local() -> (LocalSession, NodeId) {
    let mut space = AddressSpace::new_standard().unwrap();
    let ns = space.register_namespace("urn:test");
    let mut n = space.namespace(ns);
    let boiler = n
        .add_object(ObjectOptions {
            browse_name: "Boiler".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })
        .unwrap();
    for (name, access) in [
        ("Level", AccessLevelType::CURRENT_READ),
        (
            "SetPoint",
            AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
        ),
    ] {
        n.add_variable(VariableOptions {
            browse_name: name.into(),
            component_of: Some(boiler.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: access,
            value: VariableValue::Static(DataValue::new_now(4.5)),
            ..Default::default()
        })
        .unwrap();
    }
    n.add_variable(VariableOptions {
        browse_name: "Unit".into(),
        property_of: Some(boiler.clone()),
        data_type: DataTypeId::String.into(),
        access_level: AccessLevelType::CURRENT_READ,
        value: VariableValue::Static(DataValue::new_now("m")),
        ..Default::default()
    })
    .unwrap();
    n.add_method(MethodOptions {
        browse_name: "Fill".into(),
        component_of: boiler.clone(),
        input_arguments: vec![
            argument("volume", DataTypeId::Duration, -1),
            argument("tags", DataTypeId::String, 1),
        ],
        output_arguments: vec![argument("duration", DataTypeId::Double, -1)],
        handler: Arc::new(|_, args| match args.first() {
            Some(Variant::Double(v)) => Ok(vec![Variant::Double(v * 2.0)]),
            _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
        }),
        ..Default::default()
    })
    .unwrap();
    let pump = n
        .add_object(ObjectOptions {
            browse_name: "Pump".into(),
            component_of: Some(boiler.clone()),
            ..Default::default()
        })
        .unwrap();
    space
        .add_reference(&pump, &ReferenceTypeId::Organizes.into(), &boiler, true)
        .unwrap();
    (
        LocalSession::new(Arc::new(RwLock::new(space)), AccessContext::anonymous()),
        boiler,
    )
}

#[tokio::test]
async fn crawl_with_cycle_and_attributes() {
    let (s, boiler) = local();
    let tree = Crawler::new(&s)
        .attributes([AttributeId::Value, AttributeId::DataType])
        .crawl(boiler.clone())
        .await
        .unwrap();
    // Boiler, Level, SetPoint, Unit, Fill (+ 2 argument properties), Pump
    assert_eq!(tree.len(), 8);
    assert_eq!((tree.summary.nodes, tree.summary.limit), (8, None));
    let names: Vec<&str> = tree.iter().map(|n| n.browse_name.name.as_str()).collect();
    assert_eq!(names[0], "Boiler");
    let fill = names.iter().position(|n| *n == "Fill").unwrap();
    assert_eq!(names[fill + 1], "InputArguments");
    let level = tree
        .children(&boiler)
        .find(|n| n.browse_name.name.as_str() == "Level")
        .unwrap();
    assert_eq!(level.value(), Some(&Variant::Double(4.5)));
    assert_eq!((level.depth, level.node_class), (1, NodeClass::Variable));
    assert_eq!(level.parent.as_ref(), Some(&boiler));
    // the loop back to the boiler is in the references, not in the tree
    let pump = tree
        .iter()
        .find(|n| n.browse_name.name.as_str() == "Pump")
        .unwrap();
    assert_eq!(pump.references.len(), 1);
    assert_eq!(tree.children(&pump.node_id).count(), 0);
}

#[tokio::test]
async fn crawl_the_standard_address_space() {
    let (s, _) = local();
    let tree = Crawler::new(&s).crawl(ObjectId::RootFolder).await.unwrap();
    assert!(tree.len() > 1500, "{}", tree.len());
    assert_eq!(tree.summary.failed, 0);
    assert_eq!(tree.iter().count(), tree.len());
    // each node once, after its parent
    let mut stream = Crawler::new(&s).stream(ObjectId::RootFolder);
    let mut seen = std::collections::HashSet::new();
    while let Some(n) = stream.next().await {
        let n = n.unwrap();
        assert!(n.parent.as_ref().is_none_or(|p| seen.contains(p)));
        assert!(seen.insert(n.node_id));
    }
    assert_eq!(seen.len(), tree.len());
    // limits
    let c = Crawler::new(&s).max_nodes(100);
    let t = c.crawl(ObjectId::RootFolder).await.unwrap();
    assert_eq!((t.len(), t.summary.limit), (100, Some(CrawlLimit::Nodes)));
    let t = Crawler::new(&s)
        .max_depth(1)
        .crawl(ObjectId::RootFolder)
        .await
        .unwrap();
    assert_eq!((t.len(), t.summary.limit), (4, Some(CrawlLimit::Depth)));
    // filters
    let t = Crawler::new(&s)
        .filter(|r| r.browse_name.name.as_str() != "Server")
        .crawl(ObjectId::ObjectsFolder)
        .await
        .unwrap();
    assert!(t.get(&ObjectId::Server.into()).is_none());
    let options = CrawlOptions {
        excluded_reference_types: vec![ReferenceTypeId::HasProperty.into()],
        ..Default::default()
    };
    let t = Crawler::with_options(&s, options)
        .crawl(ObjectId::Server)
        .await
        .unwrap();
    assert!(
        t.iter()
            .all(|n| n.reference_type != Some(ReferenceTypeId::HasProperty.into()))
    );
    let e = Crawler::new(&s).crawl(NodeId::numeric(5, 5)).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_NODE_ID_UNKNOWN);
}

#[tokio::test]
async fn proxy_on_a_local_address_space() {
    let (s, _) = local();
    let boiler = NodeProxy::from_path(&s, "/Objects/1:Boiler").await.unwrap();
    assert_eq!(boiler.browse_name(), &QualifiedName::new(1, "Boiler"));
    assert_eq!(boiler.children().await.unwrap().len(), 5);
    let level = boiler.variable("Level").await.unwrap();
    assert_eq!(level.get::<f64>().await.unwrap(), 4.5);
    assert_eq!(
        level.get::<bool>().await.unwrap_err().status_code(),
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert_eq!(
        level.set(1.0).await.unwrap_err().status_code(),
        StatusCode::BAD_NOT_WRITABLE
    );
    let set_point = boiler.variable("1:SetPoint").await.unwrap();
    set_point.set(7.25).await.unwrap();
    assert_eq!(set_point.get::<f64>().await.unwrap(), 7.25);
    assert_eq!(
        set_point.value_type().await.unwrap(),
        ValueType::BuiltIn(VariantTypeId::Double)
    );
    let unit: String = boiler.property("Unit").await.unwrap().get().await.unwrap();
    assert_eq!(unit, "m");
    for missing in ["Nope", "2:Level"] {
        let e = boiler.child(missing).await.unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_NO_MATCH, "{missing}");
    }
    assert!(boiler.property("Level").await.is_err());

    let fill = boiler.method("Fill").await.unwrap();
    // Duration is a subtype of Double
    assert_eq!(fill.input_types()[0], ValueType::BuiltIn(VariantTypeId::Double));
    let out = fill
        .call(&[("tags", vec!["a", "b"].into()), ("volume", 3.0.into())])
        .await
        .unwrap();
    assert_eq!(out.get("duration"), Some(&Variant::Double(6.0)));
    for (args, message) in [
        (
            vec![("volume", Variant::Double(1.0))],
            "missing argument \"tags\"",
        ),
        (
            vec![("volume", 1i32.into()), ("tags", vec!["a"].into())],
            "expected Double, got Int32",
        ),
        (
            vec![("volume", 1.0.into()), ("tags", "a".into())],
            "expected String[], got String",
        ),
        (vec![("speed", 1.0.into())], "unknown argument \"speed\""),
        (
            vec![("volume", 1.0.into()), ("volume", 1.0.into())],
            "given twice",
        ),
    ] {
        let e = fill.call(&args).await.unwrap_err();
        assert!(matches!(e, ClientError::Config(_)), "{e}");
        assert!(e.to_string().contains(message), "{e}");
    }
}

#[tokio::test]
async fn helpers() {
    let (s, boiler) = local();
    let attributes = s.read_all_attributes(&boiler).await.unwrap();
    assert!(attributes.iter().any(|(a, _)| *a == AttributeId::EventNotifier));
    assert!(attributes.iter().all(|(a, _)| *a != AttributeId::Value));
    assert!(s.read_all_attributes(&NodeId::numeric(9, 9)).await.is_err());
    let id = s.find_method(&boiler, "1:Fill").await.unwrap();
    let args = s.argument_definitions(&id).await.unwrap();
    assert_eq!((args.inputs.len(), args.outputs.len()), (2, 1));
    assert_eq!(
        s.value_type(&DataTypeId::ServerState.into()).await.unwrap(),
        ValueType::BuiltIn(VariantTypeId::Int32)
    );
    assert_eq!(
        s.value_type(&NodeId::numeric(7, 7)).await.unwrap(),
        ValueType::Any
    );
    assert!(s.history_configuration(&boiler).await.unwrap().is_none());
    // continuation points of the local session
    let d = BrowseDescription {
        node_id: boiler,
        include_subtypes: true,
        result_mask: 63,
        ..Default::default()
    };
    let r = s.browse_raw(std::slice::from_ref(&d), 2).await.unwrap().remove(0);
    let mut n = r.references.unwrap().len();
    let mut cp = r.continuation_point;
    while !cp.as_bytes().is_empty() {
        let r = s.browse_next(&[cp], false).await.unwrap().remove(0);
        n += r.references.unwrap().len();
        cp = r.continuation_point;
    }
    assert_eq!(n, s.browse_all(&[d], 100).await.unwrap()[0].references.len());
}

/// How the hostile server behaves.
#[derive(Clone, Copy, PartialEq)]
enum Trick {
    /// Every node has new children, for ever.
    Endless,
    /// One reference per page and always a continuation point.
    Pages,
    /// Empty pages with a continuation point.
    EmptyPages,
    /// Children with large names.
    Large,
    /// At most 3 nodes per request, whatever the published limits.
    Small,
    /// One continuation point for the whole session.
    FewPoints,
    /// Fewer results than operations.
    WrongCount,
}

struct Hostile {
    trick: Trick,
    next: AtomicU32,
    requests: AtomicUsize,
    points: AtomicUsize,
}

impl Hostile {
    fn new(trick: Trick) -> Self {
        Self {
            trick,
            next: AtomicU32::new(1000),
            requests: AtomicUsize::new(0),
            points: AtomicUsize::new(0),
        }
    }

    fn references(&self, n: usize, name: &str) -> Option<Vec<ReferenceDescription>> {
        Some(
            (0..n)
                .map(|_| ReferenceDescription {
                    reference_type_id: ReferenceTypeId::Organizes.into(),
                    is_forward: true,
                    node_id: ExpandedNodeId::new(NodeId::numeric(
                        1,
                        self.next.fetch_add(1, Ordering::Relaxed),
                    )),
                    browse_name: QualifiedName::new(1, name),
                    ..Default::default()
                })
                .collect(),
        )
    }

    fn result(&self, n: usize, point: bool) -> BrowseResult {
        BrowseResult {
            status_code: StatusCode::GOOD,
            continuation_point: if point {
                vec![1u8].into()
            } else {
                ByteString::null()
            },
            references: self.references(n, "x"),
        }
    }
}

impl PseudoSession for Hostile {
    async fn read(&self, nodes: &[ReadValueId]) -> ClientResult<Vec<DataValue>> {
        Ok(nodes.iter().map(|_| DataValue::new(1i32)).collect())
    }

    async fn write(&self, _: &[WriteValue]) -> ClientResult<Vec<StatusCode>> {
        Ok(Vec::new())
    }

    async fn browse_raw(&self, nodes: &[BrowseDescription], _: u32) -> ClientResult<Vec<BrowseResult>> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
        if self.trick == Trick::Small && nodes.len() > 3 {
            return Err(ClientError::Status(StatusCode::BAD_TOO_MANY_OPERATIONS));
        }
        if self.trick == Trick::WrongCount {
            return Ok(Vec::new());
        }
        Ok(nodes
            .iter()
            .map(|d| match self.trick {
                Trick::Endless => self.result(50, false),
                Trick::Pages => self.result(1, true),
                Trick::EmptyPages => self.result(0, true),
                Trick::Large => BrowseResult {
                    references: self.references(10, &"x".repeat(100_000)),
                    ..Default::default()
                },
                Trick::Small => self.result(if d.node_id == ObjectId::RootFolder { 50 } else { 0 }, false),
                Trick::FewPoints
                    if d.node_id != ObjectId::RootFolder && d.node_id.as_numeric() < Some(1020) =>
                {
                    if self.points.swap(1, Ordering::Relaxed) == 0 {
                        self.result(1, true)
                    } else {
                        BrowseResult {
                            status_code: StatusCode::BAD_NO_CONTINUATION_POINTS,
                            ..Default::default()
                        }
                    }
                }
                Trick::FewPoints => {
                    self.result(if d.node_id == ObjectId::RootFolder { 20 } else { 0 }, false)
                }
                Trick::WrongCount => unreachable!(),
            })
            .collect())
    }

    async fn browse_next(&self, points: &[ByteString], release: bool) -> ClientResult<Vec<BrowseResult>> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.points.store(0, Ordering::Relaxed);
        Ok(points
            .iter()
            .map(|_| match self.trick {
                _ if release => BrowseResult::default(),
                Trick::EmptyPages => self.result(0, true),
                Trick::FewPoints => self.result(1, false),
                _ => self.result(1, true),
            })
            .collect())
    }

    async fn translate_browse_paths(&self, _: &[BrowsePath]) -> ClientResult<Vec<BrowsePathResult>> {
        Ok(Vec::new())
    }

    async fn call_raw(&self, _: &[CallMethodRequest]) -> ClientResult<Vec<CallMethodResult>> {
        Ok(Vec::new())
    }
}

async fn crawl_hostile(trick: Trick) -> (Hostile, opcua_rs_client::CrawlTree) {
    let s = Hostile::new(trick);
    let options = CrawlOptions {
        max_nodes: 2_000,
        max_references: 5_000,
        max_references_per_node: 100,
        max_bytes: 20_000_000,
        ..Default::default()
    };
    let t = Crawler::with_options(&s, options)
        .crawl(ObjectId::RootFolder)
        .await
        .unwrap();
    (s, t)
}

#[tokio::test]
async fn hostile_servers_are_bounded() {
    let (_, t) = crawl_hostile(Trick::Endless).await;
    assert!(t.len() <= 2_000);
    assert!(t.summary.limit.is_some());

    let (s, t) = crawl_hostile(Trick::Pages).await;
    assert_eq!(t.root().unwrap().references.len(), 100);
    assert!(t.root().unwrap().truncated);
    assert!(t.summary.limit.is_some());
    assert!(s.requests.load(Ordering::Relaxed) < 20_000);

    let (s, t) = crawl_hostile(Trick::EmptyPages).await;
    assert_eq!(t.len(), 1);
    assert!(s.requests.load(Ordering::Relaxed) <= 3);

    let (_, t) = crawl_hostile(Trick::Large).await;
    assert!(t.summary.limit.is_some());
    let held: usize = t
        .iter()
        .flat_map(|n| &n.references)
        .map(|r| r.browse_name.name.as_str().len())
        .sum();
    assert!(held < 45_000_000, "{held}");

    let s = Hostile::new(Trick::WrongCount);
    assert!(Crawler::new(&s).crawl(ObjectId::RootFolder).await.is_err());
}

#[tokio::test]
async fn unpublished_server_limits_are_respected() {
    let (_, t) = crawl_hostile(Trick::Small).await;
    assert_eq!((t.len(), t.summary.failed), (51, 0));
    let (_, t) = crawl_hostile(Trick::FewPoints).await;
    // 20 nodes with 2 references each, one continuation point at a time
    assert_eq!((t.len(), t.summary.failed), (61, 0));
}

#[test]
fn batch_sizes() {
    assert_eq!(OperationLimits::batch(0, 100), 100);
    assert_eq!(OperationLimits::batch(10, 100), 10);
    assert_eq!(OperationLimits::batch(1000, 100), 100);
}

#[tokio::test]
async fn alias_names() {
    use opcua_rs_client::alias::{escape_pattern, find_alias, resolve_alias};
    let (s, boiler) = local();
    let space = s.address_space().clone();
    AddressSpace::bind_alias_methods(&space).unwrap();
    let area = {
        let mut space = space.write();
        let tags = ObjectId::TagVariables.into();
        space
            .add_alias(&tags, QualifiedName::new(1, "B_1"), std::slice::from_ref(&boiler))
            .unwrap();
        let area = space
            .add_alias_category(&tags, QualifiedName::new(1, "Area"))
            .unwrap();
        space
            .add_alias(&area, QualifiedName::new(1, "BX1"), &[ObjectId::Server.into()])
            .unwrap();
        area
    };
    assert_eq!(escape_pattern("a_[b]%"), "a\\_\\[b\\]\\%");
    let null = NodeId::NULL;
    let all = find_alias(&s, &ObjectId::Aliases.into(), "B_1", &null)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    // the category made at run time answers through the method of its type
    assert_eq!(find_alias(&s, &area, "%", &null).await.unwrap().len(), 1);
    let nodes = resolve_alias(&s, "B_1").await.unwrap();
    assert_eq!(nodes, [ExpandedNodeId::new(boiler)]);
    let e = resolve_alias(&s, "B%").await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_NO_MATCH);
}
