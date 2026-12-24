//! Crawl of an address space (port of node-opcua-client-crawler).
//!
//! [`Crawler`] browses the nodes reachable from a starting node, several requests at a time, in
//! batches that respect the operation limits published by the server. The nodes come as a stream
//! ([`Crawler::stream`]: each node once, always after its parent) or as a tree
//! ([`Crawler::crawl`]).
//!
//! ```no_run
//! use futures::StreamExt;
//! use opcua_rs_client::crawler::Crawler;
//! use opcua_rs_client::ObjectId;
//!
//! # async fn demo(session: opcua_rs_client::Session) -> opcua_rs_client::ClientResult<()> {
//! let tree = Crawler::new(&session).max_depth(5).crawl(ObjectId::ObjectsFolder).await?;
//! for node in tree.iter() {
//!     println!("{}{}", "  ".repeat(node.depth), node.browse_name);
//! }
//!
//! let crawler = Crawler::new(&session);
//! let mut nodes = crawler.stream(ObjectId::ObjectsFolder);
//! while let Some(node) = nodes.next().await {
//!     println!("{}", node?.node_id);
//! }
//! println!("{:?}", nodes.summary());
//! # Ok(()) }
//! ```
//!
//! # Limits
//!
//! The server is not trusted: cycles are cut (a node is browsed once), and the depth, the number
//! of nodes, of references and the memory retained are limited ([`CrawlOptions`]). A crawl
//! stopped by a limit is not an error: [`CrawlSummary::limit`] tells which one. Every response
//! must bring at least one reference, so the number of requests is bounded too.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures::Stream;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use opcua_rs_types::{
    AttributeId, BinaryEncode, BrowseDescription, BrowseDirection, BrowseResultMask, DataValue,
    LocalizedText, NodeClass, NodeId, QualifiedName, ReadValueId, ReferenceDescription, ReferenceTypeId,
    StatusCode, Variant,
};

use crate::error::{ClientError, ClientResult};
use crate::pseudo_session::{
    BrowseBounds, BrowsedNode, OperationLimits, PseudoSession, browse_batch, is_too_large, reference_size,
};

/// Attempts for a node the server had no continuation point for.
const CONTINUATION_POINT_RETRIES: u32 = 5;

/// What to crawl, and the limits of a crawl.
#[derive(Debug, Clone, PartialEq)]
pub struct CrawlOptions {
    /// Depth of the last nodes returned, the starting node being at 0 (default 100).
    pub max_depth: usize,
    /// Nodes returned at most (default 100 000).
    pub max_nodes: usize,
    /// References read per node (default 10 000).
    pub max_references_per_node: usize,
    /// References read in total (default 2 000 000).
    pub max_references: usize,
    /// Approximate memory retained: the identifiers of the nodes seen, the nodes waiting and,
    /// for [`Crawler::crawl`], the tree (default 256 MiB).
    pub max_bytes: usize,
    /// Requests sent at the same time (default 4).
    pub concurrency: usize,
    /// Nodes per Browse request, lowered to MaxNodesPerBrowse (default 100).
    pub batch_size: usize,
    /// References followed: this type and, with `include_subtypes`, its subtypes (default
    /// HierarchicalReferences).
    pub reference_type: NodeId,
    /// Also follow the subtypes of `reference_type` (default `true`).
    pub include_subtypes: bool,
    /// Reference types ignored, exactly (not their subtypes).
    pub excluded_reference_types: Vec<NodeId>,
    /// Direction of the references followed (default Forward).
    pub direction: BrowseDirection,
    /// Node classes of the targets, as a mask of [`NodeClass`] values; 0 for all (default).
    pub node_class_mask: u32,
    /// Attributes read for every node (default: none; the browse name, display name, class and
    /// type definition come from the references).
    pub attributes: Vec<AttributeId>,
}

impl Default for CrawlOptions {
    fn default() -> Self {
        Self {
            max_depth: 100,
            max_nodes: 100_000,
            max_references_per_node: 10_000,
            max_references: 2_000_000,
            max_bytes: 256 * 1024 * 1024,
            concurrency: 4,
            batch_size: 100,
            reference_type: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: true,
            excluded_reference_types: Vec::new(),
            direction: BrowseDirection::Forward,
            node_class_mask: 0,
            attributes: Vec::new(),
        }
    }
}

/// The limit that shortened a crawl.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrawlLimit {
    /// [`CrawlOptions::max_depth`].
    Depth,
    /// [`CrawlOptions::max_nodes`].
    Nodes,
    /// [`CrawlOptions::max_references_per_node`] or [`CrawlOptions::max_references`], or
    /// references left out for lack of memory.
    References,
    /// [`CrawlOptions::max_bytes`].
    Memory,
}

/// Counters of a crawl.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrawlSummary {
    /// Nodes browsed.
    pub nodes: usize,
    /// References read.
    pub references: usize,
    /// Nodes whose Browse failed ([`CrawledNode::status`]).
    pub failed: usize,
    /// First limit reached: some nodes or references are missing.
    pub limit: Option<CrawlLimit>,
}

/// A node found by a [`Crawler`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CrawledNode {
    /// The node.
    pub node_id: NodeId,
    /// BrowseName.
    pub browse_name: QualifiedName,
    /// DisplayName.
    pub display_name: LocalizedText,
    /// NodeClass.
    pub node_class: NodeClass,
    /// Type definition of an Object or a Variable.
    pub type_definition: Option<NodeId>,
    /// The node it was first reached from; `None` for the starting node.
    pub parent: Option<NodeId>,
    /// Type of the reference it was first reached with.
    pub reference_type: Option<NodeId>,
    /// Distance to the starting node.
    pub depth: usize,
    /// Status of the Browse of the node.
    pub status: StatusCode,
    /// The references followed from this node (after the filters).
    pub references: Vec<ReferenceDescription>,
    /// The attributes asked with [`CrawlOptions::attributes`], in the same order.
    pub attributes: Vec<(AttributeId, DataValue)>,
    /// Some references of the node are missing.
    pub truncated: bool,
}

impl CrawledNode {
    /// An attribute asked with [`CrawlOptions::attributes`].
    pub fn attribute(&self, id: AttributeId) -> Option<&DataValue> {
        self.attributes.iter().find(|(a, _)| *a == id).map(|(_, v)| v)
    }

    /// Value of the Value attribute, when it was asked and read without error.
    pub fn value(&self) -> Option<&Variant> {
        let v = self.attribute(AttributeId::Value)?;
        if v.status().is_bad() {
            None
        } else {
            v.value.as_ref()
        }
    }

    /// Approximate memory held.
    fn size(&self) -> usize {
        let names = self.node_id.byte_len() + self.browse_name.byte_len() + self.display_name.byte_len();
        let references: usize = self.references.iter().map(reference_size).sum();
        let attributes: usize = self.attributes.iter().map(|(_, v)| value_size(v)).sum();
        std::mem::size_of::<Self>() + names + references + attributes
    }
}

pub(crate) fn value_size(v: &DataValue) -> usize {
    std::mem::size_of::<DataValue>().saturating_add(v.byte_len())
}

type Filter = Arc<dyn Fn(&ReferenceDescription) -> bool + Send + Sync>;

/// Crawls an address space through any [`PseudoSession`]: a [`Session`](crate::Session) or a
/// [`LocalSession`](crate::LocalSession). See the [module documentation](self).
#[derive(Clone)]
pub struct Crawler<'a, S> {
    session: &'a S,
    options: CrawlOptions,
    filter: Option<Filter>,
}

impl<S> fmt::Debug for Crawler<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crawler")
            .field("options", &self.options)
            .field("filter", &self.filter.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a, S: PseudoSession> Crawler<'a, S> {
    /// A crawler with the default options.
    pub fn new(session: &'a S) -> Self {
        Self::with_options(session, CrawlOptions::default())
    }

    /// A crawler with the given options.
    pub fn with_options(session: &'a S, options: CrawlOptions) -> Self {
        Self {
            session,
            options,
            filter: None,
        }
    }

    /// Sets [`CrawlOptions::max_depth`].
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.options.max_depth = depth;
        self
    }

    /// Sets [`CrawlOptions::max_nodes`].
    pub fn max_nodes(mut self, nodes: usize) -> Self {
        self.options.max_nodes = nodes;
        self
    }

    /// Sets [`CrawlOptions::reference_type`].
    pub fn reference_type(mut self, reference_type: impl Into<NodeId>) -> Self {
        self.options.reference_type = reference_type.into();
        self
    }

    /// Reads attributes of every node, see [`CrawlOptions::attributes`].
    pub fn attributes(mut self, attributes: impl IntoIterator<Item = AttributeId>) -> Self {
        self.options.attributes = attributes.into_iter().collect();
        self
    }

    /// Follows only the references for which `keep` returns `true`.
    pub fn filter(mut self, keep: impl Fn(&ReferenceDescription) -> bool + Send + Sync + 'static) -> Self {
        self.filter = Some(Arc::new(keep));
        self
    }

    /// Crawls from `start` and returns the nodes as they are browsed. Nothing is requested while
    /// nodes already received are waiting to be consumed.
    ///
    /// The stream ends after an error (connection lost, starting node unknown...). A node whose
    /// Browse fails is not an error: it has a bad [`status`](CrawledNode::status).
    pub fn stream(&self, start: impl Into<NodeId>) -> CrawlStream<'a, S> {
        let (session, start) = (self.session, start.into());
        let shared = Arc::new(Shared {
            options: self.options.clone(),
            filter: self.filter.clone(),
        });
        CrawlStream {
            session,
            shared,
            init: Some(Box::pin(prepare(session, start))),
            queue: VecDeque::new(),
            running: FuturesUnordered::new(),
            ready: VecDeque::new(),
            seen: HashSet::new(),
            limits: OperationLimits::default(),
            bytes: 0,
            summary: CrawlSummary::default(),
        }
    }

    /// Crawls from `start` into a tree.
    pub async fn crawl(&self, start: impl Into<NodeId>) -> ClientResult<CrawlTree> {
        use futures::StreamExt;
        let mut stream = self.stream(start);
        let mut tree = CrawlTree::default();
        while let Some(node) = stream.next().await {
            let node = node?;
            stream.charge(node.size());
            tree.push(node);
        }
        tree.summary = stream.summary();
        Ok(tree)
    }
}

struct Shared {
    options: CrawlOptions,
    filter: Option<Filter>,
}

/// Operation limits, and the starting node read from the server.
async fn prepare<S: PseudoSession>(
    session: &S,
    start: NodeId,
) -> ClientResult<(OperationLimits, CrawledNode)> {
    let limits = session.operation_limits().await?;
    let mut values = Vec::with_capacity(3);
    for a in [
        AttributeId::NodeClass,
        AttributeId::BrowseName,
        AttributeId::DisplayName,
    ] {
        // one by one: the server may only accept a few nodes per request
        values.extend(session.read(&[ReadValueId::new(start.clone(), a)]).await?);
    }
    let value = |i: usize| values.get(i).and_then(|v: &DataValue| v.value.as_ref());
    if let Some(v) = values.first()
        && v.status().is_bad()
    {
        return Err(ClientError::Status(v.status()));
    }
    let class = value(0)
        .and_then(|v| i32::try_from(v).ok())
        .and_then(|v| NodeClass::try_from(v).ok());
    Ok((
        limits,
        CrawledNode {
            node_class: class.unwrap_or_default(),
            browse_name: value(1)
                .and_then(|v| QualifiedName::try_from(v).ok())
                .unwrap_or_default(),
            display_name: value(2)
                .and_then(|v| LocalizedText::try_from(v).ok())
                .unwrap_or_default(),
            node_id: start,
            ..Default::default()
        },
    ))
}

/// Browses a batch of nodes and reads their attributes.
async fn visit<S: PseudoSession>(
    session: &S,
    shared: Arc<Shared>,
    limits: OperationLimits,
    mut batch: Vec<CrawledNode>,
) -> ClientResult<Vec<CrawledNode>> {
    let o = &shared.options;
    let description = |n: &CrawledNode| BrowseDescription {
        node_id: n.node_id.clone(),
        browse_direction: o.direction,
        reference_type_id: o.reference_type.clone(),
        include_subtypes: o.include_subtypes,
        node_class_mask: o.node_class_mask,
        result_mask: BrowseResultMask::All.as_i32().unsigned_abs(),
    };
    let bounds = BrowseBounds {
        page_size: 0,
        max_references: o.max_references_per_node,
        max_bytes: o.max_bytes / o.concurrency.max(1),
    };
    let results = browse_batch(session, batch.iter().map(description).collect(), bounds).await?;
    for (node, mut result) in batch.iter_mut().zip(results) {
        // the continuation points of a session are few: such nodes are browsed again alone
        for attempt in 1..=CONTINUATION_POINT_RETRIES {
            if result.status.code() != StatusCode::BAD_NO_CONTINUATION_POINTS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20) * attempt).await;
            let again = browse_batch(session, vec![description(node)], bounds).await?;
            result = again.into_iter().next().unwrap_or_default();
        }
        let BrowsedNode {
            status,
            references,
            truncated,
        } = result;
        node.status = status;
        node.truncated = truncated;
        node.references = references;
        node.references.retain(|r| {
            !o.excluded_reference_types.contains(&r.reference_type_id)
                && shared.filter.as_ref().is_none_or(|keep| keep(r))
        });
    }
    if !o.attributes.is_empty() {
        let ids: Vec<ReadValueId> = batch
            .iter()
            .flat_map(|n| {
                o.attributes
                    .iter()
                    .map(|a| ReadValueId::new(n.node_id.clone(), *a))
            })
            .collect();
        let size = OperationLimits::batch(limits.max_nodes_per_read, 500);
        let mut values = read_batch(session, ids, size, bounds.max_bytes)
            .await?
            .into_iter();
        for node in &mut batch {
            node.attributes = o.attributes.iter().copied().zip(values.by_ref()).collect();
        }
    }
    Ok(batch)
}

/// Reads any number of attributes, `batch_size` per request, split again when the server finds a
/// request or its response too large, or when a value is malformed. Values beyond `max_bytes` are replaced by
/// `BadResponseTooLarge`.
pub(crate) async fn read_batch<S: PseudoSession + ?Sized>(
    session: &S,
    nodes: Vec<ReadValueId>,
    batch_size: usize,
    max_bytes: usize,
) -> ClientResult<Vec<DataValue>> {
    let mut out: Vec<DataValue> = Vec::with_capacity(nodes.len());
    let mut bytes = max_bytes;
    let mut todo: VecDeque<&[ReadValueId]> = nodes.chunks(batch_size.max(1)).collect();
    while let Some(chunk) = todo.pop_front() {
        match session.read(chunk).await {
            Ok(values) if values.len() == chunk.len() => {
                for v in values {
                    let size = value_size(&v);
                    if size > bytes {
                        out.push(DataValue::from_status(StatusCode::BAD_RESPONSE_TOO_LARGE));
                    } else {
                        bytes -= size;
                        out.push(v);
                    }
                }
            }
            Ok(_) => return Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR)),
            // also a value that cannot be decoded: only this one is lost
            Err(e)
                if is_too_large(e.status_code())
                    || e.status_code().code() == StatusCode::BAD_DECODING_ERROR =>
            {
                if chunk.len() == 1 {
                    out.push(DataValue::from_status(e.status_code()));
                } else {
                    let (a, b) = chunk.split_at(chunk.len() / 2);
                    todo.push_front(b);
                    todo.push_front(a);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

type Batch<'a> = BoxFuture<'a, ClientResult<Vec<CrawledNode>>>;

/// The nodes of a crawl, see [`Crawler::stream`].
pub struct CrawlStream<'a, S> {
    session: &'a S,
    shared: Arc<Shared>,
    init: Option<BoxFuture<'a, ClientResult<(OperationLimits, CrawledNode)>>>,
    /// Nodes found, not browsed yet.
    queue: VecDeque<CrawledNode>,
    running: FuturesUnordered<Batch<'a>>,
    ready: VecDeque<CrawledNode>,
    /// Every node queued so far: cycles end here.
    seen: HashSet<NodeId>,
    limits: OperationLimits,
    bytes: usize,
    summary: CrawlSummary,
}

impl<S> fmt::Debug for CrawlStream<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrawlStream")
            .field("queued", &self.queue.len())
            .field("running", &self.running.len())
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

impl<S> CrawlStream<'_, S> {
    /// Counters so far; final when the stream has ended.
    pub fn summary(&self) -> CrawlSummary {
        self.summary
    }

    fn reached(&mut self, limit: CrawlLimit) {
        self.summary.limit.get_or_insert(limit);
    }

    /// Accounts for memory retained by the caller of the stream.
    fn charge(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes);
    }

    fn stop(&mut self) {
        self.init = None;
        self.queue.clear();
        self.running.clear();
    }

    /// Queues the targets not seen yet.
    fn accept(&mut self, node: &CrawledNode) {
        let o = &self.shared.options;
        let (max_depth, max_nodes, max_bytes, max_references) =
            (o.max_depth, o.max_nodes, o.max_bytes, o.max_references);
        self.summary.nodes += 1;
        self.summary.references = self.summary.references.saturating_add(node.references.len());
        if node.status.is_bad() {
            self.summary.failed += 1;
        }
        if node.truncated {
            self.reached(CrawlLimit::References);
        }
        for r in &node.references {
            // nodes of other servers are not followed
            if r.node_id.server_index != 0 || !r.node_id.namespace_uri.as_str().is_empty() {
                continue;
            }
            let id = &r.node_id.node_id;
            if id.is_null() || self.seen.contains(id) {
                continue;
            }
            if node.depth >= max_depth {
                self.reached(CrawlLimit::Depth);
                return;
            }
            if self.seen.len() >= max_nodes {
                self.reached(CrawlLimit::Nodes);
                return;
            }
            if self.summary.references > max_references {
                self.reached(CrawlLimit::References);
                return;
            }
            let child = CrawledNode {
                node_id: id.clone(),
                browse_name: r.browse_name.clone(),
                display_name: r.display_name.clone(),
                node_class: r.node_class,
                type_definition: (!r.type_definition.node_id.is_null())
                    .then(|| r.type_definition.node_id.clone()),
                parent: Some(node.node_id.clone()),
                reference_type: Some(r.reference_type_id.clone()),
                depth: node.depth + 1,
                ..Default::default()
            };
            // the node in the queue (until browsed) and its id in `seen`
            let size = child.size().saturating_add(2 * id.byte_len() + 64);
            if self.bytes.saturating_add(size) > max_bytes {
                self.reached(CrawlLimit::Memory);
                return;
            }
            self.bytes += size;
            self.seen.insert(id.clone());
            self.queue.push_back(child);
        }
    }
}

impl<'a, S: PseudoSession> CrawlStream<'a, S> {
    fn launch(&mut self) {
        let shared = self.shared.clone();
        let o = &shared.options;
        let over = if self.bytes > o.max_bytes {
            Some(CrawlLimit::Memory)
        } else if self.summary.references > o.max_references {
            Some(CrawlLimit::References)
        } else {
            None
        };
        if let Some(limit) = over.filter(|_| !self.queue.is_empty()) {
            self.reached(limit);
            self.queue.clear();
        }
        let size = OperationLimits::batch(self.limits.max_nodes_per_browse, o.batch_size);
        while self.running.len() < o.concurrency.max(1) && !self.queue.is_empty() {
            let n = size.min(self.queue.len());
            let batch: Vec<CrawledNode> = self.queue.drain(..n).collect();
            // the nodes leave the queue; their identifiers stay in `seen`
            let freed: usize = batch.iter().map(CrawledNode::size).sum();
            self.bytes = self.bytes.saturating_sub(freed);
            self.running
                .push(Box::pin(visit(self.session, shared.clone(), self.limits, batch)));
        }
    }
}

impl<S: PseudoSession> Stream for CrawlStream<'_, S> {
    type Item = ClientResult<CrawledNode>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if let Some(node) = this.ready.pop_front() {
                return Poll::Ready(Some(Ok(node)));
            }
            if let Some(init) = &mut this.init {
                let result = ready!(init.as_mut().poll(cx));
                this.init = None;
                match result {
                    Ok((limits, start)) => {
                        this.limits = limits;
                        this.seen.insert(start.node_id.clone());
                        this.queue.push_back(start);
                    }
                    Err(e) => return Poll::Ready(Some(Err(e))),
                }
            }
            this.launch();
            match ready!(Pin::new(&mut this.running).poll_next(cx)) {
                None => return Poll::Ready(None),
                Some(Ok(nodes)) => {
                    for node in nodes {
                        this.accept(&node);
                        this.ready.push_back(node);
                    }
                }
                Some(Err(e)) => {
                    this.stop();
                    return Poll::Ready(Some(Err(e)));
                }
            }
        }
    }
}

/// The result of [`Crawler::crawl`]: every node once, below the node it was first reached from.
#[derive(Debug, Clone, Default)]
pub struct CrawlTree {
    nodes: Vec<CrawledNode>,
    index: HashMap<NodeId, usize>,
    children: Vec<Vec<usize>>,
    /// Counters of the crawl.
    pub summary: CrawlSummary,
}

impl CrawlTree {
    fn push(&mut self, node: CrawledNode) {
        let i = self.nodes.len();
        if let Some(siblings) = node
            .parent
            .as_ref()
            .and_then(|p| self.index.get(p))
            .and_then(|p| self.children.get_mut(*p))
        {
            siblings.push(i);
        }
        self.index.insert(node.node_id.clone(), i);
        self.nodes.push(node);
        self.children.push(Vec::new());
    }

    /// The starting node.
    pub fn root(&self) -> Option<&CrawledNode> {
        self.nodes.first()
    }

    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// `true` without any node.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// A node of the tree.
    pub fn get(&self, id: &NodeId) -> Option<&CrawledNode> {
        self.nodes.get(*self.index.get(id)?)
    }

    /// The nodes first reached from `id`.
    pub fn children(&self, id: &NodeId) -> impl Iterator<Item = &CrawledNode> {
        self.index
            .get(id)
            .and_then(|i| self.children.get(*i))
            .into_iter()
            .flatten()
            .filter_map(|i| self.nodes.get(*i))
    }

    /// The nodes in depth-first order: each node is followed by the nodes below it.
    pub fn iter(&self) -> impl Iterator<Item = &CrawledNode> {
        let mut stack = if self.nodes.is_empty() { vec![] } else { vec![0] };
        std::iter::from_fn(move || {
            let i = stack.pop()?;
            if let Some(children) = self.children.get(i) {
                stack.extend(children.iter().rev());
            }
            self.nodes.get(i)
        })
    }
}
