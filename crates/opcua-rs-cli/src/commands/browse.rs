//! `browse`, `crawl`.

use futures::StreamExt;
use opcua_rs_client::crawler::{CrawlOptions, Crawler};
use opcua_rs_client::{AttributeId, BrowseDescription, BrowseDirection, NodeId, PseudoSession};
use opcua_rs_types::{BrowseResultMask, ReferenceTypeId};

use super::{check_failures, finish, status_name};
use crate::args::{BrowseArgs, CrawlArgs, Global};
use crate::connect::{connect, resolve};
use crate::error::CliError;
use crate::output::{Json, Output};
use crate::value::format_variant;

pub(crate) async fn browse(global: &Global, args: &BrowseArgs, out: &mut Output) -> Result<(), CliError> {
    let session = connect(global, &args.url).await?;
    finish(&session, async {
        let description = BrowseDescription {
            node_id: resolve(&session, &args.node).await?,
            browse_direction: if args.both {
                BrowseDirection::Both
            } else {
                BrowseDirection::Forward
            },
            reference_type_id: resolve(&session, &args.references).await?,
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: BrowseResultMask::All.as_i32().unsigned_abs(),
        };
        let found = session
            .browse_all(&[description], args.max)
            .await?
            .into_iter()
            .next()
            .unwrap_or_default();
        if found.status.is_bad() {
            return Err(found.status.into());
        }
        let mut rows = Vec::new();
        for r in &found.references {
            let reference = reference_name(&r.reference_type_id);
            if out.is_json() {
                out.json(&Json::Object(vec![
                    ("nodeId", Json::text(&r.node_id)),
                    ("browseName", Json::text(&r.browse_name)),
                    ("displayName", Json::text(&r.display_name)),
                    ("nodeClass", Json::Str(format!("{:?}", r.node_class))),
                    ("referenceType", Json::Str(reference)),
                    ("isForward", Json::Bool(r.is_forward)),
                    ("typeDefinition", Json::text(&r.type_definition)),
                ]))?;
            } else {
                let arrow = if r.is_forward { "" } else { "<- " };
                rows.push(vec![
                    format!("{arrow}{reference}"),
                    format!("{:?}", r.node_class),
                    r.browse_name.to_string(),
                    r.node_id.to_string(),
                ]);
            }
        }
        if !out.is_json() {
            out.table(&["REFERENCE", "CLASS", "BROWSE NAME", "NODE"], &rows)?;
            if found.truncated {
                out.line("... more references (--max)")?;
            }
        }
        Ok(())
    })
    .await
}

/// Name of a standard reference type, else its NodeId.
fn reference_name(id: &NodeId) -> String {
    ReferenceTypeId::from_node_id(id)
        .and_then(ReferenceTypeId::name)
        .map_or_else(|| id.to_string(), str::to_owned)
}

pub(crate) async fn crawl(global: &Global, args: &CrawlArgs, out: &mut Output) -> Result<(), CliError> {
    let session = connect(global, &args.url).await?;
    finish(&session, async {
        let start = resolve(&session, &args.node).await?;
        let options = CrawlOptions {
            max_depth: args.depth,
            max_nodes: args.max_nodes,
            reference_type: resolve(&session, &args.references).await?,
            attributes: if args.values {
                vec![AttributeId::Value]
            } else {
                Vec::new()
            },
            ..Default::default()
        };
        let crawler = Crawler::with_options(&session, options);
        let summary = if out.is_json() {
            // as they come: a tree would have to be complete first
            let mut nodes = crawler.stream(start);
            while let Some(n) = nodes.next().await {
                let n = n?;
                let mut m = vec![
                    ("nodeId", Json::text(&n.node_id)),
                    ("parent", n.parent.as_ref().map_or(Json::Null, Json::text)),
                    ("browseName", Json::text(&n.browse_name)),
                    ("nodeClass", Json::Str(format!("{:?}", n.node_class))),
                    ("depth", Json::count(n.depth)),
                ];
                if let Some(v) = n.value() {
                    m.push(("value", Json::ua(v)));
                }
                if n.status.is_bad() {
                    m.push(("status", status_name(n.status)));
                }
                out.json(&Json::Object(m))?;
            }
            nodes.summary()
        } else {
            let tree = crawler.crawl(start).await?;
            for n in tree.iter() {
                let value = n.value().map(|v| format!(" = {}", format_variant(v)));
                let failed = n.status.is_bad().then(|| format!("  ({})", n.status));
                out.line(format!(
                    "{}{}  [{}]{}{}",
                    "  ".repeat(n.depth),
                    n.browse_name,
                    n.node_id,
                    value.unwrap_or_default(),
                    failed.unwrap_or_default()
                ))?;
            }
            tree.summary
        };
        out.flush()?;
        if let Some(limit) = summary.limit {
            eprintln!("{} nodes; incomplete: limit reached ({limit:?})", summary.nodes);
        }
        check_failures(summary.failed)
    })
    .await
}
