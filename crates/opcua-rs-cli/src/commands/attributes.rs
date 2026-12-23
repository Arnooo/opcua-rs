//! `read`, `write`, `call`.

use opcua_rs_client::proxy::NodeProxy;
use opcua_rs_client::pseudo_session::ValueType;
use opcua_rs_client::{AttributeId, DataValue, NodeId, PseudoSession, ReadValueId, Session, WriteValue};
use opcua_rs_types::{Argument, UaString, Variant};

use super::{check_failures, finish, value_members};
use crate::args::{CallArgs, Global, ReadArgs, WriteArgs};
use crate::connect::{connect, format_value, resolve, resolve_all};
use crate::error::CliError;
use crate::output::{Json, Output};
use crate::value::{format_variant, parse_attribute, parse_type, parse_value};

/// Nodes per Read request.
const BATCH: usize = 100;

async fn print_value(
    session: &Session,
    out: &mut Output,
    node: &NodeId,
    attribute: AttributeId,
    dv: &DataValue,
    label: bool,
) -> Result<(), CliError> {
    if out.is_json() {
        let mut m = vec![
            ("nodeId", Json::text(node)),
            ("attribute", Json::text(attribute.name())),
        ];
        m.extend(value_members(dv));
        return out.json(&Json::Object(m));
    }
    let text = format_value(session, dv).await;
    if label {
        out.line(format!("{node} {}: {text}", attribute.name()))
    } else {
        out.line(text)
    }
}

pub(crate) async fn read(global: &Global, args: &ReadArgs, out: &mut Output) -> Result<(), CliError> {
    let attribute = parse_attribute(&args.attribute)?;
    let session = connect(global, &args.url).await?;
    finish(&session, async {
        let nodes = resolve_all(&session, &args.nodes).await?;
        let mut failed = 0;
        if args.all {
            for node in &nodes {
                for (a, dv) in session.read_all_attributes(node).await? {
                    print_value(&session, out, node, a, &dv, true).await?;
                }
            }
            return Ok(());
        }
        for batch in nodes.chunks(BATCH) {
            let ids: Vec<ReadValueId> = batch
                .iter()
                .map(|n| ReadValueId {
                    index_range: args.range.as_deref().map_or_else(UaString::null, UaString::from),
                    ..ReadValueId::new(n.clone(), attribute)
                })
                .collect();
            for (node, dv) in batch.iter().zip(session.read(&ids).await?) {
                failed += usize::from(dv.status().is_bad());
                print_value(&session, out, node, attribute, &dv, nodes.len() > 1).await?;
            }
        }
        check_failures(failed)
    })
    .await
}

/// Value type and rank of a variable.
async fn variable_type(session: &Session, node: &NodeId) -> Result<(ValueType, i32), CliError> {
    let v = session
        .read_attributes(node, &[AttributeId::DataType, AttributeId::ValueRank])
        .await?;
    let get = |i: usize| -> Result<&Variant, CliError> {
        let dv = v.get(i).ok_or(opcua_rs_types::StatusCode::BAD_UNEXPECTED_ERROR)?;
        dv.value
            .as_ref()
            .filter(|_| !dv.status().is_bad())
            .ok_or_else(|| dv.status().into())
    };
    let data_type = NodeId::try_from(get(0)?)?;
    let rank = i32::try_from(get(1)?)?;
    Ok((session.value_type(&data_type).await?, rank))
}

pub(crate) async fn write(global: &Global, args: &WriteArgs, out: &mut Output) -> Result<(), CliError> {
    let explicit = args.value_type.as_deref().map(parse_type).transpose()?;
    let session = connect(global, &args.url).await?;
    finish(&session, async {
        let node = resolve(&session, &args.node).await?;
        let (value_type, rank) = variable_type(&session, &node).await?;
        let value_type = explicit.map_or(value_type, ValueType::BuiltIn);
        let value = parse_value(&args.value, value_type, rank)?;
        let status = session
            .write(&[WriteValue {
                node_id: node.clone(),
                attribute_id: AttributeId::Value.as_u32(),
                index_range: args.range.as_deref().map_or_else(UaString::null, UaString::from),
                value: DataValue::new(value),
            }])
            .await?
            .into_iter()
            .next()
            .ok_or(opcua_rs_types::StatusCode::BAD_UNEXPECTED_ERROR)?;
        if status.is_bad() {
            return Err(status.into());
        }
        if out.is_json() {
            out.json(&Json::Object(vec![
                ("nodeId", Json::text(&node)),
                ("status", super::status_name(status)),
            ]))
        } else {
            out.line(status.to_string())
        }
    })
    .await
}

fn parse_argument(
    text: &str,
    inputs: &[Argument],
    types: &[ValueType],
) -> Result<(String, Variant), CliError> {
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| CliError::usage(format!("argument {text:?}: name=value expected")))?;
    let (a, t) = inputs
        .iter()
        .zip(types)
        .find(|(a, _)| a.name.as_str() == name)
        .ok_or_else(|| {
            let names: Vec<&str> = inputs.iter().map(|a| a.name.as_str()).collect();
            CliError::usage(format!(
                "unknown argument {name:?} (the method has: {})",
                names.join(", ")
            ))
        })?;
    Ok((name.to_owned(), parse_value(value, *t, a.value_rank)?))
}

pub(crate) async fn call(global: &Global, args: &CallArgs, out: &mut Output) -> Result<(), CliError> {
    let session = connect(global, &args.url).await?;
    finish(&session, async {
        let object = NodeProxy::new(&session, resolve(&session, &args.object).await?).await?;
        let by_id = args.method.parse::<NodeId>().ok();
        let method = match by_id {
            Some(id) => {
                let name = NodeProxy::new(&session, id).await?.browse_name().clone();
                object
                    .method(&format!("{}:{}", name.namespace_index, name.name))
                    .await?
            }
            None => object.method(&args.method).await?,
        };
        let mut arguments = Vec::with_capacity(args.arguments.len());
        for a in &args.arguments {
            arguments.push(parse_argument(a, method.inputs(), method.input_types())?);
        }
        let named: Vec<(&str, Variant)> = arguments.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
        let outputs = method.call(&named).await?;
        if out.is_json() {
            let values = outputs
                .values
                .iter()
                .map(|(n, v)| Json::Object(vec![("name", Json::text(n)), ("value", Json::ua(v))]))
                .collect();
            return out.json(&Json::Object(vec![("outputs", Json::Array(values))]));
        }
        for (name, v) in &outputs.values {
            out.line(format!("{name} = {}", format_variant(v)))?;
        }
        Ok(())
    })
    .await
}
