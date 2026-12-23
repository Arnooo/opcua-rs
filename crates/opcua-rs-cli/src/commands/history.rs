//! `history`.

use opcua_rs_client::{HistoryRange, ProcessedRead};
use opcua_rs_types::DateTime;

use super::subscribe::aggregate_function;
use super::{finish, value_members};
use crate::args::{Global, HistoryArgs};
use crate::connect::{connect, format_value, resolve};
use crate::error::CliError;
use crate::output::{Json, Output};
use crate::value::parse_time;

pub(crate) async fn history(global: &Global, args: &HistoryArgs, out: &mut Output) -> Result<(), CliError> {
    let now = DateTime::now();
    let (start, end) = (parse_time(&args.start, now)?, parse_time(&args.end, now)?);
    let function = args.aggregate.as_deref().map(aggregate_function).transpose()?;
    let session = connect(global, &args.url).await?;
    finish(&session, async {
        let node = resolve(&session, &args.node).await?;
        let values = match function {
            None => {
                let range = HistoryRange::between(start, end);
                session.history_read_raw(&node, &range, args.max).await?
            }
            Some(aggregate) => {
                #[allow(clippy::cast_precision_loss)]
                let read = ProcessedRead {
                    start,
                    end,
                    processing_interval: args.processing as f64,
                    aggregate,
                    configuration: None,
                };
                session.history_read_processed(&node, &read, args.max).await?
            }
        };
        for dv in &values.values {
            if out.is_json() {
                out.json(&Json::Object(value_members(dv)))?;
            } else {
                let time = dv.source_timestamp.or(dv.server_timestamp);
                let value = format_value(&session, dv).await;
                out.line(format!(
                    "{}  {value}",
                    time.map(|t| t.to_string()).unwrap_or_default()
                ))?;
            }
        }
        if values.truncated {
            out.flush()?;
            eprintln!("incomplete: more values exist (--max)");
        }
        Ok(())
    })
    .await
}
