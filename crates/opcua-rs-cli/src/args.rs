//! Command line arguments.

// the comments are the help of the command: plain text
#![allow(rustdoc::broken_intra_doc_links, rustdoc::invalid_html_tags)]

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

const AFTER: &str = "\
NODES: a NodeId (\"ns=2;s=Pump\", \"i=2258\"), the name of a standard node (\"ObjectsFolder\"),
a browse path from the root (\"/Objects/2:Pump.2:Speed\") or an alias (\"alias:TT-101\").

IDENTITY: anonymous by default. A user is given by the environment variables OPCUA_RS_USER and
OPCUA_RS_PASSWORD, or OPCUA_RS_USER_CERT and OPCUA_RS_USER_KEY (files), or asked by --login:
never by an argument, which other users of the machine could see.

EXIT CODES: 0 success, 1 operation failed, 2 invalid arguments, 3 server unreachable,
4 certificate, security or user refused.";

/// OPC UA client for the terminal.
#[derive(Debug, Parser)]
#[command(name = "opcua-rs", version, about, after_help = AFTER)]
pub struct Cli {
    /// Options of every command.
    #[command(flatten)]
    pub global: Global,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// Options of every command.
#[derive(Debug, Clone, Args)]
pub struct Global {
    /// Print JSON (one document per line) instead of text.
    #[arg(long, global = true)]
    pub json: bool,
    /// PKI folder: own certificate, trusted and rejected servers [default:
    /// ~/.config/opcua-rs/pki].
    #[arg(long, global = true, value_name = "DIR", env = "OPCUA_RS_PKI")]
    pub pki: Option<PathBuf>,
    /// Security policy: auto (the best one offered, never None), None, Basic256Sha256,
    /// Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss, ECC_nistP256, ECC_nistP384.
    #[arg(long, global = true, value_name = "POLICY", default_value = "auto")]
    pub policy: String,
    /// Message security, with an explicit policy.
    #[arg(long, global = true, value_enum, default_value_t = Mode::SignAndEncrypt)]
    pub mode: Mode,
    /// Ask for the user name and password missing from the environment.
    #[arg(long, global = true)]
    pub login: bool,
    /// Accept a server certificate made for another host name.
    #[arg(long, global = true)]
    pub any_host_name: bool,
    /// Timeout of the connection and of each request, in seconds.
    #[arg(long, global = true, value_name = "SECONDS", default_value_t = 10,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: u64,
}

/// Message security mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "PascalCase")]
pub enum Mode {
    /// Signed messages.
    Sign,
    /// Signed and encrypted messages.
    SignAndEncrypt,
}

/// The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the servers known by a server or a discovery server (FindServers).
    Discover(UrlArgs),
    /// List the endpoints of a server (GetEndpoints).
    Endpoints(UrlArgs),
    /// List the references of a node.
    Browse(BrowseArgs),
    /// Print the tree of the nodes below a node.
    Crawl(CrawlArgs),
    /// Read attributes of nodes.
    Read(ReadArgs),
    /// Write the value of a variable.
    Write(WriteArgs),
    /// Call a method.
    Call(CallArgs),
    /// Print the changes of values.
    Subscribe(SubscribeArgs),
    /// Print the events of a node.
    Events(EventsArgs),
    /// Read the history of a variable.
    History(HistoryArgs),
    /// Manage the certificates.
    Pki(PkiArgs),
    /// Explain OPC UA TCP messages, from a capture or an hexadecimal dump.
    Decode(DecodeArgs),
}

/// A server.
#[derive(Debug, Args)]
pub struct UrlArgs {
    /// URL of the server, e.g. opc.tcp://host:4840.
    pub url: String,
}

/// `browse`
#[derive(Debug, Args)]
pub struct BrowseArgs {
    /// URL of the server.
    pub url: String,
    /// The node.
    #[arg(default_value = "ObjectsFolder")]
    pub node: String,
    /// Type of the references, with its subtypes.
    #[arg(long, value_name = "TYPE", default_value = "HierarchicalReferences")]
    pub references: String,
    /// Also the inverse references.
    #[arg(long)]
    pub both: bool,
    /// References printed at most.
    #[arg(long, default_value_t = 10_000)]
    pub max: usize,
}

/// `crawl`
#[derive(Debug, Args)]
pub struct CrawlArgs {
    /// URL of the server.
    pub url: String,
    /// The starting node.
    #[arg(default_value = "ObjectsFolder")]
    pub node: String,
    /// Depth below the starting node.
    #[arg(long, default_value_t = 10)]
    pub depth: usize,
    /// Nodes printed at most.
    #[arg(long, default_value_t = 10_000)]
    pub max_nodes: usize,
    /// Type of the references followed, with its subtypes.
    #[arg(long, value_name = "TYPE", default_value = "HierarchicalReferences")]
    pub references: String,
    /// Also read the values of the variables.
    #[arg(long)]
    pub values: bool,
}

/// `read`
#[derive(Debug, Args)]
pub struct ReadArgs {
    /// URL of the server.
    pub url: String,
    /// The nodes.
    #[arg(required = true)]
    pub nodes: Vec<String>,
    /// Attribute: Value, BrowseName, DataType...
    #[arg(long, short, default_value = "Value", conflicts_with = "all")]
    pub attribute: String,
    /// Every attribute of the nodes.
    #[arg(long)]
    pub all: bool,
    /// Part of an array, e.g. 0:3.
    #[arg(long, value_name = "RANGE")]
    pub range: Option<String>,
}

/// `write`
#[derive(Debug, Args)]
pub struct WriteArgs {
    /// URL of the server.
    pub url: String,
    /// The variable.
    pub node: String,
    /// The value: 1.5, true, text, [1,2,3], 2026-01-31T12:00:00Z, 0x0A0B, or
    /// json:{"UaType":11,"Value":1.5}.
    #[arg(allow_hyphen_values = true)]
    pub value: String,
    /// Built-in type of the value (default: the one of the variable).
    #[arg(long = "type", value_name = "TYPE")]
    pub value_type: Option<String>,
    /// Part of an array, e.g. 0:3.
    #[arg(long, value_name = "RANGE")]
    pub range: Option<String>,
}

/// `call`
#[derive(Debug, Args)]
pub struct CallArgs {
    /// URL of the server.
    pub url: String,
    /// The object.
    pub object: String,
    /// Browse name of the method, or its NodeId.
    pub method: String,
    /// Input arguments: name=value.
    #[arg(value_name = "NAME=VALUE")]
    pub arguments: Vec<String>,
}

/// When to stop.
#[derive(Debug, Clone, Copy, Args)]
pub struct StopArgs {
    /// Stop after this number of notifications.
    #[arg(long, short = 'n')]
    pub count: Option<u64>,
    /// Stop after this number of seconds.
    #[arg(long, value_name = "SECONDS")]
    pub duration: Option<u64>,
}

/// `subscribe`
#[derive(Debug, Args)]
pub struct SubscribeArgs {
    /// URL of the server.
    pub url: String,
    /// The variables.
    #[arg(required = true)]
    pub nodes: Vec<String>,
    /// Publishing interval, in ms.
    #[arg(long, value_name = "MS", default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..=86_400_000))]
    pub interval: u64,
    /// Sampling interval, in ms (default: the publishing interval).
    #[arg(long, value_name = "MS")]
    pub sampling: Option<u64>,
    /// Report an aggregate instead of the changes: Average, Minimum, Maximum, Count...
    #[arg(long, value_name = "NAME")]
    pub aggregate: Option<String>,
    /// Interval of the aggregate, in ms.
    #[arg(long, value_name = "MS", default_value_t = 10_000, value_parser = clap::value_parser!(u64).range(1..))]
    pub processing: u64,
    /// When to stop (default: Ctrl-C).
    #[command(flatten)]
    pub stop: StopArgs,
}

/// `events`
#[derive(Debug, Args)]
pub struct EventsArgs {
    /// URL of the server.
    pub url: String,
    /// The notifier.
    #[arg(default_value = "Server")]
    pub node: String,
    /// Only the events of at least this severity.
    #[arg(long)]
    pub severity: Option<u16>,
    /// Start with the current conditions and alarms, and print their state.
    #[arg(long)]
    pub conditions: bool,
    /// When to stop (default: Ctrl-C).
    #[command(flatten)]
    pub stop: StopArgs,
}

/// `history`
#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// URL of the server.
    pub url: String,
    /// The variable.
    pub node: String,
    /// Start: 2026-01-31T12:00:00Z, now, or before now: -90s, -15m, -24h, -7d.
    #[arg(long, default_value = "-1h", allow_hyphen_values = true)]
    pub start: String,
    /// End, same syntax.
    #[arg(long, default_value = "now", allow_hyphen_values = true)]
    pub end: String,
    /// Values printed at most.
    #[arg(long, default_value_t = 1_000)]
    pub max: usize,
    /// Aggregate instead of the raw values: Average, Minimum, TimeAverage2...
    #[arg(long, value_name = "NAME")]
    pub aggregate: Option<String>,
    /// Interval of the aggregate, in ms (default: a single one).
    #[arg(long, value_name = "MS", default_value_t = 0)]
    pub processing: u64,
}

/// `pki`
#[derive(Debug, Args)]
pub struct PkiArgs {
    /// The operation.
    #[command(subcommand)]
    pub command: PkiCommand,
}

/// Operations on the PKI folder.
#[derive(Debug, Subcommand)]
pub enum PkiCommand {
    /// Create the own certificate (done anyway by the first connection).
    Create {
        /// Application URI (default: urn:<host>:opcua-rs-cli).
        #[arg(long, value_name = "URI")]
        application_uri: Option<String>,
        /// Also an ECC certificate: nistP256 or nistP384.
        #[arg(long, value_name = "CURVE")]
        ecc: Option<String>,
    },
    /// List the own, trusted and rejected certificates.
    List,
    /// Trust a rejected certificate.
    Trust {
        /// Its thumbprint (at least the first 8 characters), or a DER / PEM file.
        certificate: String,
    },
    /// Stop trusting a certificate.
    Reject {
        /// Its thumbprint (at least the first 8 characters), or a DER / PEM file.
        certificate: String,
    },
}

/// Format of the input of `decode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Hexadecimal text when the input looks like it, else bytes.
    Auto,
    /// Hexadecimal text: digits, or the output of xxd, hexdump -C and Wireshark.
    Hex,
    /// The bytes of a TCP stream.
    Raw,
}

/// `decode`
#[derive(Debug, Args)]
pub struct DecodeArgs {
    /// File holding the messages; "-" for the standard input.
    #[arg(default_value = "-")]
    pub file: String,
    /// Hexadecimal text given as an argument.
    #[arg(long, value_name = "TEXT", conflicts_with = "file")]
    pub hex: Option<String>,
    /// Format of the file.
    #[arg(long, value_enum, default_value_t = Format::Auto)]
    pub format: Format,
    /// Bytes of signature at the end of the chunks of a signed channel (mode Sign: 32).
    #[arg(long, value_name = "BYTES", default_value_t = 0)]
    pub signature: usize,
    /// Characters printed at most for the body of a message.
    #[arg(long, value_name = "N", default_value_t = 100_000)]
    pub max_body: usize,
    /// Only the headers.
    #[arg(long)]
    pub headers: bool,
}
