//! The `opcua-rs` binary against an in-process server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_address_space::{MethodOptions, ObjectOptions, VariableOptions, VariableValue};
use opcua_rs_server::history::{HistoryOptions, MemoryHistory};
use opcua_rs_server::{
    MessageSecurityMode, PkiOptions, SecurityPolicy, Server, ServerHandle, UserStore, hash_password,
};
use opcua_rs_types::*;

struct Fixture {
    server: ServerHandle,
    url: String,
    dir: tempfile::TempDir,
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn argument(name: &str, t: DataTypeId, rank: i32) -> Argument {
    Argument {
        name: name.into(),
        data_type: t.into(),
        value_rank: rank,
        ..Default::default()
    }
}

/// `Objects/2:Device` with a few members; users: anonymous and `user1` / `secret`.
async fn start() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::builder()
        .application_uri("urn:test:cli")
        .endpoint_url("opc.tcp://127.0.0.1:0/cli")
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(dir.path().join("server"))
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .allow_anonymous(true)
        .users(UserStore::from_hashes([(
            "user1",
            hash_password("secret").unwrap(),
        )]))
        .build()
        .unwrap();
    {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:test:nodes");
        let mut n = space.namespace(ns);
        let device = n
            .add_object(ObjectOptions {
                browse_name: "Device".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                ..Default::default()
            })
            .unwrap();
        let rw = AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE;
        let mut add = |name: &str, t: DataTypeId, rank, v: Variant| {
            n.add_variable(VariableOptions {
                node_id: Some(NodeId::string(ns, name)),
                browse_name: name.into(),
                component_of: Some(device.clone()),
                data_type: t.into(),
                value_rank: rank,
                access_level: rw,
                value: VariableValue::Static(DataValue::new_now(v)),
                ..Default::default()
            })
            .unwrap()
        };
        let speed = add("Speed", DataTypeId::Double, -1, 1.5.into());
        add("Tags", DataTypeId::String, 1, vec!["a", "b"].into());
        // what a hostile server could send
        add(
            "Evil",
            DataTypeId::String,
            -1,
            "\x1b]0;owned\x07\x1b[2Jtext\u{9b}31m\u{202e}".into(),
        );
        n.add_method(MethodOptions {
            browse_name: "Scale".into(),
            component_of: device.clone(),
            input_arguments: vec![
                argument("factor", DataTypeId::Double, -1),
                argument("values", DataTypeId::Int32, 1),
            ],
            output_arguments: vec![argument("result", DataTypeId::Double, 1)],
            handler: Arc::new(|_, args| match args.as_slice() {
                [Variant::Double(f), Variant::Array(a)] => match &a.values {
                    ArrayValues::Int32(v) => {
                        let r: Vec<f64> = v.iter().map(|x| f64::from(*x) * f).collect();
                        Ok(vec![r.into()])
                    }
                    _ => Err(StatusCode::BAD_TYPE_MISMATCH),
                },
                _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
            }),
            ..Default::default()
        })
        .unwrap();
        space
            .add_alias(
                &ObjectId::TagVariables.into(),
                QualifiedName::new(ns, "SPEED-1"),
                std::slice::from_ref(&speed),
            )
            .unwrap();
        server
            .history()
            .install(
                &mut space,
                &speed,
                HistoryOptions::new(MemoryHistory::with_capacity(100)),
            )
            .unwrap();
    }
    let server = server.start().await.unwrap();
    let url = format!("opc.tcp://localhost:{}/cli", server.local_addr().port());
    Fixture { server, url, dir }
}

impl Fixture {
    async fn run_with(&self, env: &[(&str, &str)], args: &[&str]) -> Run {
        let mut c = Command::new(env!("CARGO_BIN_EXE_opcua-rs"));
        c.args(args)
            .env_remove("OPCUA_RS_USER")
            .env_remove("OPCUA_RS_PASSWORD")
            .env("OPCUA_RS_PKI", self.dir.path().join("client"))
            .envs(env.iter().copied())
            .stdin(Stdio::null());
        let o = tokio::task::spawn_blocking(move || c.output().unwrap())
            .await
            .unwrap();
        Run {
            code: o.status.code().unwrap(),
            out: String::from_utf8(o.stdout).unwrap(),
            err: String::from_utf8(o.stderr).unwrap(),
        }
    }

    /// On the None endpoint.
    async fn run(&self, args: &[&str]) -> Run {
        let mut all = vec!["--policy", "None"];
        all.extend(args);
        self.run_with(&[], &all).await
    }

    async fn ok(&self, args: &[&str]) -> String {
        let r = self.run(args).await;
        assert_eq!(r.code, 0, "{args:?}: {} {}", r.out, r.err);
        r.out
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn read_write_call() {
    let f = start().await;
    let url = f.url.as_str();
    assert_eq!(f.ok(&["read", url, "ns=2;s=Speed"]).await, "1.5\n");
    assert!(
        f.ok(&["write", url, "ns=2;s=Speed", "-2.5"])
            .await
            .starts_with("Good")
    );
    assert_eq!(f.ok(&["read", url, "/Objects/2:Device.2:Speed"]).await, "-2.5\n");
    assert_eq!(f.ok(&["read", url, "alias:SPEED-1"]).await, "-2.5\n");
    f.ok(&["write", url, "ns=2;s=Tags", "[x, y,z]"]).await;
    assert_eq!(
        f.ok(&["read", url, "ns=2;s=Tags"]).await,
        "[\"x\", \"y\", \"z\"]\n"
    );
    assert_eq!(
        f.ok(&["read", url, "ns=2;s=Tags", "--range", "1:2"]).await,
        "[\"y\", \"z\"]\n"
    );
    let json = f.ok(&["read", url, "ns=2;s=Speed", "--json"]).await;
    assert!(
        json.contains(r#""value":{"UaType":11,"Value":-2.5},"status":"Good""#),
        "{json}"
    );
    let all = f.ok(&["read", url, "Server", "--all"]).await;
    assert!(all.contains("i=2253 BrowseName: Server"), "{all}");

    // failures
    let r = f.run(&["read", url, "ns=2;s=Nope"]).await;
    assert_eq!(r.code, 1);
    assert!(r.out.contains("BadNodeIdUnknown"), "{}", r.out);
    assert_eq!(f.run(&["write", url, "ns=2;s=Speed", "abc"]).await.code, 2);
    assert_eq!(
        f.run(&["write", url, "ns=2;s=Speed", "--type", "String", "abc"])
            .await
            .code,
        1
    );
    assert_eq!(f.run(&["read", url, "/Objects/Nope"]).await.code, 2);
    assert_eq!(f.run(&["read", url]).await.code, 2);

    let out = f
        .ok(&[
            "call",
            url,
            "/Objects/2:Device",
            "Scale",
            "values=[1,2]",
            "factor=0.5",
        ])
        .await;
    assert_eq!(out, "result = [0.5, 1]\n");
    let r = f
        .run(&["call", url, "/Objects/2:Device", "Scale", "factor=1"])
        .await;
    assert_eq!(r.code, 2);
    assert!(r.err.contains("missing argument \"values\""), "{}", r.err);
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn browse_crawl_and_hostile_text() {
    let f = start().await;
    let url = f.url.as_str();
    let out = f.ok(&["browse", url, "/Objects/2:Device"]).await;
    assert!(
        out.contains("HasComponent  Variable  2:Speed      ns=2;s=Speed"),
        "{out}"
    );
    let tree = f.ok(&["crawl", url, "/Objects/2:Device", "--values"]).await;
    assert!(tree.starts_with("2:Device  ["), "{tree}");
    assert!(tree.contains("\n  2:Speed  [ns=2;s=Speed] = 1.5\n"), "{tree}");
    let r = f.run(&["crawl", url, "--depth", "1"]).await;
    assert_eq!(r.code, 0);
    assert!(r.err.contains("incomplete: limit reached (Depth)"), "{}", r.err);
    for args in [
        vec!["read", url, "ns=2;s=Evil"],
        vec!["read", url, "ns=2;s=Evil", "--json"],
        vec!["crawl", url, "/Objects/2:Device", "--values"],
        vec!["subscribe", url, "ns=2;s=Evil", "-n", "1"],
    ] {
        let out = f.ok(&args).await;
        assert!(out.contains("text"), "{args:?}: {out}");
        assert!(
            out.chars()
                .all(|c| c == '\n' || !(c.is_control() || c == '\u{202e}')),
            "{args:?}: {out:?}"
        );
    }
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_and_users() {
    let f = start().await;
    let url = f.url.as_str();
    let endpoints = f.ok(&["endpoints", url]).await;
    assert!(
        endpoints.contains("Basic256Sha256") && endpoints.contains("SignAndEncrypt"),
        "{endpoints}"
    );
    let servers = f.ok(&["discover", url, "--json"]).await;
    assert!(
        servers.contains(r#""applicationUri":"urn:test:cli""#),
        "{servers}"
    );

    // auto: the secure endpoint, whose certificate is unknown
    let read = ["read", url, "ns=2;s=Speed"];
    let r = f.run_with(&[], &read).await;
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(r.out.is_empty());
    let command = r.err.lines().last().unwrap().trim().to_owned();
    let words: Vec<&str> = command.split(' ').collect();
    assert_eq!(&words[..3], ["opcua-rs", "pki", "trust"], "{}", r.err);
    let list = f.ok(&["pki", "list"]).await;
    assert!(list.contains(&format!("rejected {}", words[3])), "{list}");
    f.ok(&["pki", "trust", &words[3][..10]]).await;
    let r = f.run_with(&[], &read).await;
    assert_eq!((r.code, r.out.as_str()), (0, "1.5\n"), "{}", r.err);

    // users
    let user = |password| [("OPCUA_RS_USER", "user1"), ("OPCUA_RS_PASSWORD", password)];
    let r = f.run_with(&user("secret"), &read).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let r = f.run_with(&user("wrong-password"), &read).await;
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(!r.err.contains("wrong-password"));
    let r = f.run_with(&[("OPCUA_RS_USER", "user1")], &read).await;
    assert_eq!(r.code, 2);
    // there is no option for a password
    let help = f.ok(&["read", "--help"]).await;
    assert!(!help.contains("--password") && !help.contains("--user"));

    f.ok(&["pki", "reject", words[3]]).await;
    assert_eq!(f.run_with(&[], &read).await.code, 4);
    // nothing listens there
    let r = f.run(&["read", "opc.tcp://127.0.0.1:1", "i=84"]).await;
    assert_eq!(r.code, 3, "{}", r.err);
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subscribe_events_history() {
    let f = start().await;
    let url = f.url.clone();
    let speed = NodeId::string(2, "Speed");
    let space = f.server.address_space().clone();
    let feeder = tokio::spawn(async move {
        for i in 0..10_000u32 {
            {
                let mut s = space.write();
                s.set_value(&speed, DataValue::new_now(f64::from(i)));
                s.raise_event(
                    &ObjectId::Server.into(),
                    &ObjectTypeId::BaseEventType.into(),
                    opcua_rs_address_space::EventFields::new()
                        .message("hello")
                        .severity(if i % 2 == 0 { 100 } else { 700 }),
                )
                .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let url = url.as_str();
    let out = f
        .ok(&["subscribe", url, "ns=2;s=Speed", "--interval", "100", "-n", "3"])
        .await;
    assert_eq!(out.lines().count(), 3, "{out}");
    assert!(out.lines().all(|l| l.contains("  ns=2;s=Speed  ")), "{out}");
    let out = f
        .ok(&[
            "subscribe",
            url,
            "ns=2;s=Speed",
            "--interval",
            "100",
            "--sampling",
            "50",
            "--aggregate",
            "Count",
            "--processing",
            "300",
            "-n",
            "2",
            "--json",
        ])
        .await;
    assert_eq!(out.matches("\"UaType\":6").count(), 2, "{out}");
    let out = f
        .ok(&["events", url, "--severity", "500", "-n", "2", "--duration", "20"])
        .await;
    assert_eq!(out.matches("   700  BaseEventType").count(), 2, "{out}");
    let out = f.ok(&["subscribe", url, "ns=2;s=Tags", "--duration", "1"]).await;
    assert_eq!(out.lines().count(), 1);
    let out = f
        .ok(&["history", url, "ns=2;s=Speed", "--start", "-1m", "--max", "5"])
        .await;
    assert_eq!(out.lines().count(), 5, "{out}");
    let out = f
        .ok(&[
            "history",
            url,
            "ns=2;s=Speed",
            "--start",
            "-1m",
            "--aggregate",
            "Maximum",
        ])
        .await;
    assert_eq!(out.lines().count(), 1, "{out}");
    let r = f.run(&["history", url, "ns=2;s=Tags"]).await;
    assert_eq!(r.code, 1);
    feeder.abort();
    f.server.shutdown().await;
}

#[test]
fn decode_and_pki_without_server() {
    let bin = env!("CARGO_BIN_EXE_opcua-rs");
    let ack = "41434b461c0000000000000000200000002000000000000000000000";
    let o = Command::new(bin).args(["decode", "--hex", ack]).output().unwrap();
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(o.status.success());
    assert!(
        out.starts_with("#0 ACK 28 bytes\n") && out.contains("receiveBufferSize: 8192"),
        "{out}"
    );
    // bytes on the standard input, with an escape sequence in an error message
    let mut message = b"ERRF\x00\x00\x00\x00\x00\x00\x0a\x80\x05\x00\x00\x00\x1b[2Ja".to_vec();
    message[4] = u8::try_from(message.len()).unwrap();
    let mut c = Command::new(bin)
        .args(["decode", "--format", "raw", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(&message).unwrap();
    let out = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
    assert!(
        out.contains("\"type\":\"ERR\"") && out.contains("BadTimeout") && !out.contains('\x1b'),
        "{out}"
    );
    let o = Command::new(bin)
        .args(["decode", "--hex", "00"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));

    let dir = tempfile::tempdir().unwrap();
    let pki = |args: &[&str]| {
        Command::new(bin)
            .arg("pki")
            .args(args)
            .arg("--pki")
            .arg(dir.path())
            .output()
            .unwrap()
    };
    let o = pki(&["create", "--application-uri", "urn:a:b", "--ecc", "nistP256"]);
    assert!(o.status.success());
    let out = String::from_utf8(pki(&["list", "--json"]).stdout).unwrap();
    assert_eq!(out.matches(r#""applicationUri":"urn:a:b""#).count(), 2, "{out}");
    assert_eq!(
        pki(&["create", "--application-uri", "urn:other"]).status.code(),
        Some(2)
    );
    assert_eq!(pki(&["trust", "0123456789"]).status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_security_is_refused_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::builder()
        .application_uri("urn:test:cli-none")
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .build()
        .unwrap();
    let server = server.start().await.unwrap();
    let url = server.endpoint_url();
    let f = Fixture { server, url, dir };
    let r = f.run_with(&[], &["read", &f.url, "i=2258"]).await;
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(r.err.contains("--policy None"), "{}", r.err);
    f.ok(&["read", &f.url, "i=2258"]).await;
    f.server.shutdown().await;
}
