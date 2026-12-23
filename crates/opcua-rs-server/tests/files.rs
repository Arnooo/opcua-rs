//! FileType objects: Part 20 rules, session isolation, limits.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{MessageSecurityMode, *};
use opcua_rs_server::files::*;
use opcua_rs_types::*;
use std::time::Duration;

const READ: u8 = 1;
const WRITE: u8 = 2;
const ERASE: u8 = 4;
const APPEND: u8 = 8;

struct File<'a> {
    client: &'a Client,
    object: NodeId,
    methods: std::collections::HashMap<String, NodeId>,
}

fn install(server: &TestServer, name: &str, options: FileOptions, backend: impl FileBackend) -> FileNode {
    let mut space = server.handle.address_space().write();
    let options = FileOptions {
        browse_name: QualifiedName::new(server.nodes.ns, name),
        component_of: Some(server.nodes.device.clone()),
        ..options
    };
    install_file(&mut space, options, backend).unwrap()
}

fn open_to_all() -> FileOptions {
    FileOptions {
        writable: true,
        read_access: FileAccess::Everyone,
        write_access: FileAccess::Everyone,
        ..Default::default()
    }
}

impl<'a> File<'a> {
    fn new(server: &TestServer, client: &'a Client, node: &FileNode) -> Self {
        let space = server.handle.address_space().read();
        let names = [
            "Open",
            "Close",
            "Read",
            "Write",
            "GetPosition",
            "SetPosition",
            "Size",
            "OpenCount",
            "Writable",
            "UserWritable",
            "MimeType",
            "MaxByteStringLength",
            "LastModifiedTime",
        ];
        let methods = names.iter().filter_map(|n| {
            let id = space.find_child(node.node_id(), &QualifiedName::new(0, *n))?;
            Some(((*n).to_owned(), id.clone()))
        });
        Self {
            client,
            object: node.node_id().clone(),
            methods: methods.collect(),
        }
    }

    fn with(&self, client: &'a Client) -> Self {
        Self {
            client,
            object: self.object.clone(),
            methods: self.methods.clone(),
        }
    }

    async fn call(&self, method: &str, args: Vec<Variant>) -> Result<Vec<Variant>, StatusCode> {
        let r = self
            .client
            .send(CallRequest {
                request_header: self.client.header(),
                methods_to_call: Some(vec![CallMethodRequest {
                    object_id: self.object.clone(),
                    method_id: self.methods[method].clone(),
                    input_arguments: Some(args),
                }]),
            })
            .await;
        let ServiceResponse::Call(r) = r else {
            return Err(r.service_result());
        };
        let r = r.results.unwrap().remove(0);
        if r.status_code.is_bad() {
            Err(r.status_code)
        } else {
            Ok(r.output_arguments.unwrap_or_default())
        }
    }

    async fn open(&self, mode: u8) -> Result<u32, StatusCode> {
        match self.call("Open", vec![Variant::Byte(mode)]).await?.remove(0) {
            Variant::UInt32(h) => Ok(h),
            other => panic!("{other:?}"),
        }
    }

    async fn close(&self, h: u32) -> Result<(), StatusCode> {
        self.call("Close", vec![h.into()]).await.map(|_| ())
    }

    async fn read(&self, h: u32, n: i32) -> Result<Vec<u8>, StatusCode> {
        match self.call("Read", vec![h.into(), n.into()]).await?.remove(0) {
            Variant::ByteString(b) => Ok(b.as_bytes().to_vec()),
            other => panic!("{other:?}"),
        }
    }

    async fn write(&self, h: u32, data: &[u8]) -> Result<(), StatusCode> {
        let data = Variant::ByteString(ByteString::from(data.to_vec()));
        self.call("Write", vec![h.into(), data]).await.map(|_| ())
    }

    async fn position(&self, h: u32) -> u64 {
        match self.call("GetPosition", vec![h.into()]).await.unwrap().remove(0) {
            Variant::UInt64(p) => p,
            other => panic!("{other:?}"),
        }
    }

    async fn seek(&self, h: u32, p: u64) -> Result<(), StatusCode> {
        self.call("SetPosition", vec![h.into(), p.into()])
            .await
            .map(|_| ())
    }

    async fn property(&self, name: &str) -> Variant {
        self.client.read_value(&self.methods[name]).await.value.unwrap()
    }
}

#[tokio::test]
async fn read_write_and_positions() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let content = MemoryFile::new(*b"hello world");
    let options = FileOptions {
        mime_type: Some("text/plain".into()),
        max_byte_string_length: 8,
        ..open_to_all()
    };
    let node = install(&server, "Memory", options, content.clone());
    let f = File::new(&server, &c, &node);
    assert_eq!(f.property("Size").await, Variant::UInt64(11));
    assert_eq!(f.property("OpenCount").await, Variant::UInt16(0));
    assert_eq!(f.property("Writable").await, Variant::Boolean(true));
    assert_eq!(f.property("UserWritable").await, Variant::Boolean(true));
    assert_eq!(f.property("MaxByteStringLength").await, Variant::UInt32(8));
    assert_eq!(f.property("MimeType").await, Variant::from("text/plain"));

    let h = f.open(READ).await.unwrap();
    assert_eq!(f.property("OpenCount").await, Variant::UInt16(1));
    assert_eq!(f.read(h, 5).await.unwrap(), b"hello");
    assert_eq!(f.position(h).await, 5);
    // limited to MaxByteStringLength, then to the end of the file
    f.seek(h, 0).await.unwrap();
    assert_eq!(f.read(h, i32::MAX).await.unwrap(), b"hello wo");
    assert_eq!(f.read(h, 100).await.unwrap(), b"rld");
    assert_eq!(f.read(h, 100).await.unwrap(), b"");
    // past the end: the end
    f.seek(h, u64::MAX).await.unwrap();
    assert_eq!(f.position(h).await, 11);
    for n in [0, -1, i32::MIN] {
        assert_eq!(f.read(h, n).await, Err(StatusCode::BAD_INVALID_ARGUMENT));
    }
    assert_eq!(f.write(h, b"x").await, Err(StatusCode::BAD_INVALID_STATE));
    f.close(h).await.unwrap();
    assert_eq!(f.close(h).await, Err(StatusCode::BAD_INVALID_ARGUMENT));
    assert_eq!(f.read(h, 1).await, Err(StatusCode::BAD_INVALID_ARGUMENT));

    let mut updates = node.updates();
    // in place
    let h = f.open(READ | WRITE).await.unwrap();
    f.write(h, b"HELLO").await.unwrap();
    f.write(h, b"").await.unwrap();
    assert_eq!(f.read(h, 6).await.unwrap(), b" world");
    f.close(h).await.unwrap();
    updates.changed().await.unwrap();
    assert_eq!(content.content(), b"HELLO world");
    // append
    let h = f.open(WRITE | APPEND).await.unwrap();
    assert_eq!(f.position(h).await, 11);
    assert_eq!(f.read(h, 1).await, Err(StatusCode::BAD_INVALID_STATE));
    f.write(h, b"!").await.unwrap();
    f.close(h).await.unwrap();
    assert_eq!(f.property("Size").await, Variant::UInt64(12));
    // erase
    let h = f.open(WRITE | ERASE).await.unwrap();
    assert_eq!(f.property("Size").await, Variant::UInt64(0));
    f.write(h, b"new").await.unwrap();
    f.close(h).await.unwrap();
    assert_eq!(content.content(), b"new");
    server.handle.shutdown().await;
}

#[tokio::test]
async fn open_mode_rules() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let content = MemoryFile::new(*b"abc");
    let node = install(&server, "Memory", open_to_all(), content.clone());
    let f = File::new(&server, &c, &node);
    for mode in [0, ERASE, APPEND, READ | ERASE, READ | APPEND, 0x10, 0x81, 0xff] {
        assert_eq!(
            f.open(mode).await,
            Err(StatusCode::BAD_INVALID_ARGUMENT),
            "{mode}"
        );
    }
    // many readers, no writer: and the refused writer does not erase the file
    let (a, b) = (f.open(READ).await.unwrap(), f.open(READ).await.unwrap());
    assert_ne!(a, b);
    assert_eq!(f.open(WRITE | ERASE).await, Err(StatusCode::BAD_NOT_WRITABLE));
    assert_eq!(content.content(), b"abc");
    f.close(a).await.unwrap();
    f.close(b).await.unwrap();
    // one writer, nobody else
    let w = f.open(WRITE).await.unwrap();
    assert_eq!(f.open(READ).await, Err(StatusCode::BAD_NOT_READABLE));
    assert_eq!(f.open(WRITE).await, Err(StatusCode::BAD_NOT_WRITABLE));
    f.close(w).await.unwrap();
    f.open(READ).await.unwrap();
    // with the methods of the type, as some clients do
    let mut by_type = f.with(&c);
    by_type
        .methods
        .insert("Open".into(), MethodId::FileType_Open.into());
    by_type.open(READ).await.unwrap();
    assert_eq!(by_type.open(WRITE).await, Err(StatusCode::BAD_NOT_WRITABLE));
    server.handle.shutdown().await;
}

#[tokio::test]
async fn limits() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let options = FileOptions {
        max_file_size: 10,
        max_open_handles: 2,
        activity_timeout: Some(Duration::from_millis(300)),
        ..open_to_all()
    };
    let content = MemoryFile::default();
    let node = install(&server, "Small", options, content.clone());
    let f = File::new(&server, &c, &node);
    let h = f.open(WRITE).await.unwrap();
    f.write(h, b"12345678").await.unwrap();
    assert_eq!(f.write(h, b"abc").await, Err(StatusCode::BAD_REQUEST_TOO_LARGE));
    f.write(h, b"ab").await.unwrap();
    f.close(h).await.unwrap();
    assert_eq!(content.content(), b"12345678ab");
    let h = f.open(READ).await.unwrap();
    f.open(READ).await.unwrap();
    assert_eq!(f.open(READ).await, Err(StatusCode::BAD_RESOURCE_UNAVAILABLE));
    // forgotten handles are closed
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(f.read(h, 1).await, Err(StatusCode::BAD_INVALID_ARGUMENT));
    assert_eq!(node.open_count(), 0);
    f.open(WRITE).await.unwrap();
    server.handle.shutdown().await;
}

#[tokio::test]
async fn handles_belong_to_their_session() {
    let server = start().await;
    let a = Client::anonymous(&server).await;
    let b = Client::anonymous(&server).await;
    let node = install(&server, "Memory", open_to_all(), MemoryFile::new(*b"secret"));
    let fa = File::new(&server, &a, &node);
    let fb = fa.with(&b);
    let h = fa.open(READ | WRITE).await.unwrap();
    let invalid = StatusCode::BAD_INVALID_ARGUMENT;
    assert_eq!(fb.read(h, 6).await, Err(invalid));
    assert_eq!(fb.write(h, b"x").await, Err(invalid));
    assert_eq!(fb.seek(h, 0).await, Err(invalid));
    assert_eq!(fb.call("GetPosition", vec![h.into()]).await, Err(invalid));
    assert_eq!(fb.close(h).await, Err(invalid));
    assert_eq!(fa.read(h, 6).await.unwrap(), b"secret");
    // the end of the session closes its handles
    let r = a
        .send(CloseSessionRequest {
            request_header: a.header(),
            delete_subscriptions: true,
        })
        .await;
    assert!(r.service_result().is_good());
    assert_eq!(node.open_count(), 0);
    let h = fb.open(WRITE).await.unwrap();
    fb.close(h).await.unwrap();
    server.handle.shutdown().await;
}

#[tokio::test]
async fn a_change_of_user_closes_the_handles() {
    let server = start().await;
    let mut c = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    let options = FileOptions {
        read_access: FileAccess::administrators(),
        writable: true,
        ..Default::default()
    };
    let node = install(&server, "Admin", options, MemoryFile::new(*b"secret"));
    let h = File::new(&server, &c, &node).open(READ).await.unwrap();
    // same user again: the handle stays
    c.activate_user("admin", ADMIN_PASSWORD).await.unwrap();
    let f = File::new(&server, &c, &node);
    assert_eq!(f.read(h, 3).await.unwrap(), b"sec");
    assert_eq!(f.property("UserWritable").await, Variant::Boolean(true));
    c.activate_user("user1", PASSWORD).await.unwrap();
    assert_eq!(node.open_count(), 0);
    let f = File::new(&server, &c, &node);
    assert_eq!(f.read(h, 3).await, Err(StatusCode::BAD_INVALID_ARGUMENT));
    assert_eq!(f.property("Writable").await, Variant::Boolean(true));
    assert_eq!(f.property("UserWritable").await, Variant::Boolean(false));
    // and coming back does not bring it back
    c.activate_user("admin", ADMIN_PASSWORD).await.unwrap();
    let f = File::new(&server, &c, &node);
    assert_eq!(f.read(h, 3).await, Err(StatusCode::BAD_INVALID_ARGUMENT));
    server.handle.shutdown().await;
}

#[tokio::test]
async fn access_rules() {
    let server = start().await;
    let anonymous = Client::anonymous(&server).await;
    let user = Client::user(&server, "user1", PASSWORD).await;
    let admin = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    let denied = Err(StatusCode::BAD_USER_ACCESS_DENIED);
    // defaults: read by authenticated users, not writable
    let node = install(
        &server,
        "Default",
        FileOptions::default(),
        MemoryFile::new(*b"abc"),
    );
    let f = File::new(&server, &anonymous, &node);
    assert_eq!(f.open(READ).await, denied);
    f.with(&user).open(READ).await.unwrap();
    assert_eq!(f.with(&user).open(WRITE).await, denied);
    assert_eq!(
        f.with(&admin).open(WRITE).await,
        Err(StatusCode::BAD_NOT_WRITABLE)
    );
    // encrypted channels only
    let options = FileOptions {
        require_encryption: true,
        ..open_to_all()
    };
    let node = install(&server, "Encrypted", options, MemoryFile::default());
    let f = File::new(&server, &admin, &node);
    let insufficient = Err(StatusCode::BAD_SECURITY_MODE_INSUFFICIENT);
    assert_eq!(f.open(READ).await, insufficient);
    assert_eq!(f.property("UserWritable").await, Variant::Boolean(false));
    let mut secure = Client::connect(
        &server,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    secure.create_session().await;
    secure.activate_anonymous().await.unwrap();
    let h = f.with(&secure).open(READ).await.unwrap();
    f.with(&secure).close(h).await.unwrap();
    server.handle.shutdown().await;
}

#[tokio::test]
async fn local_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.bin");
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let node = install(&server, "Local", open_to_all(), LocalFile::new(&path));
    let f = File::new(&server, &c, &node);
    assert_eq!(f.open(READ).await, Err(StatusCode::BAD_NOT_FOUND));
    let h = f.open(WRITE | ERASE).await.unwrap();
    let data: Vec<u8> = (0..100_000u32).map(|i| i.to_le_bytes()[0]).collect();
    for part in data.chunks(30_000) {
        f.write(h, part).await.unwrap();
    }
    f.close(h).await.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), data);
    assert_eq!(f.property("Size").await, Variant::UInt64(100_000));
    let h = f.open(READ).await.unwrap();
    f.seek(h, 50_000).await.unwrap();
    assert_eq!(f.read(h, 60_000).await.unwrap(), data[50_000..]);
    // changed by the application
    std::fs::write(&path, b"xy").unwrap();
    node.refresh();
    assert_eq!(f.property("Size").await, Variant::UInt64(2));
    // not a regular file: refused
    let node = install(&server, "Folder", open_to_all(), LocalFile::new(dir.path()));
    let f = File::new(&server, &c, &node);
    assert_eq!(f.open(READ).await, Err(StatusCode::BAD_UNEXPECTED_ERROR));
    assert_eq!(node.open_count(), 0);
    server.handle.shutdown().await;
}
