//! Actual subprocess/HTTP/PG17 crash tests, no production hooks or proof.
use super::*;
use std::os::unix::process::ExitStatusExt;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(Child, PathBuf, Pair);
impl Running {
    fn kill(&mut self) {
        self.0.kill().unwrap();
        let status = self.0.wait().unwrap();
        assert_eq!(status.signal(), Some(9));
        // Scan actual child stdout/stderr after each SIGKILL/restart instead
        // of discarding it. No path/account/transfer/device/proof/payload.
        for file in ["child.stdout", "child.stderr"] {
            let bytes = fs::read(self.1.join(file)).unwrap();
            let log = String::from_utf8_lossy(&bytes);
            for id in [
                self.2.account.as_uuid(),
                self.2.transfer.as_uuid(),
                self.2.source.as_uuid(),
                self.2.destination.as_uuid(),
            ] {
                assert!(
                    !log.contains(&id.to_string()),
                    "fixture child leaked an identifier"
                );
            }
            assert!(
                !log.contains("Fixture source")
                    && !log.contains("Fixture destination")
                    && !log.contains("Fixture receipt verified"),
                "fixture child leaked proof"
            );
            assert!(
                !log.contains("not read after stored")
                    && !bytes.windows(1000).any(|window| window == [6u8; 1000]),
                "fixture child leaked payload"
            );
        }
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[derive(Clone, Copy)]
struct Pair {
    account: AccountId,
    transfer: VaultTransferId,
    source: DeviceId,
    destination: DeviceId,
}
async fn child_main(root: PathBuf) {
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("relay-http-crash-")
    );
    assert_eq!(
        root.parent().unwrap().canonicalize().unwrap(),
        std::env::temp_dir().canonicalize().unwrap()
    );
    let get = |name: &str| Uuid::parse_str(&std::env::var(name).unwrap()).unwrap();
    let p = Pair {
        account: AccountId::from_uuid(get("DOT_RELAY_HTTP_CRASH_ACCOUNT")).unwrap(),
        transfer: VaultTransferId::from_uuid(get("DOT_RELAY_HTTP_CRASH_TRANSFER")).unwrap(),
        source: DeviceId::from_uuid(get("DOT_RELAY_HTTP_CRASH_SOURCE")).unwrap(),
        destination: DeviceId::from_uuid(get("DOT_RELAY_HTTP_CRASH_DESTINATION")).unwrap(),
    };
    let store = crate::dev_login_issue::tests::store().await;
    let owner = DiskPartStore::open(&root.join("disk")).unwrap();
    let routes = router(RelayHttp {
        verifier: Box::new(FakeProof {
            account: p.account,
            transfer: p.transfer,
            source: p.source,
            destination: p.destination,
            source_session: Uuid::new_v4(),
            destination_session: Uuid::new_v4(),
        }),
        port: Box::new(PgFixturePort {
            store,
            owner: Arc::new(Mutex::new(owner)),
        }),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    fs::write(
        root.join("listener"),
        listener.local_addr().unwrap().to_string(),
    )
    .unwrap();
    axum::serve(listener, routes).await.unwrap();
}
async fn wait_file(root: &Path, name: &str, proc: &mut Running) -> String {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            assert!(
                proc.0.try_wait().unwrap().is_none(),
                "fixture child failed before checkpoint"
            );
            if let Ok(value) = fs::read_to_string(root.join(name))
                && !value.is_empty()
            {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fixture checkpoint timeout")
}
async fn spawn(root: &Path, p: Pair, stage: &str) -> (Running, std::net::SocketAddr) {
    for name in ["listener", "checkpoint"] {
        let _ = fs::remove_file(root.join(name));
    }
    let mut child = Running(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "dev_relay_http::fixture::crash_fixture::relay_http_subprocess_crash_boundaries",
                "--nocapture",
            ])
            .env_clear()
            .env("TMPDIR", std::env::temp_dir())
            .env(
                "DUETVAULT_TEST_PG17_APP_URL",
                std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap(),
            )
            .env("DOT_RELAY_HTTP_CRASH_ROOT", root)
            .env("DOT_RELAY_HTTP_CRASH_STAGE", stage)
            .env(
                "DOT_RELAY_HTTP_CRASH_ACCOUNT",
                p.account.as_uuid().to_string(),
            )
            .env(
                "DOT_RELAY_HTTP_CRASH_TRANSFER",
                p.transfer.as_uuid().to_string(),
            )
            .env(
                "DOT_RELAY_HTTP_CRASH_SOURCE",
                p.source.as_uuid().to_string(),
            )
            .env(
                "DOT_RELAY_HTTP_CRASH_DESTINATION",
                p.destination.as_uuid().to_string(),
            )
            .stdout(Stdio::from(
                fs::File::create(root.join("child.stdout")).unwrap(),
            ))
            .stderr(Stdio::from(
                fs::File::create(root.join("child.stderr")).unwrap(),
            ))
            .spawn()
            .unwrap(),
        root.to_path_buf(),
        p,
    );
    let addr: std::net::SocketAddr = wait_file(root, "listener", &mut child)
        .await
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
    (child, addr)
}
async fn send(
    addr: std::net::SocketAddr,
    op: &str,
    proof: &str,
    extra: &str,
    body: &[u8],
) -> TcpStream {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let header = format!(
        "POST /v1/dev/relay/{op} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {proof}\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
        body.len()
    );
    client.write_all(header.as_bytes()).await.unwrap();
    client.write_all(body).await.unwrap();
    client
}
async fn response(mut client: TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    out
}
async fn call(
    addr: std::net::SocketAddr,
    op: &str,
    proof: &str,
    extra: &str,
    body: &[u8],
) -> Vec<u8> {
    response(send(addr, op, proof, extra, body).await).await
}
fn op_header() -> String {
    format!("X-Relay-Operation: {}\r\n", Uuid::new_v4())
}
async fn seed_pair(store: &PgStore, conn: &mut PgConnection) -> Pair {
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(conn)
        .await
        .unwrap();
    let (account, transfer, source, destination) = paired_transfer(store, at).await;
    Pair {
        account,
        transfer,
        source,
        destination,
    }
}
async fn meter(conn: &mut PgConnection, p: Pair) -> (i64, i64, i64, i64) {
    sqlx::query_as("SELECT m.used_bytes::bigint,(SELECT count(*) FROM app.relay_upload_attempts a WHERE a.account_id=m.account_id AND a.transfer_id=m.transfer_id AND a.state='reserved'),(SELECT count(*) FROM app.relay_upload_parts a WHERE a.account_id=m.account_id AND a.transfer_id=m.transfer_id AND a.state='committed'),(SELECT sent_bytes::bigint FROM app.account_vault_transfers a WHERE a.account_id=m.account_id AND a.transfer_id=m.transfer_id) FROM app.account_relay_admission_meters m WHERE m.account_id=$1 AND m.transfer_id=$2").bind(p.account.as_uuid()).bind(p.transfer.as_uuid()).fetch_one(conn).await.unwrap()
}
#[tokio::test]
async fn relay_http_subprocess_crash_boundaries() {
    if let Some(root) = std::env::var_os("DOT_RELAY_HTTP_CRASH_ROOT") {
        child_main(PathBuf::from(root)).await;
        return;
    }
    let store = crate::dev_login_issue::tests::store().await;
    let mut admin = crate::dev_login_issue::tests::admin().await;
    sqlx::query("SET ROLE duetvault_owner")
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_storage_budget VALUES(true,100000,100,0,1) ON CONFLICT(singleton) DO UPDATE SET limit_bytes=app.relay_storage_budget.reserved_bytes+100000,pg_margin_bytes=100,generation=app.relay_storage_budget.generation+1").execute(&mut admin).await.unwrap();
    sqlx::query("INSERT INTO app.relay_upload_layout_limits VALUES(true,1000,1,1,18,1,1,1,4) ON CONFLICT(singleton) DO UPDATE SET chunk_bytes=1000,max_objects=1,max_parts=1,max_attempts=18,object_metadata_bytes=1,part_metadata_bytes=1,attempt_metadata_bytes=1,egress_request_metadata_bytes=4").execute(&mut admin).await.unwrap();
    let mut conn = PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap())
        .await
        .unwrap();
    let bytes = [6u8; 1000];
    let sha = "fc59cd0fabe99365f01451373e3c0f31af020aace9543284ef6314f8e0538874";
    for stage in ["reserved", "published", "committed"] {
        let root = Root(std::env::temp_dir().join(format!("relay-http-crash-{}", Uuid::new_v4())));
        fs::create_dir(&root.0).unwrap();
        let p = seed_pair(&store, &mut conn).await;
        let object = Uuid::new_v4();
        let part = Uuid::new_v4();
        let layout=serde_json::json!({"declared_bytes":1000,"manifest_digest":"01".repeat(32),"objects":[{"id":object.to_string(),"kind":"key_package","length":1000,"sha256":sha}]}).to_string();
        let extra = format!(
            "X-Relay-Part: {part}\r\nX-Relay-Object: {object}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\nX-Relay-Digest: {sha}\r\n"
        );
        let (mut child, addr) = spawn(&root.0, p, stage).await;
        assert!(
            call(addr, "admit", "Fixture source", "", layout.as_bytes())
                .await
                .starts_with(b"HTTP/1.1 201")
        );
        assert!(
            call(addr, "begin", "Fixture source", &op_header(), b"")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        let pending = send(addr, "part", "Fixture source", &extra, &bytes).await;
        assert_eq!(wait_file(&root.0, "checkpoint", &mut child).await, stage);
        assert_eq!(
            meter(&mut conn, p).await,
            if stage == "committed" {
                (1000, 0, 1, 0)
            } else {
                (1000, 1, 0, 0)
            }
        );
        child.kill();
        drop(pending);
        drop(child);
        let (mut child, addr) = spawn(&root.0, p, "none").await;
        assert!(
            call(addr, "part", "Fixture source", &extra, &bytes)
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        assert_eq!(
            meter(&mut conn, p).await,
            (if stage == "reserved" { 2000 } else { 1000 }, 0, 1, 1000)
        );
        println!("real HTTP SIGKILL {stage}, restart exact journal and/no refund verified");
        if stage != "committed" {
            child.kill();
            continue;
        }
        assert!(
            call(addr, "stored", "Fixture source", &op_header(), b"")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        child.kill();
        drop(child);
        for (index, reader_stage) in ["reader_reserved", "reader_copied"].into_iter().enumerate() {
            let (mut child, addr) = spawn(&root.0, p, reader_stage).await;
            let request = Uuid::new_v4();
            let download = format!(
                "X-Relay-Request: {request}\r\nX-Relay-Object: {object}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\n"
            );
            let pending = send(addr, "download", "Fixture destination", &download, b"").await;
            assert_eq!(
                wait_file(&root.0, "checkpoint", &mut child).await,
                reader_stage
            );
            child.kill();
            drop(pending);
            drop(child);
            let (mut child, addr) = spawn(&root.0, p, "none").await;
            assert!(
                !call(addr, "download", "Fixture destination", &download, b"")
                    .await
                    .starts_with(b"HTTP/1.1 2")
            );
            // Actual wall-clock lease, use DB time. No clock plant/shortened lease.
            sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM lease_until-clock_timestamp()))) FROM app.relay_egress_readers WHERE account_id=$1 AND transfer_id=$2 AND request_id=$3 AND state='reserved'").bind(p.account.as_uuid()).bind(p.transfer.as_uuid()).bind(request).execute(&mut conn).await.unwrap();
            let new_req = Uuid::new_v4();
            let retry = download.replace(&request.to_string(), &new_req.to_string());
            let reply = call(addr, "download", "Fixture destination", &retry, b"").await;
            assert!(reply.starts_with(b"HTTP/1.1 206"));
            assert!(reply.windows(bytes.len()).any(|x| x == bytes));
            let (used,generation,aborted,completed):(i64,i64,i64,i64)=sqlx::query_as("SELECT m.used_bytes,m.generation,(SELECT count(*) FROM app.relay_egress_readers r WHERE r.account_id=m.account_id AND r.transfer_id=m.transfer_id AND state='aborted'),(SELECT count(*) FROM app.relay_egress_readers r WHERE r.account_id=m.account_id AND r.transfer_id=m.transfer_id AND state='completed') FROM app.relay_egress_meters m WHERE m.account_id=$1 AND m.transfer_id=$2").bind(p.account.as_uuid()).bind(p.transfer.as_uuid()).fetch_one(&mut conn).await.unwrap();
            let n = i64::try_from(index + 1).unwrap();
            assert_eq!(
                (used, generation, aborted, completed),
                (n * 2000, n * 2 + 1, n, n)
            );
            println!(
                "real HTTP SIGKILL {reader_stage}, expired fenced reader reclaimed, no egress refund"
            );
            if index == 1 {
                assert!(
                    call(
                        addr,
                        "receipt",
                        "Fixture receipt verified",
                        &op_header(),
                        b""
                    )
                    .await
                    .starts_with(b"HTTP/1.1 204")
                );
            }
            child.kill();
        }
        let cleanup = op_header();
        let (mut child, addr) = spawn(&root.0, p, "erased").await;
        let pending = send(addr, "cleanup", "Fixture destination", &cleanup, b"").await;
        assert_eq!(wait_file(&root.0, "checkpoint", &mut child).await, "erased");
        assert!(
            !root
                .0
                .join("disk")
                .join(format!(
                    "{}-{}",
                    p.account.as_uuid().simple(),
                    p.transfer.as_uuid().simple()
                ))
                .exists()
        );
        child.kill();
        drop(pending);
        drop(child);
        let state:(String,String)=sqlx::query_as("SELECT t.relay_cleanup,r.state FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(p.account.as_uuid()).bind(p.transfer.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(state, ("pending".to_owned(), "reserved".to_owned()));
        let (mut child, addr) = spawn(&root.0, p, "none").await;
        assert!(
            call(addr, "cleanup", "Fixture destination", &cleanup, b"")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        let state:(String,String)=sqlx::query_as("SELECT t.relay_cleanup,r.state FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(p.account.as_uuid()).bind(p.transfer.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(state, ("confirmed".to_owned(), "released".to_owned()));
        child.kill();
        println!(
            "real HTTP SIGKILL after erase before DB confirmation, pending preserved then retry confirmed"
        );
    }
}
