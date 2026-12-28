#![cfg(feature = "dev-read")]
#![allow(clippy::unwrap_used)]
//! Actual executable startup/auth controls. No DB or provider is accessed;
//! the parent app PG17 suite owns the separate process SIGKILL evidence.
use duovault_proxy::dev_read_proxy::ReadRequest;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
fn command(bind: SocketAddr, app: SocketAddr, broker: SocketAddr) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_duovault-dev-read-fixture"));
    c.env_clear()
        .env("APP_ENV", "dev")
        .env("DOT_FIXTURE_READ_CHILD", "1")
        .env("BIND_ADDR", bind.to_string())
        .env("DOT_FIXTURE_READ_APP_ADDR", app.to_string())
        .env("DOT_FIXTURE_READ_BROKER_ADDR", broker.to_string())
        .env("DOT_FIXTURE_READ_INTERNAL_TOKEN", "12".repeat(32))
        .env("DOT_FIXTURE_READ_CLIENT_TOKEN", "34".repeat(32))
        .env("DOT_FIXTURE_READ_BROKER_TOKEN", "56".repeat(32))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}
fn assert_refused(mut command: Command) {
    let mut child = ChildGuard(command.spawn().unwrap());
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(!status.success());
            return;
        }
        assert!(
            Instant::now() < end,
            "fixture refused-config child unexpectedly stayed alive"
        );
        thread::sleep(Duration::from_millis(20));
    }
}
#[test]
fn fixture_child_refuses_production_staging_no_opt_in_non_loopback_and_db_env() {
    let (bind, app, broker) = (free_addr(), free_addr(), free_addr());
    for mode in ["production", "staging"] {
        let mut c = command(bind, app, broker);
        c.env("APP_ENV", mode);
        assert_refused(c);
    }
    let mut c = command(bind, app, broker);
    c.env_remove("DOT_FIXTURE_READ_CHILD");
    assert_refused(c);
    let mut c = command(bind, app, broker);
    c.env("BIND_ADDR", "0.0.0.0:0");
    assert_refused(c);
    let mut c = command(bind, app, broker);
    c.env("DOT_FIXTURE_READ_APP_ADDR", "http://example.test:1234");
    assert_refused(c);
    let mut c = command(bind, app, broker);
    c.env("DUETVAULT_TEST_PG17_ADMIN_URL", "fake-forbidden");
    assert_refused(c);
    let mut c = command(bind, app, broker);
    c.env("DATABASE_URL", "fake-forbidden");
    assert_refused(c);
    let mut c = command(bind, app, broker);
    c.env("DOT_FIXTURE_READ_BROKER_TOKEN", "12".repeat(32));
    assert_refused(c);
}
fn read_http(addr: SocketAddr, token: &str, ticket: Uuid, want: ReadRequest) -> Vec<u8> {
    let body = serde_json::to_vec(&want).unwrap();
    let mut request=format!("POST /v1/dev/read/{ticket} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    request.extend_from_slice(&body);
    let mut socket = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket.write_all(&request).unwrap();
    let mut wire = Vec::new();
    socket.take(8193).read_to_end(&mut wire).unwrap();
    wire
}
fn assert_generic_denied(response: &[u8]) {
    let cut = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(
        std::str::from_utf8(&response[..cut])
            .unwrap()
            .starts_with("HTTP/1.1 404 ")
    );
    assert!(response[cut + 4..].is_empty());
}
#[test]
fn fixture_child_real_tcp_auth_and_no_db_provider_path() {
    let app = TcpListener::bind("127.0.0.1:0").unwrap();
    let broker = TcpListener::bind("127.0.0.1:0").unwrap();
    app.set_nonblocking(true).unwrap();
    broker.set_nonblocking(true).unwrap();
    let addr = free_addr();
    let mut child = ChildGuard(
        command(
            addr,
            app.local_addr().unwrap(),
            broker.local_addr().unwrap(),
        )
        .spawn()
        .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(child.0.try_wait().unwrap().is_none());
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    let ticket = Uuid::new_v4();
    let want = ReadRequest {
        challenge: Uuid::new_v4(),
        proof: [42; 32],
        start: 0,
        len: 10,
    };
    assert_generic_denied(&read_http(addr, &"99".repeat(32), ticket, want));
    assert_eq!(
        app.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        broker.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    // The correct client token contacts only the configured app using its
    // distinct internal token. App denies; no broker/provider bytes fetched.
    let app_task = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match app.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("fixture listener {e}"),
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
            assert!(req.len() <= 8192);
            if let Some(cut) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = std::str::from_utf8(&req[..cut]).unwrap();
                assert!(head.starts_with("POST /internal/dev/read HTTP/1.1\r\n"));
                assert!(head.contains(&format!("Authorization: Bearer {}\r\n", "12".repeat(32))));
                let size = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                if req.len() == cut + 4 + size {
                    break;
                }
                assert!(req.len() < cut + 4 + size);
            }
        }
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    assert_generic_denied(&read_http(addr, &"34".repeat(32), ticket, want));
    app_task.join().unwrap();
    assert_eq!(
        broker.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
