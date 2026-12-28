//! Bounded internal HTTP client for the explicit development provider.
//! The network destination is fixed by configuration, never request JSON;
//! typed UUIDs alone construct an object path. No URL redirects or provider
//! credentials in logs or outputs.
use serde::Deserialize;
#[cfg(test)]
use std::net::SocketAddr;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;
const MAX_WIRE_REPLY: u64 = 8192;
const TIMEOUT: Duration = Duration::from_secs(8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProviderError;
#[derive(Clone)]
enum Address {
    Compose,
    #[cfg(test)]
    Loopback(SocketAddr),
}
pub(crate) struct Client {
    host: Address,
    write: String,
    delete: String,
}
#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub size: u64,
    pub sha256: String,
}
#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    pub state: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub parts: Option<u32>,
}
async fn connect(address: &Address) -> Result<TcpStream, ProviderError> {
    match address {
        Address::Compose => TcpStream::connect("fake-provider:8080")
            .await
            .map_err(|_| ProviderError),
        #[cfg(test)]
        Address::Loopback(addr) => TcpStream::connect(addr).await.map_err(|_| ProviderError),
    }
}
fn valid(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
impl Client {
    pub(crate) fn compose(write: String, delete: String) -> Option<Self> {
        (valid(&write) && valid(&delete) && write != delete).then_some(Self {
            host: Address::Compose,
            write,
            delete,
        })
    }
    #[cfg(test)]
    fn loopback(addr: SocketAddr, write: String, delete: String) -> Option<Self> {
        if !addr.ip().is_loopback() {
            return None;
        }
        let mut client = Self::compose(write, delete)?;
        client.host = Address::Loopback(addr);
        Some(client)
    }
    async fn request(
        &self,
        method: &'static str,
        connection: Uuid,
        object: Uuid,
        suffix: &str,
        body: &[u8],
        delete_only: bool,
    ) -> Result<(u16, Vec<u8>), ProviderError> {
        if connection.is_nil() || object.is_nil() || body.len() > 64 * 1024 * 1024 {
            return Err(ProviderError);
        }
        // Suffix is private and is derived only from a typed part index or
        // fixed complete path. No caller path or hostname is accepted.
        let token = if delete_only {
            &self.delete
        } else {
            &self.write
        };
        let line = format!(
            "{method} /internal/fake/v1/objects/{connection}/{object}{suffix} HTTP/1.1\r\nHost: fake-provider\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        tokio::time::timeout(TIMEOUT, async {
            let mut socket = connect(&self.host).await?;
            socket
                .write_all(line.as_bytes())
                .await
                .map_err(|_| ProviderError)?;
            socket.write_all(body).await.map_err(|_| ProviderError)?;
            let mut wire = Vec::new();
            socket
                .take(MAX_WIRE_REPLY + 1)
                .read_to_end(&mut wire)
                .await
                .map_err(|_| ProviderError)?;
            if u64::try_from(wire.len()).map_err(|_| ProviderError)? > MAX_WIRE_REPLY {
                return Err(ProviderError);
            }
            let split = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or(ProviderError)?;
            let head = std::str::from_utf8(&wire[..split]).map_err(|_| ProviderError)?;
            let mut lines = head.lines();
            let first = lines.next().ok_or(ProviderError)?;
            if !first.starts_with("HTTP/1.1 ") {
                return Err(ProviderError);
            }
            let status = first
                .split_whitespace()
                .nth(1)
                .ok_or(ProviderError)?
                .parse::<u16>()
                .map_err(|_| ProviderError)?;
            let mut length = None;
            for line in lines {
                let Some((name, value)) = line.split_once(':') else {
                    return Err(ProviderError);
                };
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    return Err(ProviderError);
                }
                if name.eq_ignore_ascii_case("content-length") {
                    if length.is_some() {
                        return Err(ProviderError);
                    }
                    length = Some(value.trim().parse::<usize>().map_err(|_| ProviderError)?);
                }
            }
            let payload = wire.get(split + 4..).ok_or(ProviderError)?;
            if (status == 204 && payload.is_empty()) || length == Some(payload.len()) {
                Ok((status, payload.to_vec()))
            } else {
                Err(ProviderError)
            }
        })
        .await
        .map_err(|_| ProviderError)?
    }
    pub(crate) async fn write(
        &self,
        c: Uuid,
        o: Uuid,
        body: &[u8],
    ) -> Result<Receipt, ProviderError> {
        let (status, payload) = self.request("PUT", c, o, "", body, false).await?;
        if status != 201 {
            return Err(ProviderError);
        }
        serde_json::from_slice(&payload).map_err(|_| ProviderError)
    }
    pub(crate) async fn write_part(
        &self,
        c: Uuid,
        o: Uuid,
        index: u32,
        body: &[u8],
    ) -> Result<Receipt, ProviderError> {
        let (status, payload) = self
            .request("PUT", c, o, &format!("/parts/{index}"), body, false)
            .await?;
        if status != 201 {
            return Err(ProviderError);
        }
        serde_json::from_slice(&payload).map_err(|_| ProviderError)
    }
    pub(crate) async fn complete(
        &self,
        c: Uuid,
        o: Uuid,
        parts: u32,
        size: u64,
        digest: &str,
    ) -> Result<Receipt, ProviderError> {
        let request =
            serde_json::to_vec(&serde_json::json!({"parts":parts,"size":size,"sha256":digest}))
                .map_err(|_| ProviderError)?;
        let (status, payload) = self
            .request("POST", c, o, "/complete", &request, false)
            .await?;
        if status != 200 {
            return Err(ProviderError);
        }
        serde_json::from_slice(&payload).map_err(|_| ProviderError)
    }
    pub(crate) async fn metadata(
        &self,
        c: Uuid,
        o: Uuid,
    ) -> Result<Option<Metadata>, ProviderError> {
        let (status, payload) = self.request("GET", c, o, "", &[], false).await?;
        match status {
            200 => serde_json::from_slice(&payload)
                .map(Some)
                .map_err(|_| ProviderError),
            404 => Ok(None),
            _ => Err(ProviderError),
        }
    }
    pub(crate) async fn purge_verified(&self, c: Uuid, o: Uuid) -> Result<(), ProviderError> {
        let (status, _) = self.request("DELETE", c, o, "", &[], true).await?;
        if status != 204 {
            return Err(ProviderError);
        }
        let (status, _) = self.request("GET", c, o, "", &[], true).await?;
        if status == 404 {
            Ok(())
        } else {
            Err(ProviderError)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sha2::{Digest, Sha256};
    #[tokio::test]
    async fn fake_provider_real_tcp_write_once_delete_only_multipart_verified() {
        let write = "01".repeat(32);
        let delete = "02".repeat(32);
        assert!(crate::fake_provider::router(&write, &write).is_none());
        let routes = crate::fake_provider::router(&write, &delete).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        let client = Client::loopback(addr, write.clone(), delete.clone()).unwrap();
        let conn = Uuid::new_v4();
        let object = Uuid::new_v4();
        let data = b"opaque-fixture-ciphertext";
        let result = client.write(conn, object, data).await.unwrap();
        assert_eq!(result.sha256, format!("{:x}", Sha256::digest(data)));
        assert_eq!(result.size, u64::try_from(data.len()).unwrap());
        assert!(client.write(conn, object, b"changed").await.is_err());
        assert_eq!(
            client.metadata(conn, object).await.unwrap().unwrap().sha256,
            Some(result.sha256)
        );
        // Swapped auth can neither overwrite nor delete.
        let wrong = Client::loopback(addr, delete, write).unwrap();
        assert!(wrong.write(conn, Uuid::new_v4(), data).await.is_err());
        assert!(wrong.purge_verified(conn, object).await.is_err());
        client.purge_verified(conn, object).await.unwrap();
        client.purge_verified(conn, object).await.unwrap();
        assert!(client.metadata(conn, object).await.unwrap().is_none());
        assert!(client.write(conn, object, data).await.is_err());
        let multi = Uuid::new_v4();
        let p0 = b"aa";
        let p1 = b"bb";
        client.write_part(conn, multi, 1, p1).await.unwrap();
        assert!(
            client
                .complete(conn, multi, 2, 4, &format!("{:x}", Sha256::digest(b"aabb")))
                .await
                .is_err()
        );
        client.write_part(conn, multi, 0, p0).await.unwrap();
        assert!(client.write_part(conn, multi, 0, b"xx").await.is_err());
        assert!(
            client
                .complete(conn, multi, 2, 4, &"03".repeat(32))
                .await
                .is_err()
        );
        let complete = client
            .complete(conn, multi, 2, 4, &format!("{:x}", Sha256::digest(b"aabb")))
            .await
            .unwrap();
        assert_eq!(complete.size, 4);
        assert_eq!(
            client.metadata(conn, multi).await.unwrap().unwrap().state,
            "complete"
        );
        assert!(client.write_part(conn, multi, 2, b"cc").await.is_err());
        let orphan = Uuid::new_v4();
        client.write_part(conn, orphan, 0, p0).await.unwrap();
        assert_eq!(
            client.metadata(conn, orphan).await.unwrap().unwrap().state,
            "multipart"
        );
        client.purge_verified(conn, orphan).await.unwrap();
        assert!(client.write_part(conn, orphan, 1, p1).await.is_err());
        server.abort();
    }
}
