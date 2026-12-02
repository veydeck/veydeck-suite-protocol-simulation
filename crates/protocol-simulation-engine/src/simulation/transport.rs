//! 协议共用的明文与 TLS 传输，保留真实客户端地址并隔离失败握手。

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener as RawListener;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// 统一承载 TCP 和已经完成握手的 TLS 数据流。
pub struct TcpStream {
    inner: Box<dyn Io>,
    upgrade: Option<TlsAcceptor>,
    encrypted: bool,
}

pub type OwnedReadHalf = tokio::io::ReadHalf<TcpStream>;
pub type OwnedWriteHalf = tokio::io::WriteHalf<TcpStream>;

impl TcpStream {
    /// 标识实际完成 TLS 握手的连接，不以客户端标志推断加密状态。
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// 只有持有实例证书的明文连接才能执行一次 TLS 升级。
    pub fn can_upgrade(&self) -> bool {
        self.upgrade.is_some()
    }

    /// 将已读取的缓冲作为握手前缀交还 TLS 状态机。
    pub async fn upgrade(self, prefix: Vec<u8>) -> io::Result<Self> {
        let acceptor = self
            .upgrade
            .ok_or_else(|| io::Error::other("TLS upgrade is unavailable"))?;
        let io = PrefixedIo {
            inner: self.inner,
            prefix,
            offset: 0,
        };
        let stream = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(io))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS upgrade timed out"))??;
        Ok(Self {
            inner: Box::new(stream),
            upgrade: None,
            encrypted: true,
        })
    }

    /// 分离读写端；两端仍操作同一加密状态机。
    pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
        tokio::io::split(self)
    }

    #[cfg(test)]
    pub async fn connect(address: impl tokio::net::ToSocketAddrs) -> io::Result<Self> {
        Ok(Self {
            inner: Box::new(tokio::net::TcpStream::connect(address).await?),
            upgrade: None,
            encrypted: false,
        })
    }
}

/// 在 TLS 握手前重放已经被行解析器读入的字节。
struct PrefixedIo {
    inner: Box<dyn Io>,
    prefix: Vec<u8>,
    offset: usize,
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let count = buf.remaining().min(self.prefix.len() - self.offset);
            buf.put_slice(&self.prefix[self.offset..self.offset + count]);
            self.offset += count;
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut *self.inner).poll_read(cx, buf)
        }
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// 合并半连接后升级，不能丢弃 BufReader 中的握手前缀。
pub async fn upgrade_buffered(
    reader: tokio::io::BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
) -> io::Result<(tokio::io::BufReader<OwnedReadHalf>, OwnedWriteHalf)> {
    let prefix = reader.buffer().to_vec();
    let stream = reader.into_inner().unsplit(writer).upgrade(prefix).await?;
    let (reader, writer) = stream.into_split();
    Ok((tokio::io::BufReader::new(reader), writer))
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

type Handshake = io::Result<(TcpStream, SocketAddr)>;

/// 限制并发握手，畸形 TLS 客户端不会终止协议监听器。
pub struct TcpListener {
    inner: RawListener,
    acceptor: Option<TlsAcceptor>,
    direct: bool,
    pending: Mutex<JoinSet<Handshake>>,
}

impl TcpListener {
    /// 明文端点保留证书供 STARTTLS 使用，不提前执行握手。
    pub fn with_upgrade(
        inner: RawListener,
        identity: Option<&protocol_simulation_common::TlsIdentity>,
    ) -> anyhow::Result<Self> {
        let mut listener = Self::new(inner, identity)?;
        listener.direct = false;
        Ok(listener)
    }

    /// 在绑定的监听器上启用可选 TLS；证书在实例部署时生成。
    pub fn new(
        inner: RawListener,
        identity: Option<&protocol_simulation_common::TlsIdentity>,
    ) -> anyhow::Result<Self> {
        let acceptor = identity
            .map(|identity| -> anyhow::Result<_> {
                let certificates = rustls_pemfile::certs(&mut identity.certificate_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()?;
                let key = rustls_pemfile::private_key(&mut identity.private_key_pem.as_bytes())?
                    .ok_or_else(|| anyhow::anyhow!("TLS private key is missing"))?;
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let config = rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_no_client_auth()
                    .with_single_cert(certificates, key)?;
                Ok(TlsAcceptor::from(Arc::new(config)))
            })
            .transpose()?;
        Ok(Self {
            inner,
            direct: acceptor.is_some(),
            acceptor,
            pending: Mutex::new(JoinSet::new()),
        })
    }

    /// 返回解密流及原始对端地址，不引入回环代理连接。
    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        if !self.direct {
            let (stream, peer) = self.inner.accept().await?;
            return Ok((
                TcpStream {
                    inner: Box::new(stream),
                    upgrade: self.acceptor.clone(),
                    encrypted: false,
                },
                peer,
            ));
        }
        let Some(acceptor) = self.acceptor.as_ref() else {
            let (stream, peer) = self.inner.accept().await?;
            return Ok((
                TcpStream {
                    inner: Box::new(stream),
                    upgrade: None,
                    encrypted: false,
                },
                peer,
            ));
        };
        let mut pending = self.pending.lock().await;
        loop {
            let can_accept = pending.len() < 128;
            let has_pending = !pending.is_empty();
            tokio::select! {
                accepted = self.inner.accept(), if can_accept => {
                    let (stream, peer) = accepted?;
                    let acceptor = acceptor.clone();
                    pending.spawn(async move {
                        let stream = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                            .await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;
                        Ok((TcpStream { inner: Box::new(stream), upgrade: None, encrypted: true }, peer))
                    });
                }
                result = pending.join_next(), if has_pending => {
                    match result {
                        Some(Ok(Ok(connection))) => return Ok(connection),
                        Some(Ok(Err(error))) => tracing::debug!(%error, "TLS handshake rejected"),
                        Some(Err(error)) => tracing::debug!(%error, "TLS handshake task ended"),
                        None => {}
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub async fn bind(address: impl tokio::net::ToSocketAddrs) -> io::Result<Self> {
        Self::new(RawListener::bind(address).await?, None).map_err(io::Error::other)
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 独立信任当前证书，验证真实 TLS 和握手隔离。
    #[tokio::test]
    async fn tls_preserves_peer_and_ignores_stalled_or_invalid_handshakes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(generated.cert.der().clone()).unwrap();
            let identity = protocol_simulation_common::TlsIdentity {
                certificate_pem: generated.cert.pem(),
                private_key_pem: generated.signing_key.serialize_pem(),
            };
            assert!(!format!("{identity:?}").contains("BEGIN"));
            let raw = RawListener::bind("127.0.0.1:0").await.unwrap();
            let address = raw.local_addr().unwrap();
            let listener = TcpListener::new(raw, Some(&identity)).unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, peer) = listener.accept().await.unwrap();
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                stream.write_all(b"pong").await.unwrap();
                stream.shutdown().await.unwrap();
                peer
            });
            let _stalled = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut invalid = tokio::net::TcpStream::connect(address).await.unwrap();
            invalid.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            drop(invalid);
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let raw = tokio::net::TcpStream::connect(address).await.unwrap();
            let local = raw.local_addr().unwrap();
            let mut client = connector
                .connect("localhost".try_into().unwrap(), raw)
                .await
                .unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut response = [0; 4];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
            assert_eq!(server.await.unwrap(), local);
        })
        .await
        .unwrap();
    }

    #[test]
    fn invalid_identity_fails_without_panicking() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let raw = RawListener::bind("127.0.0.1:0").await.unwrap();
            let identity = protocol_simulation_common::TlsIdentity {
                certificate_pem: "invalid".into(),
                private_key_pem: "invalid".into(),
            };
            assert!(TcpListener::new(raw, Some(&identity)).is_err());
        });
    }

    /// 读缓冲中提前收到的数据必须先于底层流交给握手器。
    #[tokio::test]
    async fn prefetched_handshake_bytes_are_not_discarded() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"tail").await.unwrap();
        let mut stream = PrefixedIo {
            inner: Box::new(reader),
            prefix: b"head".to_vec(),
            offset: 0,
        };
        let mut data = [0; 8];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"headtail");
    }
}
