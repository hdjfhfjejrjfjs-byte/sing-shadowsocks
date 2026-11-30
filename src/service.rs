use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::{Mutex, RwLock};
use rand::{Rng, RngCore};
use sing::metadata::{MAX_SOCKSADDR_LENGTH, SOCKSADDR_SERIALIZER};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CachedStream, CancelToken, PacketBuf,
    ReplayFilter, Socksaddr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::aead_stream::{
    AeadStreamReader, AeadStreamWriter, LEN_CHUNK_WIRE_SIZE, SS2022_MAX_PAYLOAD,
    TRADITIONAL_MAX_PAYLOAD,
};
use crate::crypto::{
    AEAD_TAG_LEN, AES_BLOCK_LEN, AeadKind, AesBlockCipher, DynAead, DynStreamCipher, SlidingWindow,
    StreamKind, evp_bytes_to_key, hkdf_sha1_subkey, normalize_method_name, ss2022_identity_subkey,
    ss2022_normalize_psk, ss2022_psk_hash16, ss2022_session_subkey,
};
use crate::method::{
    HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LENGTH, PACKET_MINIMAL_HEADER_SIZE,
    PACKET_NONCE_SIZE, TimeFn, unix_secs,
};

/// Maximum pre-authentication client bytes recorded for decoy fallback replay (`h_obfs.go`).
pub const OBFS_RECORD_LIMIT: usize = 16 << 10;

/// Inbound connection and UDP session handler for Shadowsocks services.
#[async_trait]
pub trait ShadowsocksHandler<U: Clone + Send + Sync + 'static = ()>: Send + Sync + 'static {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    ) -> io::Result<()>;

    async fn on_udp_session(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    );
}

// ============================================================================
// Hiddify Pre-Auth Fallback Recorder (`h_obfs.go` parity)
// ============================================================================

struct ObfsRecorderInner {
    recorded: Vec<u8>,
    overflow: bool,
    recovered_stream: Option<BoxStream>,
}

/// Handle paired with [`ObfsFallbackRecorder::wrap`] to mark authentication success or recover
/// a replayable [`CachedStream`] if `simple-obfs` or Shadowsocks authentication fails.
#[derive(Clone)]
pub struct ObfsFallbackHandle {
    authenticated: Arc<AtomicBool>,
    inner: Arc<Mutex<ObfsRecorderInner>>,
}

impl ObfsFallbackHandle {
    /// Marks the client connection as authenticated, clearing recorded bytes and disabling replay.
    pub fn mark_authenticated(&self) {
        self.authenticated.store(true, Ordering::Release);
        let mut guard = self.inner.lock();
        guard.recorded = Vec::new();
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }

    /// Returns a [`CachedStream`] replaying all pre-auth client bytes if authentication failed
    /// within [`OBFS_RECORD_LIMIT`] and the client sent at least 1 byte.
    pub fn take_fallback_stream(&self) -> Option<BoxStream> {
        if self.authenticated.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = self.inner.lock();
        if guard.overflow || guard.recorded.is_empty() {
            return None;
        }
        let raw = guard.recovered_stream.take()?;
        let recorded = std::mem::take(&mut guard.recorded);
        Some(Box::new(CachedStream::new(raw, PacketBuf::from(recorded))))
    }
}

/// Stream wrapper recording up to [`OBFS_RECORD_LIMIT`] pre-authentication bytes (`h_obfs.go`).
pub struct ObfsFallbackRecorder {
    inner: Option<BoxStream>,
    authenticated: Arc<AtomicBool>,
    state: Arc<Mutex<ObfsRecorderInner>>,
}

impl ObfsFallbackRecorder {
    pub fn wrap(raw: BoxStream) -> (BoxStream, ObfsFallbackHandle) {
        let authenticated = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(ObfsRecorderInner {
            recorded: Vec::new(),
            overflow: false,
            recovered_stream: None,
        }));
        let handle = ObfsFallbackHandle {
            authenticated: Arc::clone(&authenticated),
            inner: Arc::clone(&state),
        };
        let stream = Self {
            inner: Some(raw),
            authenticated,
            state,
        };
        (Box::new(stream), handle)
    }
}

impl Drop for ObfsFallbackRecorder {
    fn drop(&mut self) {
        if !self.authenticated.load(Ordering::Acquire)
            && let Some(raw) = self.inner.take()
        {
            self.state.lock().recovered_stream = Some(raw);
        }
    }
}

impl AsyncRead for ObfsFallbackRecorder {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let before = buf.filled().len();
        let poll = Pin::new(inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let after = buf.filled().len();
            if after > before && !this.authenticated.load(Ordering::Acquire) {
                let slice = &buf.filled()[before..after];
                let mut guard = this.state.lock();
                if !guard.overflow {
                    if guard.recorded.len() + slice.len() > OBFS_RECORD_LIMIT {
                        guard.overflow = true;
                        guard.recorded = Vec::new();
                    } else {
                        guard.recorded.extend_from_slice(slice);
                    }
                }
            }
        }
        poll
    }
}

impl AsyncWrite for ObfsFallbackRecorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut() {
            Some(s) => Pin::new(s).poll_write(cx, data),
            None => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(s) => Pin::new(s).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(s) => Pin::new(s).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncStream for ObfsFallbackRecorder {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner
            .as_ref()
            .map_or_else(|| Ok(Socksaddr::empty()), |s| s.local_addr())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner
            .as_ref()
            .map_or_else(|| Ok(Socksaddr::empty()), |s| s.remote_addr())
    }
}

// ============================================================================
// Generic Keyed UDP NAT Session Demultiplexer (supports Roaming `u64` & Multi-User)
// ============================================================================

#[async_trait]
trait UdpReplyWriter: Send + Sync + 'static {
    async fn send_to_client(&self, payload: PacketBuf, remote_origin: &Socksaddr)
    -> io::Result<()>;
}

struct KeyedNatEntry {
    tx: mpsc::Sender<(PacketBuf, Socksaddr)>,
    writer: Arc<RwLock<Arc<dyn UdpReplyWriter>>>,
    last_seen: Mutex<Instant>,
    cancel: CancelToken,
    closed: Arc<AtomicBool>,
}

struct KeyedNatSessionConn {
    local: Socksaddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<(PacketBuf, Socksaddr)>>,
    writer: Arc<RwLock<Arc<dyn UdpReplyWriter>>>,
    closed: Arc<AtomicBool>,
    cancel: CancelToken,
}

#[async_trait]
impl AsyncPacketConn for KeyedNatSessionConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        tokio::select! {
            _ = self.cancel.cancelled() => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "ss udp nat session cancelled"))
            }
            item = rx.recv() => match item {
                Some((pkt, dst)) => {
                    if buf.free_len() < pkt.len() {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                    }
                    buf.extend(pkt.len()).copy_from_slice(pkt.bytes());
                    Ok(dst)
                }
                None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "ss udp nat closed")),
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, remote_origin: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "ss udp nat closed"));
        }
        let writer = Arc::clone(&self.writer.read());
        writer.send_to_client(packet, remote_origin).await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        Ok(())
    }
}

struct KeyedUdpNat<K, U> {
    parent_cancel: CancelToken,
    timeout: Duration,
    sessions: Mutex<HashMap<K, Arc<KeyedNatEntry>>>,
    handler: Arc<dyn ShadowsocksHandler<U>>,
}

impl<K, U> KeyedUdpNat<K, U>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    U: Clone + Send + Sync + 'static,
{
    fn new(
        parent_cancel: CancelToken,
        timeout: Duration,
        handler: Arc<dyn ShadowsocksHandler<U>>,
    ) -> Self {
        let timeout = if timeout.is_zero() {
            Duration::from_secs(300)
        } else {
            timeout
        };
        Self {
            parent_cancel,
            timeout,
            sessions: Mutex::new(HashMap::new()),
            handler,
        }
    }

    async fn feed_packet(
        &self,
        key: K,
        user: Option<U>,
        payload: PacketBuf,
        client_source: Socksaddr,
        destination: Socksaddr,
        writer: Arc<dyn UdpReplyWriter>,
    ) {
        let entry = {
            let mut map = self.sessions.lock();
            if map.len() > 1024 {
                let timeout = self.timeout;
                map.retain(|_, v| {
                    let alive = !v.closed.load(Ordering::Acquire)
                        && v.last_seen.lock().elapsed() <= timeout;
                    if !alive {
                        v.cancel.cancel();
                    }
                    alive
                });
            }
            let existing = if let Some(ent) = map.get(&key) {
                if !ent.closed.load(Ordering::Acquire)
                    && ent.last_seen.lock().elapsed() <= self.timeout
                {
                    *ent.last_seen.lock() = Instant::now();
                    *ent.writer.write() = Arc::clone(&writer);
                    Some(Arc::clone(ent))
                } else {
                    ent.cancel.cancel();
                    map.remove(&key);
                    None
                }
            } else {
                None
            };

            existing.unwrap_or_else(|| {
                let (tx, rx) = mpsc::channel(64);
                let session_cancel = self.parent_cancel.child();
                let closed = Arc::new(AtomicBool::new(false));
                let writer_slot = Arc::new(RwLock::new(writer));
                let ent = Arc::new(KeyedNatEntry {
                    tx,
                    writer: Arc::clone(&writer_slot),
                    last_seen: Mutex::new(Instant::now()),
                    cancel: session_cancel.clone(),
                    closed: Arc::clone(&closed),
                });
                map.insert(key, Arc::clone(&ent));

                let conn: ArcPacketConn = Arc::new(KeyedNatSessionConn {
                    local: client_source.clone(),
                    rx: tokio::sync::Mutex::new(rx),
                    writer: writer_slot,
                    closed,
                    cancel: session_cancel.clone(),
                });
                let handler = Arc::clone(&self.handler);
                let src = client_source;
                let dst = destination.clone();
                tokio::spawn(async move {
                    handler
                        .on_udp_session(session_cancel, conn, src, dst, user)
                        .await;
                });
                ent
            })
        };

        let _ = entry.tx.send((payload, destination)).await;
    }
}

// ============================================================================
// Common Service Options & SS2022 UDP Session Table
// ============================================================================

pub struct ServiceOptions {
    pub password: String,
    pub key: Vec<u8>,
    pub udp_timeout: Duration,
    pub time_fn: Option<TimeFn>,
    pub parent_cancel: CancelToken,
}

impl Default for ServiceOptions {
    fn default() -> Self {
        Self {
            password: String::new(),
            key: Vec::new(),
            udp_timeout: Duration::from_secs(300),
            time_fn: None,
            parent_cancel: CancelToken::new(),
        }
    }
}

struct Ss2022ServerUdpSession {
    server_session_id: u64,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    tx_cipher: Option<DynAead>,
    rx_cipher: Option<DynAead>,
    window: Mutex<SlidingWindow>,
    last_seen: Mutex<Instant>,
}

impl Ss2022ServerUdpSession {
    fn new(kind: AeadKind, u_psk: &[u8], client_session_id: u64, is_chacha: bool) -> io::Result<Self> {
        let mut sid_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        let server_session_id = u64::from_be_bytes(sid_bytes);
        let (tx_cipher, rx_cipher) = if is_chacha {
            (None, None)
        } else {
            let tx_sub = ss2022_session_subkey(u_psk, &sid_bytes, kind.key_salt_len());
            let rx_sub = ss2022_session_subkey(
                u_psk,
                &client_session_id.to_be_bytes(),
                kind.key_salt_len(),
            );
            (Some(kind.build(&tx_sub)?), Some(kind.build(&rx_sub)?))
        };
        Ok(Self {
            server_session_id,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
            tx_cipher,
            rx_cipher,
            window: Mutex::new(SlidingWindow::default()),
            last_seen: Mutex::new(Instant::now()),
        })
    }
}

struct Ss2022UdpSessionTable {
    timeout: Duration,
    map: Mutex<HashMap<u64, Arc<Ss2022ServerUdpSession>>>,
}

impl Ss2022UdpSessionTable {
    fn new(timeout: Duration) -> Self {
        let timeout = if timeout.is_zero() {
            Duration::from_secs(300)
        } else {
            timeout
        };
        Self {
            timeout,
            map: Mutex::new(HashMap::new()),
        }
    }

    fn get_or_try_insert<F>(
        &self,
        client_sid: u64,
        init: F,
    ) -> io::Result<(Arc<Ss2022ServerUdpSession>, bool)>
    where
        F: FnOnce() -> io::Result<Ss2022ServerUdpSession>,
    {
        let mut guard = self.map.lock();
        if guard.len() > 2048 {
            let timeout = self.timeout;
            guard.retain(|_, s| s.last_seen.lock().elapsed() <= timeout);
        }
        if let Some(existing) = guard.get(&client_sid)
            && existing.last_seen.lock().elapsed() <= self.timeout
        {
            *existing.last_seen.lock() = Instant::now();
            return Ok((Arc::clone(existing), true));
        }
        let created = Arc::new(init()?);
        guard.insert(client_sid, Arc::clone(&created));
        Ok((created, false))
    }

    fn remove(&self, client_sid: u64) {
        self.map.lock().remove(&client_sid);
    }
}

// ============================================================================
// Server Stream & UDP Reply Writers
// ============================================================================

struct AeadServerStream {
    inner: BoxStream,
    kind: AeadKind,
    master_key: Vec<u8>,
    reader: AeadStreamReader,
    writer: Option<AeadStreamWriter>,
}

impl AeadServerStream {
    fn ensure_writer(&mut self, first_payload: &[u8]) -> io::Result<usize> {
        let salt_len = self.kind.key_salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = hkdf_sha1_subkey(&self.master_key, &salt, salt_len)?;
        let cipher = self.kind.build(&subkey)?;
        let mut writer = AeadStreamWriter::new(cipher, TRADITIONAL_MAX_PAYLOAD);

        let take = first_payload.len().min(TRADITIONAL_MAX_PAYLOAD);
        let mut wire = Vec::with_capacity(salt_len + LEN_CHUNK_WIRE_SIZE + take + AEAD_TAG_LEN);
        wire.extend_from_slice(&salt);
        if take > 0 {
            writer.append_framed_chunk(&mut wire, &first_payload[..take])?;
        }
        writer.queue_wire_bytes(wire);
        self.writer = Some(writer);
        Ok(take)
    }
}

impl AsyncRead for AeadServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.reader.poll_read_from(cx, &mut this.inner, buf)
    }
}

impl AsyncWrite for AeadServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.writer.is_none() {
            let taken = this.ensure_writer(data)?;
            let _ = this.writer.as_mut().unwrap().poll_flush_to(cx, &mut this.inner)?;
            return Poll::Ready(Ok(taken));
        }
        this.writer
            .as_mut()
            .unwrap()
            .poll_write_to(cx, &mut this.inner, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(w) = this.writer.as_mut() {
            match w.poll_flush_to(cx, &mut this.inner) {
                Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
                other => other,
            }
        } else {
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for AeadServerStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct Ss2022ServerStream {
    inner: BoxStream,
    kind: AeadKind,
    u_psk: Vec<u8>,
    request_salt: Vec<u8>,
    time_fn: Option<TimeFn>,
    reader: AeadStreamReader,
    writer: Option<AeadStreamWriter>,
}

impl Ss2022ServerStream {
    fn ensure_writer(&mut self, first_payload: &[u8]) -> io::Result<usize> {
        let salt_len = self.kind.key_salt_len();
        let mut resp_salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut resp_salt);

        let key = ss2022_session_subkey(&self.u_psk, &resp_salt, salt_len);
        let cipher = self.kind.build(&key)?;
        let mut writer = AeadStreamWriter::new(cipher, SS2022_MAX_PAYLOAD);

        let inline_len = first_payload.len().min(SS2022_MAX_PAYLOAD);
        let epoch = unix_secs(&self.time_fn);

        let mut fixed = Vec::with_capacity(1 + 8 + salt_len + 2);
        fixed.push(HEADER_TYPE_SERVER);
        fixed.extend_from_slice(&epoch.to_be_bytes());
        fixed.extend_from_slice(&self.request_salt);
        fixed.extend_from_slice(&(inline_len as u16).to_be_bytes());

        let mut wire = Vec::with_capacity(salt_len + fixed.len() + inline_len + AEAD_TAG_LEN * 2);
        wire.extend_from_slice(&resp_salt);
        writer.append_raw_chunk(&mut wire, &fixed)?;
        writer.append_raw_chunk(&mut wire, &first_payload[..inline_len])?;
        writer.queue_wire_bytes(wire);
        self.writer = Some(writer);
        Ok(inline_len)
    }
}

impl AsyncRead for Ss2022ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.reader.poll_read_from(cx, &mut this.inner, buf)
    }
}

impl AsyncWrite for Ss2022ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.writer.is_none() {
            let taken = this.ensure_writer(data)?;
            let _ = this.writer.as_mut().unwrap().poll_flush_to(cx, &mut this.inner)?;
            return Poll::Ready(Ok(taken));
        }
        this.writer
            .as_mut()
            .unwrap()
            .poll_write_to(cx, &mut this.inner, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(w) = this.writer.as_mut() {
            match w.poll_flush_to(cx, &mut this.inner) {
                Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
                other => other,
            }
        } else {
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for Ss2022ServerStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct StreamCipherServerConn {
    inner: BoxStream,
    kind: StreamKind,
    master_key: Vec<u8>,
    dec: DynStreamCipher,
    enc: Option<DynStreamCipher>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl StreamCipherServerConn {
    fn init_enc(&mut self, data: &[u8]) -> io::Result<()> {
        let iv_len = self.kind.iv_len();
        let mut iv = vec![0u8; iv_len];
        rand::thread_rng().fill_bytes(&mut iv);
        let mut enc = self.kind.build_encryptor(&self.master_key, &iv)?;
        let mut body = data.to_vec();
        enc.apply(&mut body);
        let mut wire = Vec::with_capacity(iv_len + body.len());
        wire.extend_from_slice(&iv);
        wire.extend_from_slice(&body);
        self.tx_buf = wire;
        self.tx_pos = 0;
        self.enc = Some(enc);
        Ok(())
    }
}

impl AsyncRead for StreamCipherServerConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    this.dec.apply(&mut buf.filled_mut()[before..after]);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for StreamCipherServerConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if this.enc.is_none() {
            this.init_enc(data)?;
            let _ = Pin::new(&mut *this).poll_flush(cx)?;
            return Poll::Ready(Ok(data.len()));
        }

        let mut enc_bytes = data.to_vec();
        this.enc.as_mut().unwrap().apply(&mut enc_bytes);
        this.tx_buf = enc_bytes;
        this.tx_pos = 0;
        let _ = Pin::new(&mut *this).poll_flush(cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "flush zero")));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for StreamCipherServerConn {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct NoneUdpReplyWriter {
    listener: ArcPacketConn,
    client_source: Socksaddr,
}

#[async_trait]
impl UdpReplyWriter for NoneUdpReplyWriter {
    async fn send_to_client(&self, payload: PacketBuf, remote_origin: &Socksaddr) -> io::Result<()> {
        let mut out = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + payload.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut out, remote_origin)?;
        out.extend_from_slice(payload.bytes());
        self.listener
            .write_packet(PacketBuf::from(out), &self.client_source)
            .await
    }
}

struct AeadUdpReplyWriter {
    listener: ArcPacketConn,
    client_source: Socksaddr,
    kind: AeadKind,
    master_key: Vec<u8>,
}

#[async_trait]
impl UdpReplyWriter for AeadUdpReplyWriter {
    async fn send_to_client(&self, payload: PacketBuf, remote_origin: &Socksaddr) -> io::Result<()> {
        let salt_len = self.kind.key_salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = hkdf_sha1_subkey(&self.master_key, &salt, salt_len)?;
        let cipher = self.kind.build(&subkey)?;

        let mut plain = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + payload.len() + AEAD_TAG_LEN);
        SOCKSADDR_SERIALIZER.write_addr_port(&mut plain, remote_origin)?;
        plain.extend_from_slice(payload.bytes());
        let zero_nonce = [0u8; 24];
        cipher.seal_in_place(&zero_nonce[..cipher.nonce_len()], &mut plain)?;

        let mut out = Vec::with_capacity(salt_len + plain.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&plain);
        self.listener
            .write_packet(PacketBuf::from(out), &self.client_source)
            .await
    }
}

struct StreamUdpReplyWriter {
    listener: ArcPacketConn,
    client_source: Socksaddr,
    kind: StreamKind,
    master_key: Vec<u8>,
}

#[async_trait]
impl UdpReplyWriter for StreamUdpReplyWriter {
    async fn send_to_client(&self, payload: PacketBuf, remote_origin: &Socksaddr) -> io::Result<()> {
        let iv_len = self.kind.iv_len();
        let mut iv = vec![0u8; iv_len];
        rand::thread_rng().fill_bytes(&mut iv);
        let mut enc = self.kind.build_encryptor(&self.master_key, &iv)?;

        let mut body = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + payload.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut body, remote_origin)?;
        body.extend_from_slice(payload.bytes());
        enc.apply(&mut body);

        let mut out = Vec::with_capacity(iv_len + body.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&body);
        self.listener
            .write_packet(PacketBuf::from(out), &self.client_source)
            .await
    }
}

struct Ss2022UdpReplyWriter {
    listener: ArcPacketConn,
    client_source: Socksaddr,
    session: Arc<Ss2022ServerUdpSession>,
    udp_chacha: Option<Arc<DynAead>>,
    udp_block_cipher: Option<AesBlockCipher>,
    time_fn: Option<TimeFn>,
}

#[async_trait]
impl UdpReplyWriter for Ss2022UdpReplyWriter {
    async fn send_to_client(&self, payload: PacketBuf, remote_origin: &Socksaddr) -> io::Result<()> {
        let data = payload.bytes();
        let pad_len = if remote_origin.port == 53 && data.len() < MAX_PADDING_LENGTH {
            rand::thread_rng().gen_range(1..=(MAX_PADDING_LENGTH - data.len()))
        } else {
            0
        };
        let packet_id = self.session.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let epoch = unix_secs(&self.time_fn);

        let mut inner = Vec::with_capacity(
            32 + pad_len + MAX_SOCKSADDR_LENGTH + data.len() + AEAD_TAG_LEN,
        );
        if self.udp_chacha.is_some() {
            inner.extend_from_slice(&self.session.server_session_id.to_be_bytes());
            inner.extend_from_slice(&packet_id.to_be_bytes());
        }
        inner.push(HEADER_TYPE_SERVER);
        inner.extend_from_slice(&epoch.to_be_bytes());
        inner.extend_from_slice(&self.session.client_session_id.to_be_bytes());
        inner.extend_from_slice(&(pad_len as u16).to_be_bytes());
        inner.resize(inner.len() + pad_len, 0);
        SOCKSADDR_SERIALIZER.write_addr_port(&mut inner, remote_origin)?;
        inner.extend_from_slice(data);

        let out = if let Some(chacha) = &self.udp_chacha {
            let mut nonce = [0u8; PACKET_NONCE_SIZE];
            rand::thread_rng().fill_bytes(&mut nonce);
            chacha.seal_in_place(&nonce, &mut inner)?;
            let mut wire = Vec::with_capacity(PACKET_NONCE_SIZE + inner.len());
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&inner);
            wire
        } else {
            let mut pkt_hdr = [0u8; AES_BLOCK_LEN];
            pkt_hdr[0..8].copy_from_slice(&self.session.server_session_id.to_be_bytes());
            pkt_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
            self.session
                .tx_cipher
                .as_ref()
                .unwrap()
                .seal_in_place(&pkt_hdr[4..16], &mut inner)?;
            self.udp_block_cipher
                .as_ref()
                .unwrap()
                .encrypt_block(&mut pkt_hdr);
            let mut wire = Vec::with_capacity(AES_BLOCK_LEN + inner.len());
            wire.extend_from_slice(&pkt_hdr);
            wire.extend_from_slice(&inner);
            wire
        };

        self.listener
            .write_packet(PacketBuf::from(out), &self.client_source)
            .await
    }
}

struct RelayDirectBackWriter {
    listener: ArcPacketConn,
    client_source: Socksaddr,
}

#[async_trait]
impl UdpReplyWriter for RelayDirectBackWriter {
    async fn send_to_client(&self, payload: PacketBuf, _remote_origin: &Socksaddr) -> io::Result<()> {
        // Downstream SS2022 server already sealed the packet header with `uPSK` block cipher,
        // which the client decrypts directly (`relay.go` `DirectBackWriter` parity).
        self.listener
            .write_packet(payload, &self.client_source)
            .await
    }
}

// ============================================================================
// 1. Single-User `ShadowsocksService`
// ============================================================================

enum ServiceInner<U> {
    None {
        udp_nat: KeyedUdpNat<SocketAddr, U>,
    },
    Aead {
        kind: AeadKind,
        master_key: Vec<u8>,
        replay_filter: ReplayFilter,
        udp_nat: KeyedUdpNat<SocketAddr, U>,
    },
    Aead2022 {
        kind: AeadKind,
        psk: Vec<u8>,
        udp_chacha: Option<Arc<DynAead>>,
        udp_block_cipher: Option<AesBlockCipher>,
        time_fn: Option<TimeFn>,
        replay_filter: ReplayFilter,
        udp_sessions: Ss2022UdpSessionTable,
        udp_nat: KeyedUdpNat<u64, U>,
    },
    Stream {
        kind: StreamKind,
        master_key: Vec<u8>,
        udp_nat: KeyedUdpNat<SocketAddr, U>,
    },
}

/// Unified single-user Shadowsocks server (`none`, AEAD, SS2022, and legacy stream ciphers).
pub struct ShadowsocksService<U: Clone + Send + Sync + 'static = ()> {
    name: String,
    handler: Arc<dyn ShadowsocksHandler<U>>,
    inner: ServiceInner<U>,
}

impl<U: Clone + Send + Sync + 'static> ShadowsocksService<U> {
    pub fn new(
        method: &str,
        opts: ServiceOptions,
        handler: Arc<dyn ShadowsocksHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        let normalized = normalize_method_name(method);
        if normalized == "none" {
            let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));
            return Ok(Arc::new(Self {
                name: normalized,
                handler,
                inner: ServiceInner::None { udp_nat },
            }));
        }

        if let Some(kind) = match normalized.as_str() {
            "aes-128-gcm" => Some(AeadKind::Aes128Gcm),
            "aes-192-gcm" => Some(AeadKind::Aes192Gcm),
            "aes-256-gcm" => Some(AeadKind::Aes256Gcm),
            "chacha20-ietf-poly1305" => Some(AeadKind::ChaCha20Poly1305),
            "xchacha20-ietf-poly1305" => Some(AeadKind::XChaCha20Poly1305),
            _ => None,
        } {
            let klen = kind.key_salt_len();
            let master_key = if !opts.key.is_empty() {
                if opts.key.len() != klen {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad key"));
                }
                opts.key
            } else if !opts.password.is_empty() {
                evp_bytes_to_key(opts.password.as_bytes(), klen)
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing password"));
            };
            let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));
            return Ok(Arc::new(Self {
                name: normalized,
                handler,
                inner: ServiceInner::Aead {
                    kind,
                    master_key,
                    replay_filter: ReplayFilter::new(Duration::from_secs(60)),
                    udp_nat,
                },
            }));
        }

        if let Some(kind) = match normalized.as_str() {
            "2022-blake3-aes-128-gcm" => Some(AeadKind::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(AeadKind::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(AeadKind::ChaCha20Poly1305),
            _ => None,
        } {
            let klen = kind.key_salt_len();
            let raw_psk = if !opts.key.is_empty() {
                opts.key
            } else if !opts.password.is_empty() {
                BASE64_STD.decode(opts.password.trim()).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("decode psk: {e}"))
                })?
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing psk"));
            };
            let psk = ss2022_normalize_psk(&raw_psk, klen)?;
            let (udp_chacha, udp_block_cipher) = if kind == AeadKind::ChaCha20Poly1305 {
                (Some(Arc::new(AeadKind::XChaCha20Poly1305.build(&psk)?)), None)
            } else {
                (None, Some(AesBlockCipher::new(&psk)?))
            };
            let udp_sessions = Ss2022UdpSessionTable::new(opts.udp_timeout);
            let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));
            return Ok(Arc::new(Self {
                name: normalized,
                handler,
                inner: ServiceInner::Aead2022 {
                    kind,
                    psk,
                    udp_chacha,
                    udp_block_cipher,
                    time_fn: opts.time_fn,
                    replay_filter: ReplayFilter::new(Duration::from_secs(60)),
                    udp_sessions,
                    udp_nat,
                },
            }));
        }

        if let Some(kind) = match normalized.as_str() {
            "aes-128-ctr" => Some(StreamKind::Aes128Ctr),
            "aes-192-ctr" => Some(StreamKind::Aes192Ctr),
            "aes-256-ctr" => Some(StreamKind::Aes256Ctr),
            "aes-128-cfb" => Some(StreamKind::Aes128Cfb),
            "aes-192-cfb" => Some(StreamKind::Aes192Cfb),
            "aes-256-cfb" => Some(StreamKind::Aes256Cfb),
            "chacha20-ietf" => Some(StreamKind::ChaCha20Ietf),
            "xchacha20" => Some(StreamKind::XChaCha20),
            _ => None,
        } {
            let klen = kind.key_len();
            let master_key = if !opts.key.is_empty() {
                if opts.key.len() != klen {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad key"));
                }
                opts.key
            } else if !opts.password.is_empty() {
                evp_bytes_to_key(opts.password.as_bytes(), klen)
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing password"));
            };
            let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));
            return Ok(Arc::new(Self {
                name: normalized,
                handler,
                inner: ServiceInner::Stream {
                    kind,
                    master_key,
                    udp_nat,
                },
            }));
        }

        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported shadowsocks method: {method}"),
        ))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn new_connection(
        &self,
        cancel: CancelToken,
        mut conn: BoxStream,
        source: Socksaddr,
    ) -> io::Result<()> {
        match &self.inner {
            ServiceInner::None { .. } => {
                let destination = SOCKSADDR_SERIALIZER.read_addr_port_async(&mut conn).await?;
                self.handler
                    .on_tcp_stream(cancel, conn, source, destination, None)
                    .await
            }
            ServiceInner::Aead {
                kind,
                master_key,
                replay_filter,
                ..
            } => {
                let salt_len = kind.key_salt_len();
                let mut hdr = vec![0u8; salt_len + LEN_CHUNK_WIRE_SIZE];
                conn.read_exact(&mut hdr).await?;
                let salt = &hdr[..salt_len];
                if !replay_filter.check(salt) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss aead salt replay detected",
                    ));
                }
                let subkey = hkdf_sha1_subkey(master_key, salt, salt_len)?;
                let read_cipher = kind.build(&subkey)?;
                let mut reader = AeadStreamReader::new(read_cipher, TRADITIONAL_MAX_PAYLOAD);

                let len_plain = reader.decrypt_raw_chunk(&hdr[salt_len..])?;
                let first_len = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));
                if first_len > TRADITIONAL_MAX_PAYLOAD {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bad first chunk len"));
                }
                let first_plain = reader.read_exact_decrypted_chunk(&mut conn, first_len).await?;
                let mut slice = first_plain.as_slice();
                let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
                reader.push_initial_plaintext(slice);

                let stream: BoxStream = Box::new(AeadServerStream {
                    inner: conn,
                    kind: *kind,
                    master_key: master_key.clone(),
                    reader,
                    writer: None,
                });
                self.handler
                    .on_tcp_stream(cancel, stream, source, destination, None)
                    .await
            }
            ServiceInner::Aead2022 {
                kind,
                psk,
                time_fn,
                replay_filter,
                ..
            } => {
                let salt_len = kind.key_salt_len();
                let fixed_wire_len = 11 + AEAD_TAG_LEN;
                let mut hdr = vec![0u8; salt_len + fixed_wire_len];
                conn.read_exact(&mut hdr).await?;
                let request_salt = hdr[..salt_len].to_vec();
                if !replay_filter.check(&request_salt) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss2022 salt not unique",
                    ));
                }

                let (destination, reader) = finish_ss2022_server_handshake(
                    &mut conn,
                    *kind,
                    psk,
                    &request_salt,
                    &hdr[salt_len..],
                    time_fn,
                )
                .await?;

                let stream: BoxStream = Box::new(Ss2022ServerStream {
                    inner: conn,
                    kind: *kind,
                    u_psk: psk.clone(),
                    request_salt,
                    time_fn: time_fn.clone(),
                    reader,
                    writer: None,
                });
                self.handler
                    .on_tcp_stream(cancel, stream, source, destination, None)
                    .await
            }
            ServiceInner::Stream {
                kind, master_key, ..
            } => {
                let iv_len = kind.iv_len();
                let mut iv = vec![0u8; iv_len];
                conn.read_exact(&mut iv).await?;
                let dec = kind.build_decryptor(master_key, &iv)?;
                let mut stream: BoxStream = Box::new(StreamCipherServerConn {
                    inner: conn,
                    kind: *kind,
                    master_key: master_key.clone(),
                    dec,
                    enc: None,
                    tx_buf: Vec::new(),
                    tx_pos: 0,
                });
                let destination = SOCKSADDR_SERIALIZER.read_addr_port_async(&mut stream).await?;
                self.handler
                    .on_tcp_stream(cancel, stream, source, destination, None)
                    .await
            }
        }
    }

    pub async fn new_packet(
        &self,
        listener: ArcPacketConn,
        packet: PacketBuf,
        source: Socksaddr,
    ) -> io::Result<()> {
        let wire = packet.bytes();
        match &self.inner {
            ServiceInner::None { udp_nat } => {
                let Some(src_sa) = source.socket_addr() else {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid source"));
                };
                let mut slice = wire;
                let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
                let writer = Arc::new(NoneUdpReplyWriter {
                    listener,
                    client_source: source.clone(),
                });
                udp_nat
                    .feed_packet(
                        src_sa,
                        None,
                        PacketBuf::from(slice.to_vec()),
                        source,
                        destination,
                        writer,
                    )
                    .await;
                Ok(())
            }
            ServiceInner::Aead {
                kind,
                master_key,
                udp_nat,
                ..
            } => {
                let Some(src_sa) = source.socket_addr() else {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid source"));
                };
                let salt_len = kind.key_salt_len();
                if wire.len() < salt_len + AEAD_TAG_LEN + 3 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short aead udp"));
                }
                let subkey = hkdf_sha1_subkey(master_key, &wire[..salt_len], salt_len)?;
                let cipher = kind.build(&subkey)?;
                let zero_nonce = [0u8; 24];
                let mut body = wire[salt_len..].to_vec();
                cipher.open_in_place(&zero_nonce[..cipher.nonce_len()], &mut body)?;
                let mut slice = body.as_slice();
                let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
                let writer = Arc::new(AeadUdpReplyWriter {
                    listener,
                    client_source: source.clone(),
                    kind: *kind,
                    master_key: master_key.clone(),
                });
                udp_nat
                    .feed_packet(
                        src_sa,
                        None,
                        PacketBuf::from(slice.to_vec()),
                        source,
                        destination,
                        writer,
                    )
                    .await;
                Ok(())
            }
            ServiceInner::Aead2022 {
                kind,
                psk,
                udp_chacha,
                udp_block_cipher,
                time_fn,
                udp_sessions,
                udp_nat,
                ..
            } => {
                let (client_sid, payload_vec, destination, session) =
                    decrypt_ss2022_single_user_udp(
                        wire,
                        *kind,
                        psk,
                        udp_chacha,
                        udp_block_cipher,
                        time_fn,
                        udp_sessions,
                    )?;
                let writer = Arc::new(Ss2022UdpReplyWriter {
                    listener,
                    client_source: source.clone(),
                    session,
                    udp_chacha: udp_chacha.clone(),
                    udp_block_cipher: udp_block_cipher.clone(),
                    time_fn: time_fn.clone(),
                });
                udp_nat
                    .feed_packet(
                        client_sid,
                        None,
                        PacketBuf::from(payload_vec),
                        source,
                        destination,
                        writer,
                    )
                    .await;
                Ok(())
            }
            ServiceInner::Stream {
                kind,
                master_key,
                udp_nat,
            } => {
                let Some(src_sa) = source.socket_addr() else {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid source"));
                };
                let iv_len = kind.iv_len();
                if wire.len() < iv_len + 3 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short stream udp"));
                }
                let mut dec = kind.build_decryptor(master_key, &wire[..iv_len])?;
                let mut body = wire[iv_len..].to_vec();
                dec.apply(&mut body);
                let mut slice = body.as_slice();
                let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
                let writer = Arc::new(StreamUdpReplyWriter {
                    listener,
                    client_source: source.clone(),
                    kind: *kind,
                    master_key: master_key.clone(),
                });
                udp_nat
                    .feed_packet(
                        src_sa,
                        None,
                        PacketBuf::from(slice.to_vec()),
                        source,
                        destination,
                        writer,
                    )
                    .await;
                Ok(())
            }
        }
    }
}

async fn finish_ss2022_server_handshake<R: AsyncRead + Unpin>(
    conn: &mut R,
    kind: AeadKind,
    u_psk: &[u8],
    request_salt: &[u8],
    encrypted_fixed_chunk: &[u8],
    time_fn: &Option<TimeFn>,
) -> io::Result<(Socksaddr, AeadStreamReader)> {
    let salt_len = kind.key_salt_len();
    let req_key = ss2022_session_subkey(u_psk, request_salt, salt_len);
    let read_cipher = kind.build(&req_key)?;
    let mut reader = AeadStreamReader::new(read_cipher, SS2022_MAX_PAYLOAD);

    let fixed_plain = reader.decrypt_raw_chunk(encrypted_fixed_chunk)?;
    if fixed_plain[0] != HEADER_TYPE_CLIENT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ss2022 bad client header type: {}", fixed_plain[0]),
        ));
    }
    let epoch = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
    let now = unix_secs(time_fn);
    if now.abs_diff(epoch) > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 bad client timestamp",
        ));
    }
    let var_len = usize::from(u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]));
    let var_plain = reader.read_exact_decrypted_chunk(conn, var_len).await?;

    let mut slice = var_plain.as_slice();
    let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
    if slice.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 missing padding length",
        ));
    }
    let pad_len = usize::from(u16::from_be_bytes([slice[0], slice[1]]));
    slice = &slice[2..];
    if slice.len() < pad_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 damaged padding",
        ));
    }
    let initial_payload = &slice[pad_len..];
    if pad_len == 0 && initial_payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 missing payload or padding",
        ));
    }
    reader.push_initial_plaintext(initial_payload);
    Ok((destination, reader))
}

fn decrypt_ss2022_single_user_udp(
    wire: &[u8],
    kind: AeadKind,
    psk: &[u8],
    udp_chacha: &Option<Arc<DynAead>>,
    udp_block_cipher: &Option<AesBlockCipher>,
    time_fn: &Option<TimeFn>,
    udp_sessions: &Ss2022UdpSessionTable,
) -> io::Result<(u64, Vec<u8>, Socksaddr, Arc<Ss2022ServerUdpSession>)> {
    if let Some(chacha) = udp_chacha {
        if wire.len() < PACKET_NONCE_SIZE + PACKET_MINIMAL_HEADER_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ss2022 packet too short"));
        }
        let nonce = &wire[..PACKET_NONCE_SIZE];
        let mut body = wire[PACKET_NONCE_SIZE..].to_vec();
        chacha.open_in_place(nonce, &mut body)?;
        if body.len() < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ss2022 body too short"));
        }
        let sid = u64::from_be_bytes(body[0..8].try_into().unwrap());
        let pid = u64::from_be_bytes(body[8..16].try_into().unwrap());
        let (session, loaded) =
            udp_sessions.get_or_try_insert(sid, || Ss2022ServerUdpSession::new(kind, psk, sid, true))?;
        let parse_res = validate_and_extract_ss2022_udp_inner(&session, pid, &body[16..], time_fn);
        match parse_res {
            Ok((dest, payload)) => Ok((sid, payload, dest, session)),
            Err(e) => {
                if !loaded {
                    udp_sessions.remove(sid);
                }
                Err(e)
            }
        }
    } else {
        if wire.len() < PACKET_MINIMAL_HEADER_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ss2022 packet too short"));
        }
        let mut pkt_hdr = [0u8; AES_BLOCK_LEN];
        pkt_hdr.copy_from_slice(&wire[..AES_BLOCK_LEN]);
        udp_block_cipher
            .as_ref()
            .unwrap()
            .decrypt_block(&mut pkt_hdr);
        let sid = u64::from_be_bytes(pkt_hdr[0..8].try_into().unwrap());
        let pid = u64::from_be_bytes(pkt_hdr[8..16].try_into().unwrap());
        let (session, loaded) =
            udp_sessions.get_or_try_insert(sid, || Ss2022ServerUdpSession::new(kind, psk, sid, false))?;
        if !session.window.lock().check(pid) {
            if !loaded {
                udp_sessions.remove(sid);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ss2022 packet id replay",
            ));
        }
        let mut body = wire[AES_BLOCK_LEN..].to_vec();
        if let Err(e) = session
            .rx_cipher
            .as_ref()
            .unwrap()
            .open_in_place(&pkt_hdr[4..16], &mut body)
        {
            if !loaded {
                udp_sessions.remove(sid);
            }
            return Err(e);
        }
        match validate_and_extract_ss2022_udp_inner(&session, pid, &body, time_fn) {
            Ok((dest, payload)) => Ok((sid, payload, dest, session)),
            Err(e) => {
                if !loaded {
                    udp_sessions.remove(sid);
                }
                Err(e)
            }
        }
    }
}

fn validate_and_extract_ss2022_udp_inner(
    session: &Ss2022ServerUdpSession,
    packet_id: u64,
    inner: &[u8],
    time_fn: &Option<TimeFn>,
) -> io::Result<(Socksaddr, Vec<u8>)> {
    if inner.len() < 1 + 8 + 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 client udp inner too short",
        ));
    }
    if inner[0] != HEADER_TYPE_CLIENT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 bad client udp header type",
        ));
    }
    let epoch = u64::from_be_bytes(inner[1..9].try_into().unwrap());
    let now = unix_secs(time_fn);
    if now.abs_diff(epoch) > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 bad client udp timestamp",
        ));
    }
    let pad_len = usize::from(u16::from_be_bytes([inner[9], inner[10]]));
    if 11 + pad_len > inner.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 client udp padding overflow",
        ));
    }
    let mut slice = &inner[11 + pad_len..];
    let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
    {
        let mut win = session.window.lock();
        if !win.check(packet_id) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ss2022 packet id replay",
            ));
        }
        win.add(packet_id);
    }
    Ok((destination, slice.to_vec()))
}

// ============================================================================
// 2. Multi-User `ShadowsocksMultiService<U>` (SS2022 EIH + Traditional AEAD)
// ============================================================================

struct Ss2022EihUserEntry<U> {
    user: U,
    u_psk: Vec<u8>,
    u_cipher: AesBlockCipher,
}

struct AeadMultiUserEntry<U> {
    user: U,
    master_key: Vec<u8>,
}

enum MultiServiceInner<U> {
    Aead {
        kind: AeadKind,
        users: RwLock<Vec<AeadMultiUserEntry<U>>>,
        replay_filter: ReplayFilter,
        udp_nat: KeyedUdpNat<(usize, SocketAddr), U>,
    },
    Aead2022 {
        kind: AeadKind,
        i_psk: Vec<u8>,
        udp_block_cipher: AesBlockCipher,
        users_by_hash: RwLock<HashMap<[u8; AES_BLOCK_LEN], Arc<Ss2022EihUserEntry<U>>>>,
        time_fn: Option<TimeFn>,
        replay_filter: ReplayFilter,
        udp_sessions: Ss2022UdpSessionTable,
        udp_nat: KeyedUdpNat<u64, U>,
    },
}

/// Multi-user Shadowsocks inbound supporting both SS2022 EIH (`O(1)` identity lookup)
/// and Traditional AEAD multi-user trial decryption.
pub struct ShadowsocksMultiService<U: Clone + Eq + Hash + Send + Sync + 'static> {
    name: String,
    handler: Arc<dyn ShadowsocksHandler<U>>,
    inner: MultiServiceInner<U>,
}

impl<U: Clone + Eq + Hash + Send + Sync + 'static> ShadowsocksMultiService<U> {
    pub fn new(
        method: &str,
        opts: ServiceOptions,
        handler: Arc<dyn ShadowsocksHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        let normalized = normalize_method_name(method);
        if let Some(kind) = match normalized.as_str() {
            "aes-128-gcm" => Some(AeadKind::Aes128Gcm),
            "aes-192-gcm" => Some(AeadKind::Aes192Gcm),
            "aes-256-gcm" => Some(AeadKind::Aes256Gcm),
            "chacha20-ietf-poly1305" => Some(AeadKind::ChaCha20Poly1305),
            "xchacha20-ietf-poly1305" => Some(AeadKind::XChaCha20Poly1305),
            _ => None,
        } {
            let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));
            return Ok(Arc::new(Self {
                name: normalized,
                handler,
                inner: MultiServiceInner::Aead {
                    kind,
                    users: RwLock::new(Vec::new()),
                    replay_filter: ReplayFilter::new(Duration::from_secs(60)),
                    udp_nat,
                },
            }));
        }

        if let Some(kind) = match normalized.as_str() {
            "2022-blake3-aes-128-gcm" => Some(AeadKind::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(AeadKind::Aes256Gcm),
            _ => None,
        } {
            let klen = kind.key_salt_len();
            let raw_psk = if !opts.key.is_empty() {
                opts.key
            } else if !opts.password.is_empty() {
                BASE64_STD.decode(opts.password.trim()).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("decode iPSK: {e}"))
                })?
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing iPSK"));
            };
            let i_psk = ss2022_normalize_psk(&raw_psk, klen)?;
            let udp_block_cipher = AesBlockCipher::new(&i_psk)?;
            let udp_sessions = Ss2022UdpSessionTable::new(opts.udp_timeout);
            let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));
            return Ok(Arc::new(Self {
                name: normalized,
                handler,
                inner: MultiServiceInner::Aead2022 {
                    kind,
                    i_psk,
                    udp_block_cipher,
                    users_by_hash: RwLock::new(HashMap::new()),
                    time_fn: opts.time_fn,
                    replay_filter: ReplayFilter::new(Duration::from_secs(60)),
                    udp_sessions,
                    udp_nat,
                },
            }));
        }

        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported shadowsocks multi-user method: {method}"),
        ))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn update_users(&self, users: &[U], keys: &[Vec<u8>]) -> io::Result<()> {
        if users.len() != keys.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "users and keys length mismatch",
            ));
        }
        match &self.inner {
            MultiServiceInner::Aead { kind, users: slot, .. } => {
                let klen = kind.key_salt_len();
                let mut list = Vec::with_capacity(users.len());
                for (u, k) in users.iter().zip(keys.iter()) {
                    if k.len() != klen {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad user key"));
                    }
                    list.push(AeadMultiUserEntry {
                        user: u.clone(),
                        master_key: k.clone(),
                    });
                }
                *slot.write() = list;
                Ok(())
            }
            MultiServiceInner::Aead2022 {
                kind,
                users_by_hash,
                ..
            } => {
                let klen = kind.key_salt_len();
                let mut map = HashMap::with_capacity(users.len());
                for (u, raw) in users.iter().zip(keys.iter()) {
                    let u_psk = ss2022_normalize_psk(raw, klen)?;
                    let hash = ss2022_psk_hash16(&u_psk);
                    let u_cipher = AesBlockCipher::new(&u_psk)?;
                    map.insert(
                        hash,
                        Arc::new(Ss2022EihUserEntry {
                            user: u.clone(),
                            u_psk,
                            u_cipher,
                        }),
                    );
                }
                *users_by_hash.write() = map;
                Ok(())
            }
        }
    }

    pub fn update_users_with_passwords(&self, users: &[U], passwords: &[String]) -> io::Result<()> {
        if users.len() != passwords.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "users and passwords length mismatch",
            ));
        }
        match &self.inner {
            MultiServiceInner::Aead { kind, .. } => {
                let klen = kind.key_salt_len();
                let mut keys = Vec::with_capacity(passwords.len());
                for pw in passwords {
                    if pw.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "missing user password",
                        ));
                    }
                    keys.push(evp_bytes_to_key(pw.as_bytes(), klen));
                }
                self.update_users(users, &keys)
            }
            MultiServiceInner::Aead2022 { .. } => {
                let mut keys = Vec::with_capacity(passwords.len());
                for pw in passwords {
                    if pw.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "missing user psk",
                        ));
                    }
                    let raw = BASE64_STD.decode(pw.trim()).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("decode uPSK: {e}"))
                    })?;
                    keys.push(raw);
                }
                self.update_users(users, &keys)
            }
        }
    }

    pub async fn new_connection(
        &self,
        cancel: CancelToken,
        mut conn: BoxStream,
        source: Socksaddr,
    ) -> io::Result<()> {
        match &self.inner {
            MultiServiceInner::Aead {
                kind,
                users,
                replay_filter,
                ..
            } => {
                let salt_len = kind.key_salt_len();
                let mut hdr = vec![0u8; salt_len + LEN_CHUNK_WIRE_SIZE];
                conn.read_exact(&mut hdr).await?;
                let salt = &hdr[..salt_len];
                if !replay_filter.check(salt) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss aead salt replay",
                    ));
                }

                let matched = {
                    let guard = users.read();
                    if guard.is_empty() {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "no users"));
                    }
                    let mut found = None;
                    for entry in guard.iter() {
                        let subkey = hkdf_sha1_subkey(&entry.master_key, salt, salt_len)?;
                        let cipher = kind.build(&subkey)?;
                        let mut rdr = AeadStreamReader::new(cipher, TRADITIONAL_MAX_PAYLOAD);
                        if let Ok(len_plain) = rdr.decrypt_raw_chunk(&hdr[salt_len..]) {
                            let first_len =
                                usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));
                            if first_len <= TRADITIONAL_MAX_PAYLOAD {
                                found = Some((
                                    entry.user.clone(),
                                    entry.master_key.clone(),
                                    rdr,
                                    first_len,
                                ));
                                break;
                            }
                        }
                    }
                    found
                };

                let Some((user, master_key, mut reader, first_len)) = matched else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss multi-user auth failed",
                    ));
                };

                let first_plain = reader.read_exact_decrypted_chunk(&mut conn, first_len).await?;
                let mut slice = first_plain.as_slice();
                let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
                reader.push_initial_plaintext(slice);

                let stream: BoxStream = Box::new(AeadServerStream {
                    inner: conn,
                    kind: *kind,
                    master_key,
                    reader,
                    writer: None,
                });
                self.handler
                    .on_tcp_stream(cancel, stream, source, destination, Some(user))
                    .await
            }
            MultiServiceInner::Aead2022 {
                kind,
                i_psk,
                users_by_hash,
                time_fn,
                replay_filter,
                ..
            } => {
                let salt_len = kind.key_salt_len();
                let fixed_wire_len = 11 + AEAD_TAG_LEN;
                let mut hdr = vec![0u8; salt_len + AES_BLOCK_LEN + fixed_wire_len];
                conn.read_exact(&mut hdr).await?;
                let request_salt = hdr[..salt_len].to_vec();
                if !replay_filter.check(&request_salt) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss2022 salt not unique",
                    ));
                }

                let mut ei_header = [0u8; AES_BLOCK_LEN];
                ei_header.copy_from_slice(&hdr[salt_len..salt_len + AES_BLOCK_LEN]);
                let id_subkey = ss2022_identity_subkey(i_psk, &request_salt, salt_len);
                AesBlockCipher::new(&id_subkey)?.decrypt_block(&mut ei_header);

                let user_entry = users_by_hash.read().get(&ei_header).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "ss2022 unknown EIH user")
                })?;

                let (destination, reader) = finish_ss2022_server_handshake(
                    &mut conn,
                    *kind,
                    &user_entry.u_psk,
                    &request_salt,
                    &hdr[salt_len + AES_BLOCK_LEN..],
                    time_fn,
                )
                .await?;

                let stream: BoxStream = Box::new(Ss2022ServerStream {
                    inner: conn,
                    kind: *kind,
                    u_psk: user_entry.u_psk.clone(),
                    request_salt,
                    time_fn: time_fn.clone(),
                    reader,
                    writer: None,
                });
                self.handler
                    .on_tcp_stream(
                        cancel,
                        stream,
                        source,
                        destination,
                        Some(user_entry.user.clone()),
                    )
                    .await
            }
        }
    }

    pub async fn new_packet(
        &self,
        listener: ArcPacketConn,
        packet: PacketBuf,
        source: Socksaddr,
    ) -> io::Result<()> {
        let wire = packet.bytes();
        match &self.inner {
            MultiServiceInner::Aead {
                kind,
                users,
                udp_nat,
                ..
            } => {
                let Some(src_sa) = source.socket_addr() else {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid source"));
                };
                let salt_len = kind.key_salt_len();
                if wire.len() < salt_len + AEAD_TAG_LEN + 3 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short aead udp"));
                }
                let zero_nonce = [0u8; 24];
                let matched = {
                    let guard = users.read();
                    if guard.is_empty() {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "no users"));
                    }
                    let mut found = None;
                    for (idx, entry) in guard.iter().enumerate() {
                        let subkey = hkdf_sha1_subkey(&entry.master_key, &wire[..salt_len], salt_len)?;
                        let cipher = kind.build(&subkey)?;
                        let mut body = wire[salt_len..].to_vec();
                        if cipher
                            .open_in_place(&zero_nonce[..cipher.nonce_len()], &mut body)
                            .is_ok()
                        {
                            found = Some((
                                idx,
                                entry.user.clone(),
                                entry.master_key.clone(),
                                body,
                            ));
                            break;
                        }
                    }
                    found
                };

                let Some((user_idx, user, master_key, body)) = matched else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss multi-user udp auth failed",
                    ));
                };

                let mut slice = body.as_slice();
                let destination = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
                let writer = Arc::new(AeadUdpReplyWriter {
                    listener,
                    client_source: source.clone(),
                    kind: *kind,
                    master_key,
                });
                udp_nat
                    .feed_packet(
                        (user_idx, src_sa),
                        Some(user),
                        PacketBuf::from(slice.to_vec()),
                        source,
                        destination,
                        writer,
                    )
                    .await;
                Ok(())
            }
            MultiServiceInner::Aead2022 {
                kind,
                udp_block_cipher,
                users_by_hash,
                time_fn,
                udp_sessions,
                udp_nat,
                ..
            } => {
                if wire.len() < AES_BLOCK_LEN + PACKET_MINIMAL_HEADER_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 eih udp packet too short",
                    ));
                }
                let mut pkt_hdr = [0u8; AES_BLOCK_LEN];
                pkt_hdr.copy_from_slice(&wire[..AES_BLOCK_LEN]);
                udp_block_cipher.decrypt_block(&mut pkt_hdr);

                let mut ei_hdr = [0u8; AES_BLOCK_LEN];
                ei_hdr.copy_from_slice(&wire[AES_BLOCK_LEN..2 * AES_BLOCK_LEN]);
                udp_block_cipher.decrypt_block(&mut ei_hdr);
                for i in 0..AES_BLOCK_LEN {
                    ei_hdr[i] ^= pkt_hdr[i];
                }

                let user_entry = users_by_hash.read().get(&ei_hdr).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "ss2022 unknown EIH udp user")
                })?;

                let sid = u64::from_be_bytes(pkt_hdr[0..8].try_into().unwrap());
                let pid = u64::from_be_bytes(pkt_hdr[8..16].try_into().unwrap());

                let (session, loaded) = udp_sessions.get_or_try_insert(sid, || {
                    Ss2022ServerUdpSession::new(*kind, &user_entry.u_psk, sid, false)
                })?;

                if !session.window.lock().check(pid) {
                    if !loaded {
                        udp_sessions.remove(sid);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss2022 packet id replay",
                    ));
                }

                let mut body = wire[2 * AES_BLOCK_LEN..].to_vec();
                if let Err(e) = session
                    .rx_cipher
                    .as_ref()
                    .unwrap()
                    .open_in_place(&pkt_hdr[4..16], &mut body)
                {
                    if !loaded {
                        udp_sessions.remove(sid);
                    }
                    return Err(e);
                }

                let (destination, payload_vec) =
                    match validate_and_extract_ss2022_udp_inner(&session, pid, &body, time_fn) {
                        Ok(res) => res,
                        Err(e) => {
                            if !loaded {
                                udp_sessions.remove(sid);
                            }
                            return Err(e);
                        }
                    };

                let writer = Arc::new(Ss2022UdpReplyWriter {
                    listener,
                    client_source: source.clone(),
                    session,
                    udp_chacha: None,
                    udp_block_cipher: Some(user_entry.u_cipher.clone()),
                    time_fn: time_fn.clone(),
                });
                udp_nat
                    .feed_packet(
                        sid,
                        Some(user_entry.user.clone()),
                        PacketBuf::from(payload_vec),
                        source,
                        destination,
                        writer,
                    )
                    .await;
                Ok(())
            }
        }
    }
}

// ============================================================================
// 3. SS2022 EIH Zero-Decrypt `ShadowsocksRelayService<U>`
// ============================================================================

struct RelayUserEntry<U> {
    user: U,
    destination: Socksaddr,
    u_cipher: AesBlockCipher,
}

/// Shadowsocks 2022 Extensible Identity Header (EIH) zero-decrypt relay server (`relay.go` parity).
pub struct ShadowsocksRelayService<U: Clone + Eq + Hash + Send + Sync + 'static> {
    name: String,
    kind: AeadKind,
    i_psk: Vec<u8>,
    udp_block_cipher: AesBlockCipher,
    users_by_hash: RwLock<HashMap<[u8; AES_BLOCK_LEN], Arc<RelayUserEntry<U>>>>,
    replay_filter: ReplayFilter,
    udp_nat: KeyedUdpNat<u64, U>,
    handler: Arc<dyn ShadowsocksHandler<U>>,
}

impl<U: Clone + Eq + Hash + Send + Sync + 'static> ShadowsocksRelayService<U> {
    pub fn new(
        method: &str,
        opts: ServiceOptions,
        handler: Arc<dyn ShadowsocksHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        let normalized = normalize_method_name(method);
        let kind = match normalized.as_str() {
            "2022-blake3-aes-128-gcm" => AeadKind::Aes128Gcm,
            "2022-blake3-aes-256-gcm" => AeadKind::Aes256Gcm,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported shadowsocks relay method: {method}"),
                ));
            }
        };
        let klen = kind.key_salt_len();
        let raw_psk = if !opts.key.is_empty() {
            opts.key
        } else if !opts.password.is_empty() {
            BASE64_STD.decode(opts.password.trim()).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("decode relay iPSK: {e}"))
            })?
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing relay iPSK"));
        };
        let i_psk = ss2022_normalize_psk(&raw_psk, klen)?;
        let udp_block_cipher = AesBlockCipher::new(&i_psk)?;
        let udp_nat = KeyedUdpNat::new(opts.parent_cancel, opts.udp_timeout, Arc::clone(&handler));

        Ok(Arc::new(Self {
            name: normalized,
            kind,
            i_psk,
            udp_block_cipher,
            users_by_hash: RwLock::new(HashMap::new()),
            replay_filter: ReplayFilter::new(Duration::from_secs(60)),
            udp_nat,
            handler,
        }))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn update_users(
        &self,
        users: &[U],
        keys: &[Vec<u8>],
        destinations: &[Socksaddr],
    ) -> io::Result<()> {
        if users.len() != keys.len() || users.len() != destinations.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay users/keys/destinations length mismatch",
            ));
        }
        let klen = self.kind.key_salt_len();
        let mut map = HashMap::with_capacity(users.len());
        for ((u, raw), dst) in users.iter().zip(keys.iter()).zip(destinations.iter()) {
            let u_psk = ss2022_normalize_psk(raw, klen)?;
            let hash = ss2022_psk_hash16(&u_psk);
            let u_cipher = AesBlockCipher::new(&u_psk)?;
            map.insert(
                hash,
                Arc::new(RelayUserEntry {
                    user: u.clone(),
                    destination: dst.clone(),
                    u_cipher,
                }),
            );
        }
        *self.users_by_hash.write() = map;
        Ok(())
    }

    pub fn update_users_with_passwords(
        &self,
        users: &[U],
        passwords: &[String],
        destinations: &[Socksaddr],
    ) -> io::Result<()> {
        let mut keys = Vec::with_capacity(passwords.len());
        for pw in passwords {
            if pw.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing relay user psk",
                ));
            }
            let raw = BASE64_STD.decode(pw.trim()).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("decode relay uPSK: {e}"))
            })?;
            keys.push(raw);
        }
        self.update_users(users, &keys, destinations)
    }

    pub async fn new_connection(
        &self,
        cancel: CancelToken,
        mut conn: BoxStream,
        source: Socksaddr,
    ) -> io::Result<()> {
        let salt_len = self.kind.key_salt_len();
        let mut prefix = vec![0u8; salt_len + AES_BLOCK_LEN];
        conn.read_exact(&mut prefix).await?;
        let request_salt = &prefix[..salt_len];
        if !self.replay_filter.check(request_salt) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ss2022 relay salt not unique",
            ));
        }

        let mut ei_header = [0u8; AES_BLOCK_LEN];
        ei_header.copy_from_slice(&prefix[salt_len..]);
        let id_subkey = ss2022_identity_subkey(&self.i_psk, request_salt, salt_len);
        AesBlockCipher::new(&id_subkey)?.decrypt_block(&mut ei_header);

        let entry = self
            .users_by_hash
            .read()
            .get(&ei_header)
            .cloned()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "ss2022 unknown relay EIH user")
            })?;

        // Strip the 16-byte `ei_header` and forward `[request_salt, rest_of_conn...]` untouched!
        let relayed_stream: BoxStream =
            Box::new(CachedStream::new(conn, PacketBuf::from(request_salt.to_vec())));
        self.handler
            .on_tcp_stream(
                cancel,
                relayed_stream,
                source,
                entry.destination.clone(),
                Some(entry.user.clone()),
            )
            .await
    }

    pub async fn new_packet(
        &self,
        listener: ArcPacketConn,
        packet: PacketBuf,
        source: Socksaddr,
    ) -> io::Result<()> {
        let wire = packet.bytes();
        if wire.len() < 2 * AES_BLOCK_LEN + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 relay udp packet too short",
            ));
        }
        let mut pkt_hdr = [0u8; AES_BLOCK_LEN];
        pkt_hdr.copy_from_slice(&wire[..AES_BLOCK_LEN]);
        self.udp_block_cipher.decrypt_block(&mut pkt_hdr);
        let session_id = u64::from_be_bytes(pkt_hdr[0..8].try_into().unwrap());

        let mut ei_hdr = [0u8; AES_BLOCK_LEN];
        ei_hdr.copy_from_slice(&wire[AES_BLOCK_LEN..2 * AES_BLOCK_LEN]);
        self.udp_block_cipher.decrypt_block(&mut ei_hdr);
        for i in 0..AES_BLOCK_LEN {
            ei_hdr[i] ^= pkt_hdr[i];
        }

        let entry = self
            .users_by_hash
            .read()
            .get(&ei_hdr)
            .cloned()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "ss2022 unknown relay EIH udp user",
                )
            })?;

        // Re-encrypt `pkt_hdr` under downstream `u_cipher` and strip the 16-byte `ei_hdr`!
        entry.u_cipher.encrypt_block(&mut pkt_hdr);
        let mut forwarded = Vec::with_capacity(AES_BLOCK_LEN + wire.len() - 2 * AES_BLOCK_LEN);
        forwarded.extend_from_slice(&pkt_hdr);
        forwarded.extend_from_slice(&wire[2 * AES_BLOCK_LEN..]);

        let writer = Arc::new(RelayDirectBackWriter {
            listener,
            client_source: source.clone(),
        });
        self.udp_nat
            .feed_packet(
                session_id,
                Some(entry.user.clone()),
                PacketBuf::from(forwarded),
                source,
                entry.destination.clone(),
                writer,
            )
            .await;
        Ok(())
    }
}
