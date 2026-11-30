use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use sing::metadata::{MAX_SOCKSADDR_LENGTH, SOCKSADDR_SERIALIZER};
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, PacketBuf, Socksaddr};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::aead_stream::{
    AeadStreamReader, AeadStreamWriter, SS2022_MAX_PAYLOAD, TRADITIONAL_MAX_PAYLOAD,
};
use crate::crypto::{
    AEAD_TAG_LEN, AES_BLOCK_LEN, AeadKind, AesBlockCipher, DynAead, DynStreamCipher, SlidingWindow,
    StreamKind, evp_bytes_to_key, hkdf_sha1_subkey, normalize_method_name, ss2022_identity_subkey,
    ss2022_normalize_psk, ss2022_psk_hash16, ss2022_session_subkey,
};

pub const HEADER_TYPE_CLIENT: u8 = 0;
pub const HEADER_TYPE_SERVER: u8 = 1;
pub const MAX_PADDING_LENGTH: usize = 900;
pub const PACKET_NONCE_SIZE: usize = 24;
pub const PACKET_MINIMAL_HEADER_SIZE: usize = 30;
pub const SS2022_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub type TimeFn = Arc<dyn Fn() -> SystemTime + Send + Sync>;

#[inline]
pub fn unix_secs(time_fn: &Option<TimeFn>) -> u64 {
    let now = time_fn
        .as_ref()
        .map_or_else(SystemTime::now, |f| f());
    now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[derive(Default)]
pub struct MethodOptions {
    pub password: String,
    pub key: Vec<u8>,
    pub time_fn: Option<TimeFn>,
}

enum MethodInner {
    None,
    Aead {
        kind: AeadKind,
        master_key: Vec<u8>,
    },
    Aead2022 {
        kind: AeadKind,
        psk_list: Vec<Vec<u8>>,
        psk_hashes: Vec<[u8; AES_BLOCK_LEN]>,
        udp_chacha: Option<Arc<DynAead>>,
        udp_block_enc: Option<AesBlockCipher>,
        udp_block_dec: Option<AesBlockCipher>,
        time_fn: Option<TimeFn>,
    },
    Stream {
        kind: StreamKind,
        master_key: Vec<u8>,
    },
}

/// Unified Shadowsocks client method (`sing-shadowsocks2` replacement + Hiddify fixes).
pub struct ShadowsocksMethod {
    name: String,
    inner: MethodInner,
}

impl ShadowsocksMethod {
    pub fn new(method: &str, opts: MethodOptions) -> io::Result<Arc<Self>> {
        let normalized = normalize_method_name(method);
        if normalized == "none" {
            return Ok(Arc::new(Self {
                name: normalized,
                inner: MethodInner::None,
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
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing password",
                ));
            };
            return Ok(Arc::new(Self {
                name: normalized,
                inner: MethodInner::Aead { kind, master_key },
            }));
        }

        if let Some(kind) = match normalized.as_str() {
            "2022-blake3-aes-128-gcm" => Some(AeadKind::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(AeadKind::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(AeadKind::ChaCha20Poly1305),
            _ => None,
        } {
            let klen = kind.key_salt_len();
            let mut psk_list = Vec::new();
            if !opts.key.is_empty() {
                psk_list.push(ss2022_normalize_psk(&opts.key, klen)?);
            } else {
                if opts.password.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing psk"));
                }
                for part in opts.password.split(':') {
                    let raw = BASE64_STD.decode(part.trim()).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("decode psk: {e}"))
                    })?;
                    psk_list.push(ss2022_normalize_psk(&raw, klen)?);
                }
            }
            if psk_list.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing psk"));
            }
            if kind == AeadKind::ChaCha20Poly1305 && psk_list.len() > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "2022-blake3-chacha20-poly1305 does not support EIH multi-PSK",
                ));
            }
            let mut psk_hashes = Vec::new();
            for psk in psk_list.iter().skip(1) {
                psk_hashes.push(ss2022_psk_hash16(psk));
            }
            let (udp_chacha, udp_block_enc, udp_block_dec) =
                if kind == AeadKind::ChaCha20Poly1305 {
                    let xc = AeadKind::XChaCha20Poly1305.build(&psk_list[0])?;
                    (Some(Arc::new(xc)), None, None)
                } else {
                    let enc = AesBlockCipher::new(&psk_list[0])?;
                    let dec = AesBlockCipher::new(psk_list.last().unwrap())?;
                    (None, Some(enc), Some(dec))
                };

            return Ok(Arc::new(Self {
                name: normalized,
                inner: MethodInner::Aead2022 {
                    kind,
                    psk_list,
                    psk_hashes,
                    udp_chacha,
                    udp_block_enc,
                    udp_block_dec,
                    time_fn: opts.time_fn,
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
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing password",
                ));
            };
            return Ok(Arc::new(Self {
                name: normalized,
                inner: MethodInner::Stream { kind, master_key },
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

    pub fn is_ss2022(&self) -> bool {
        matches!(self.inner, MethodInner::Aead2022 { .. })
    }

    /// Opens an outbound Shadowsocks stream, automatically applying Hiddify's `h_outbound_2022.go`
    /// eager header write for SS2022 so concurrent readers never race on `request_salt`!
    pub async fn dial_stream(
        self: &Arc<Self>,
        cancel: &CancelToken,
        mut conn: BoxStream,
        destination: Socksaddr,
    ) -> io::Result<BoxStream> {
        match &self.inner {
            MethodInner::None => Ok(Box::new(NoneClientStream {
                inner: conn,
                destination,
                header_pending: true,
                tx_buf: Vec::new(),
                tx_pos: 0,
            })),
            MethodInner::Aead { kind, master_key } => Ok(Box::new(AeadClientStream {
                inner: conn,
                kind: *kind,
                master_key: master_key.clone(),
                destination,
                writer: None,
                rx_salt: vec![0u8; kind.key_salt_len()],
                rx_salt_filled: 0,
                reader: None,
            })),
            MethodInner::Aead2022 {
                kind,
                psk_list,
                psk_hashes,
                time_fn,
                ..
            } => {
                // Eagerly send the SS2022 request header (with random padding) before returning
                // (`h_outbound_2022.go` fix: guarantees `request_salt` is fixed before any reader polls!).
                let (wire, req_salt, writer) = build_ss2022_client_request(
                    *kind,
                    psk_list,
                    psk_hashes,
                    &destination,
                    &[],
                    unix_secs(time_fn),
                )?;
                let write_fut = async {
                    conn.write_all(&wire).await?;
                    conn.flush().await
                };
                let write_res = tokio::select! {
                    _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "ss2022 handshake cancelled")),
                    res = tokio::time::timeout(SS2022_HANDSHAKE_TIMEOUT, write_fut) => match res {
                        Ok(r) => r,
                        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "ss2022 handshake timeout")),
                    }
                };
                if let Err(e) = write_res {
                    let _ = conn.shutdown().await;
                    return Err(e);
                }

                Ok(Box::new(Ss2022ClientStream {
                    inner: conn,
                    kind: *kind,
                    u_psk: psk_list.last().unwrap().clone(),
                    destination,
                    request_salt: req_salt,
                    time_fn: time_fn.clone(),
                    writer,
                    rx_phase: Ss2022RxPhase::NeedSalt {
                        buf: vec![0u8; kind.key_salt_len()],
                        filled: 0,
                    },
                    reader: None,
                }))
            }
            MethodInner::Stream { kind, master_key } => Ok(Box::new(StreamCipherClientConn {
                inner: conn,
                kind: *kind,
                master_key: master_key.clone(),
                destination,
                enc: None,
                tx_buf: Vec::new(),
                tx_pos: 0,
                rx_iv: vec![0u8; kind.iv_len()],
                rx_iv_filled: 0,
                dec: None,
            })),
        }
    }

    /// Wraps an underlying datagram `ArcPacketConn` into a full-65535-MTU Shadowsocks UDP `ArcPacketConn`
    /// (preserving Hiddify's `wholepacket` QUIC-over-Shadowsocks fix).
    pub fn wrap_packet_conn(
        self: &Arc<Self>,
        inner: ArcPacketConn,
        server_addr: Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        match &self.inner {
            MethodInner::None => Ok(Arc::new(NoneClientPacketConn { inner, server_addr })),
            MethodInner::Aead { kind, master_key } => Ok(Arc::new(AeadClientPacketConn {
                inner,
                server_addr,
                kind: *kind,
                master_key: master_key.clone(),
            })),
            MethodInner::Aead2022 {
                kind,
                psk_list,
                psk_hashes,
                udp_chacha,
                udp_block_enc,
                udp_block_dec,
                time_fn,
            } => {
                let mut sid_bytes = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut sid_bytes);
                let client_session_id = u64::from_be_bytes(sid_bytes);
                let tx_session_cipher = if udp_chacha.is_none() {
                    let sub = ss2022_session_subkey(
                        psk_list.last().unwrap(),
                        &sid_bytes,
                        kind.key_salt_len(),
                    );
                    Some(kind.build(&sub)?)
                } else {
                    None
                };

                Ok(Arc::new(Ss2022ClientPacketConn {
                    inner,
                    server_addr,
                    kind: *kind,
                    psk_list: psk_list.clone(),
                    psk_hashes: psk_hashes.clone(),
                    udp_chacha: udp_chacha.clone(),
                    udp_block_enc: udp_block_enc.clone(),
                    udp_block_dec: udp_block_dec.clone(),
                    time_fn: time_fn.clone(),
                    client_session_id,
                    next_packet_id: AtomicU64::new(0),
                    tx_session_cipher,
                    rx_state: Mutex::new(Ss2022ClientUdpRxState::default()),
                }))
            }
            MethodInner::Stream { kind, master_key } => Ok(Arc::new(StreamClientPacketConn {
                inner,
                server_addr,
                kind: *kind,
                master_key: master_key.clone(),
            })),
        }
    }
}

fn build_ss2022_client_request(
    kind: AeadKind,
    psk_list: &[Vec<u8>],
    psk_hashes: &[[u8; AES_BLOCK_LEN]],
    destination: &Socksaddr,
    initial_payload: &[u8],
    epoch_secs: u64,
) -> io::Result<(Vec<u8>, Vec<u8>, AeadStreamWriter)> {
    let salt_len = kind.key_salt_len();
    let mut salt = vec![0u8; salt_len];
    rand::thread_rng().fill_bytes(&mut salt);

    let session_key = ss2022_session_subkey(psk_list.last().unwrap(), &salt, salt_len);
    let write_cipher = kind.build(&session_key)?;
    let mut writer = AeadStreamWriter::new(write_cipher, SS2022_MAX_PAYLOAD);

    let mut wire = Vec::with_capacity(salt_len + psk_hashes.len() * 16 + 128 + initial_payload.len());
    wire.extend_from_slice(&salt);

    if psk_list.len() > 1 {
        for (i, psk) in psk_list.iter().take(psk_list.len() - 1).enumerate() {
            let id_subkey = ss2022_identity_subkey(psk, &salt, salt_len);
            let block_cipher = AesBlockCipher::new(&id_subkey)?;
            let mut block = psk_hashes[i];
            block_cipher.encrypt_block(&mut block);
            wire.extend_from_slice(&block);
        }
    }

    let padding_len = if initial_payload.len() < MAX_PADDING_LENGTH {
        rand::thread_rng().gen_range(1..=MAX_PADDING_LENGTH)
    } else {
        0
    };

    let mut addr_bytes = Vec::with_capacity(MAX_SOCKSADDR_LENGTH);
    SOCKSADDR_SERIALIZER.write_addr_port(&mut addr_bytes, destination)?;

    let max_inline = SS2022_MAX_PAYLOAD.saturating_sub(addr_bytes.len() + 2 + padding_len);
    let inline_len = initial_payload.len().min(max_inline);
    let var_header_len = addr_bytes.len() + 2 + padding_len + inline_len;

    let mut fixed_plain = [0u8; 11];
    fixed_plain[0] = HEADER_TYPE_CLIENT;
    fixed_plain[1..9].copy_from_slice(&epoch_secs.to_be_bytes());
    fixed_plain[9..11].copy_from_slice(&(var_header_len as u16).to_be_bytes());
    writer.append_raw_chunk(&mut wire, &fixed_plain)?;

    let mut var_plain = Vec::with_capacity(var_header_len);
    var_plain.extend_from_slice(&addr_bytes);
    var_plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
    var_plain.resize(var_plain.len() + padding_len, 0);
    if inline_len > 0 {
        var_plain.extend_from_slice(&initial_payload[..inline_len]);
    }
    writer.append_raw_chunk(&mut wire, &var_plain)?;

    if inline_len < initial_payload.len() {
        for rem in initial_payload[inline_len..].chunks(SS2022_MAX_PAYLOAD) {
            writer.append_framed_chunk(&mut wire, rem)?;
        }
    }

    Ok((wire, salt, writer))
}

// ============================================================================
// 1. None Stream & PacketConn
// ============================================================================

struct NoneClientStream {
    inner: BoxStream,
    destination: Socksaddr,
    header_pending: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl AsyncRead for NoneClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for NoneClientStream {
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

        if this.header_pending {
            let mut wire = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + data.len());
            SOCKSADDR_SERIALIZER.write_addr_port(&mut wire, &this.destination)?;
            wire.extend_from_slice(data);
            this.header_pending = false;
            match Pin::new(&mut this.inner).poll_write(cx, &wire) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")));
                }
                Poll::Ready(Ok(n)) if n >= wire.len() => return Poll::Ready(Ok(data.len())),
                Poll::Ready(Ok(n)) => {
                    this.tx_buf = wire;
                    this.tx_pos = n;
                    return Poll::Ready(Ok(data.len()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    this.tx_buf = wire;
                    this.tx_pos = 0;
                    return Poll::Ready(Ok(data.len()));
                }
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.header_pending {
            SOCKSADDR_SERIALIZER.write_addr_port(&mut this.tx_buf, &this.destination)?;
            this.header_pending = false;
        }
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

impl AsyncStream for NoneClientStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn need_handshake_for_write(&self) -> bool {
        self.header_pending
    }
}

struct NoneClientPacketConn {
    inner: ArcPacketConn,
    server_addr: Socksaddr,
}

#[async_trait]
impl AsyncPacketConn for NoneClientPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut raw = PacketBuf::with_size(65535);
        let _ = self.inner.read_packet(&mut raw).await?;
        let mut slice = raw.bytes();
        let addr = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
        if buf.free_len() < slice.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
        }
        buf.extend(slice.len()).copy_from_slice(slice);
        Ok(addr)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let mut out = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + packet.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut out, destination)?;
        out.extend_from_slice(packet.bytes());
        self.inner
            .write_packet(PacketBuf::from(out), &self.server_addr)
            .await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn front_headroom(&self) -> usize {
        MAX_SOCKSADDR_LENGTH
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

// ============================================================================
// 2. Traditional AEAD Stream & PacketConn
// ============================================================================

struct AeadClientStream {
    inner: BoxStream,
    kind: AeadKind,
    master_key: Vec<u8>,
    destination: Socksaddr,
    writer: Option<AeadStreamWriter>,
    rx_salt: Vec<u8>,
    rx_salt_filled: usize,
    reader: Option<AeadStreamReader>,
}

impl AeadClientStream {
    fn ensure_writer_initialized(&mut self, first_payload: &[u8]) -> io::Result<usize> {
        let salt_len = self.kind.key_salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = hkdf_sha1_subkey(&self.master_key, &salt, salt_len)?;
        let cipher = self.kind.build(&subkey)?;
        let mut writer = AeadStreamWriter::new(cipher, TRADITIONAL_MAX_PAYLOAD);

        let mut plain = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + first_payload.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut plain, &self.destination)?;
        let max_inline = TRADITIONAL_MAX_PAYLOAD.saturating_sub(plain.len());
        let inline_len = first_payload.len().min(max_inline);
        plain.extend_from_slice(&first_payload[..inline_len]);

        let mut wire = Vec::with_capacity(salt_len + 2 + plain.len() + AEAD_TAG_LEN * 2);
        wire.extend_from_slice(&salt);
        writer.append_framed_chunk(&mut wire, &plain)?;
        writer.queue_wire_bytes(wire);
        self.writer = Some(writer);
        Ok(inline_len)
    }
}

impl AsyncRead for AeadClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.reader.is_none() {
            while this.rx_salt_filled < this.rx_salt.len() {
                let mut sub = ReadBuf::new(&mut this.rx_salt[this.rx_salt_filled..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "ss aead EOF reading response salt",
                            )));
                        }
                        this.rx_salt_filled += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let subkey =
                hkdf_sha1_subkey(&this.master_key, &this.rx_salt, this.kind.key_salt_len())?;
            let cipher = this.kind.build(&subkey)?;
            this.reader = Some(AeadStreamReader::new(cipher, TRADITIONAL_MAX_PAYLOAD));
        }
        this.reader
            .as_mut()
            .unwrap()
            .poll_read_from(cx, &mut this.inner, buf)
    }
}

impl AsyncWrite for AeadClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.writer.is_none() {
            let taken = this.ensure_writer_initialized(data)?;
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
        if this.writer.is_none() {
            this.ensure_writer_initialized(&[])?;
        }
        match this
            .writer
            .as_mut()
            .unwrap()
            .poll_flush_to(cx, &mut this.inner)
        {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for AeadClientStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn need_handshake_for_write(&self) -> bool {
        self.writer.is_none()
    }
}

struct AeadClientPacketConn {
    inner: ArcPacketConn,
    server_addr: Socksaddr,
    kind: AeadKind,
    master_key: Vec<u8>,
}

#[async_trait]
impl AsyncPacketConn for AeadClientPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        // Full 65535-byte receive buffer (`wholepacket` fix for QUIC over Shadowsocks!).
        let mut raw = PacketBuf::with_size(65535);
        let _ = self.inner.read_packet(&mut raw).await?;
        let wire = raw.bytes();
        let salt_len = self.kind.key_salt_len();
        if wire.len() < salt_len + AEAD_TAG_LEN + 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss aead UDP packet too short",
            ));
        }
        let subkey = hkdf_sha1_subkey(&self.master_key, &wire[..salt_len], salt_len)?;
        let cipher = self.kind.build(&subkey)?;
        let zero_nonce = [0u8; 24];
        let mut body = wire[salt_len..].to_vec();
        cipher.open_in_place(&zero_nonce[..cipher.nonce_len()], &mut body)?;
        let mut slice = body.as_slice();
        let addr = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
        if buf.free_len() < slice.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
        }
        buf.extend(slice.len()).copy_from_slice(slice);
        Ok(addr)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let salt_len = self.kind.key_salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = hkdf_sha1_subkey(&self.master_key, &salt, salt_len)?;
        let cipher = self.kind.build(&subkey)?;

        let mut plain = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + packet.len() + AEAD_TAG_LEN);
        SOCKSADDR_SERIALIZER.write_addr_port(&mut plain, destination)?;
        plain.extend_from_slice(packet.bytes());
        let zero_nonce = [0u8; 24];
        cipher.seal_in_place(&zero_nonce[..cipher.nonce_len()], &mut plain)?;

        let mut out = Vec::with_capacity(salt_len + plain.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&plain);
        self.inner
            .write_packet(PacketBuf::from(out), &self.server_addr)
            .await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn front_headroom(&self) -> usize {
        self.kind.key_salt_len() + MAX_SOCKSADDR_LENGTH
    }

    fn rear_headroom(&self) -> usize {
        AEAD_TAG_LEN
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

// ============================================================================
// 3. Shadowsocks 2022 Stream & PacketConn
// ============================================================================

enum Ss2022RxPhase {
    NeedSalt { buf: Vec<u8>, filled: usize },
    NeedFixedChunk { buf: Vec<u8>, filled: usize },
    NeedVarChunk { buf: Vec<u8>, filled: usize },
    Ready,
}

struct Ss2022ClientStream {
    inner: BoxStream,
    kind: AeadKind,
    u_psk: Vec<u8>,
    destination: Socksaddr,
    request_salt: Vec<u8>,
    time_fn: Option<TimeFn>,
    writer: AeadStreamWriter,
    rx_phase: Ss2022RxPhase,
    reader: Option<AeadStreamReader>,
}

impl AsyncRead for Ss2022ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.rx_phase {
                Ss2022RxPhase::NeedSalt { buf, filled } => {
                    while *filled < buf.len() {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "ss2022 EOF reading response salt",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let salt_len = this.kind.key_salt_len();
                    let subkey = ss2022_session_subkey(&this.u_psk, buf, salt_len);
                    let cipher = this.kind.build(&subkey)?;
                    this.reader = Some(AeadStreamReader::new(cipher, SS2022_MAX_PAYLOAD));
                    let fixed_wire_len = 1 + 8 + salt_len + 2 + AEAD_TAG_LEN;
                    this.rx_phase = Ss2022RxPhase::NeedFixedChunk {
                        buf: vec![0u8; fixed_wire_len],
                        filled: 0,
                    };
                }
                Ss2022RxPhase::NeedFixedChunk { buf, filled } => {
                    while *filled < buf.len() {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "ss2022 EOF reading response fixed chunk",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let plain = this.reader.as_mut().unwrap().decrypt_raw_chunk(buf)?;
                    if plain[0] != HEADER_TYPE_SERVER {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("ss2022 bad response header type: {}", plain[0]),
                        )));
                    }
                    let epoch = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                    let now = unix_secs(&this.time_fn);
                    if now.abs_diff(epoch) > 30 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022 bad server timestamp",
                        )));
                    }
                    let salt_len = this.kind.key_salt_len();
                    if plain[9..9 + salt_len] != this.request_salt[..] {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022 bad request salt",
                        )));
                    }
                    let var_len = usize::from(u16::from_be_bytes([
                        plain[9 + salt_len],
                        plain[9 + salt_len + 1],
                    ]));
                    this.rx_phase = Ss2022RxPhase::NeedVarChunk {
                        buf: vec![0u8; var_len + AEAD_TAG_LEN],
                        filled: 0,
                    };
                }
                Ss2022RxPhase::NeedVarChunk { buf, filled } => {
                    while *filled < buf.len() {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "ss2022 EOF reading response initial payload",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let rdr = this.reader.as_mut().unwrap();
                    let initial_plain = rdr.decrypt_raw_chunk(buf)?;
                    rdr.push_initial_plaintext(&initial_plain);
                    this.rx_phase = Ss2022RxPhase::Ready;
                }
                Ss2022RxPhase::Ready => {
                    return this
                        .reader
                        .as_mut()
                        .unwrap()
                        .poll_read_from(cx, &mut this.inner, out);
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.writer.poll_write_to(cx, &mut this.inner, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.writer.poll_flush_to(cx, &mut this.inner) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for Ss2022ClientStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
}

#[derive(Default)]
struct Ss2022ClientUdpRxState {
    remote_session_id: u64,
    remote_cipher: Option<Arc<DynAead>>,
    window: SlidingWindow,
    last_remote_session_id: u64,
    last_remote_cipher: Option<Arc<DynAead>>,
    last_window: SlidingWindow,
    last_remote_seen: u64,
}

struct Ss2022ClientPacketConn {
    inner: ArcPacketConn,
    server_addr: Socksaddr,
    kind: AeadKind,
    psk_list: Vec<Vec<u8>>,
    psk_hashes: Vec<[u8; AES_BLOCK_LEN]>,
    udp_chacha: Option<Arc<DynAead>>,
    udp_block_enc: Option<AesBlockCipher>,
    udp_block_dec: Option<AesBlockCipher>,
    time_fn: Option<TimeFn>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    tx_session_cipher: Option<DynAead>,
    rx_state: Mutex<Ss2022ClientUdpRxState>,
}

#[async_trait]
impl AsyncPacketConn for Ss2022ClientPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut raw = PacketBuf::with_size(65535);
        let _ = self.inner.read_packet(&mut raw).await?;
        let wire = raw.bytes();

        let (session_id, packet_id, plain_body, new_remote_cipher) =
            if let Some(chacha) = &self.udp_chacha {
                if wire.len() < PACKET_NONCE_SIZE + PACKET_MINIMAL_HEADER_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 packet too short",
                    ));
                }
                let nonce = &wire[..PACKET_NONCE_SIZE];
                let mut body = wire[PACKET_NONCE_SIZE..].to_vec();
                chacha.open_in_place(nonce, &mut body)?;
                if body.len() < 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 body too short",
                    ));
                }
                let sid = u64::from_be_bytes(body[0..8].try_into().unwrap());
                let pid = u64::from_be_bytes(body[8..16].try_into().unwrap());
                (sid, pid, body[16..].to_vec(), None)
            } else {
                if wire.len() < PACKET_MINIMAL_HEADER_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 packet too short",
                    ));
                }
                let mut pkt_hdr = [0u8; AES_BLOCK_LEN];
                pkt_hdr.copy_from_slice(&wire[..AES_BLOCK_LEN]);
                self.udp_block_dec.as_ref().unwrap().decrypt_block(&mut pkt_hdr);

                let sid = u64::from_be_bytes(pkt_hdr[0..8].try_into().unwrap());
                let pid = u64::from_be_bytes(pkt_hdr[8..16].try_into().unwrap());

                let cached_cipher = {
                    let st = self.rx_state.lock();
                    if sid == st.remote_session_id {
                        if !st.window.check(pid) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ss2022 packet id replay",
                            ));
                        }
                        st.remote_cipher.clone()
                    } else if sid != 0 && sid == st.last_remote_session_id {
                        if !st.last_window.check(pid) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ss2022 packet id replay",
                            ));
                        }
                        st.last_remote_cipher.clone()
                    } else {
                        None
                    }
                };

                let remote_cipher = match cached_cipher {
                    Some(c) => c,
                    None => {
                        let subkey = ss2022_session_subkey(
                            self.psk_list.last().unwrap(),
                            &pkt_hdr[0..8],
                            self.kind.key_salt_len(),
                        );
                        Arc::new(self.kind.build(&subkey)?)
                    }
                };

                let mut body = wire[AES_BLOCK_LEN..].to_vec();
                remote_cipher.open_in_place(&pkt_hdr[4..16], &mut body)?;
                (sid, pid, body, Some(remote_cipher))
            };

        if plain_body.len() < 1 + 8 + 8 + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 inner header too short",
            ));
        }
        if plain_body[0] != HEADER_TYPE_SERVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 bad UDP header type",
            ));
        }
        let epoch = u64::from_be_bytes(plain_body[1..9].try_into().unwrap());
        let now = unix_secs(&self.time_fn);
        if now.abs_diff(epoch) > 30 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 bad UDP timestamp",
            ));
        }
        let echoed_client_sid = u64::from_be_bytes(plain_body[9..17].try_into().unwrap());
        if echoed_client_sid != self.client_session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 bad client session id",
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([plain_body[17], plain_body[18]]));
        if 19 + pad_len > plain_body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 UDP padding overflow",
            ));
        }

        {
            let mut st = self.rx_state.lock();
            if session_id == st.remote_session_id && st.remote_session_id != 0 {
                if !st.window.check(packet_id) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 packet id replay",
                    ));
                }
                st.window.add(packet_id);
            } else if session_id != 0 && session_id == st.last_remote_session_id {
                if !st.last_window.check(packet_id) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 packet id replay",
                    ));
                }
                st.last_window.add(packet_id);
                st.last_remote_seen = now;
            } else {
                if st.remote_session_id != 0 {
                    if now.saturating_sub(st.last_remote_seen) < 60 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022 too many server sessions",
                        ));
                    }
                    st.last_remote_session_id = st.remote_session_id;
                    st.last_remote_cipher = st.remote_cipher.take();
                    st.last_window = st.window;
                    st.last_remote_seen = now;
                    st.window = SlidingWindow::default();
                }
                st.remote_session_id = session_id;
                st.remote_cipher = new_remote_cipher;
                st.window.add(packet_id);
            }
        }

        let mut rest = &plain_body[19 + pad_len..];
        let addr = SOCKSADDR_SERIALIZER.read_addr_port(&mut rest)?;
        if buf.free_len() < rest.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
        }
        buf.extend(rest.len()).copy_from_slice(rest);
        Ok(addr)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let payload = packet.bytes();
        let pad_len = if destination.port == 53 && payload.len() < MAX_PADDING_LENGTH {
            rand::thread_rng().gen_range(1..=(MAX_PADDING_LENGTH - payload.len()))
        } else {
            0
        };
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let epoch = unix_secs(&self.time_fn);

        let mut inner_plain = Vec::with_capacity(32 + pad_len + MAX_SOCKSADDR_LENGTH + payload.len() + AEAD_TAG_LEN);
        if self.udp_chacha.is_some() {
            inner_plain.extend_from_slice(&self.client_session_id.to_be_bytes());
            inner_plain.extend_from_slice(&packet_id.to_be_bytes());
        }
        inner_plain.push(HEADER_TYPE_CLIENT);
        inner_plain.extend_from_slice(&epoch.to_be_bytes());
        inner_plain.extend_from_slice(&(pad_len as u16).to_be_bytes());
        inner_plain.resize(inner_plain.len() + pad_len, 0);
        SOCKSADDR_SERIALIZER.write_addr_port(&mut inner_plain, destination)?;
        inner_plain.extend_from_slice(payload);

        let out = if let Some(chacha) = &self.udp_chacha {
            let mut nonce = [0u8; PACKET_NONCE_SIZE];
            rand::thread_rng().fill_bytes(&mut nonce);
            chacha.seal_in_place(&nonce, &mut inner_plain)?;
            let mut wire = Vec::with_capacity(PACKET_NONCE_SIZE + inner_plain.len());
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&inner_plain);
            wire
        } else {
            let mut pkt_hdr = [0u8; AES_BLOCK_LEN];
            pkt_hdr[0..8].copy_from_slice(&self.client_session_id.to_be_bytes());
            pkt_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

            let mut eih_blocks = Vec::with_capacity(self.psk_hashes.len() * AES_BLOCK_LEN);
            if self.psk_list.len() > 1 {
                for (i, psk) in self.psk_list.iter().take(self.psk_list.len() - 1).enumerate() {
                    let mut eih = [0u8; AES_BLOCK_LEN];
                    for b in 0..AES_BLOCK_LEN {
                        eih[b] = self.psk_hashes[i][b] ^ pkt_hdr[b];
                    }
                    AesBlockCipher::new(psk)?.encrypt_block(&mut eih);
                    eih_blocks.extend_from_slice(&eih);
                }
            }

            self.tx_session_cipher
                .as_ref()
                .unwrap()
                .seal_in_place(&pkt_hdr[4..16], &mut inner_plain)?;

            let mut enc_hdr = pkt_hdr;
            self.udp_block_enc
                .as_ref()
                .unwrap()
                .encrypt_block(&mut enc_hdr);

            let mut wire = Vec::with_capacity(AES_BLOCK_LEN + eih_blocks.len() + inner_plain.len());
            wire.extend_from_slice(&enc_hdr);
            wire.extend_from_slice(&eih_blocks);
            wire.extend_from_slice(&inner_plain);
            wire
        };

        self.inner
            .write_packet(PacketBuf::from(out), &self.server_addr)
            .await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

// ============================================================================
// 4. Legacy Stream Ciphers (CTR, CFB, ChaCha20-IETF, XChaCha20)
// ============================================================================

struct StreamCipherClientConn {
    inner: BoxStream,
    kind: StreamKind,
    master_key: Vec<u8>,
    destination: Socksaddr,
    enc: Option<DynStreamCipher>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_iv: Vec<u8>,
    rx_iv_filled: usize,
    dec: Option<DynStreamCipher>,
}

impl StreamCipherClientConn {
    fn init_enc(&mut self, data: &[u8]) -> io::Result<()> {
        let iv_len = self.kind.iv_len();
        let mut iv = vec![0u8; iv_len];
        rand::thread_rng().fill_bytes(&mut iv);
        let mut enc = self.kind.build_encryptor(&self.master_key, &iv)?;
        let mut body = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + data.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut body, &self.destination)?;
        body.extend_from_slice(data);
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

impl AsyncRead for StreamCipherClientConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        if this.dec.is_none() {
            while this.rx_iv_filled < this.rx_iv.len() {
                let mut sub = ReadBuf::new(&mut this.rx_iv[this.rx_iv_filled..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "ss stream EOF reading IV",
                            )));
                        }
                        this.rx_iv_filled += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            this.dec = Some(this.kind.build_decryptor(&this.master_key, &this.rx_iv)?);
        }

        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    this.dec
                        .as_mut()
                        .unwrap()
                        .apply(&mut buf.filled_mut()[before..after]);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for StreamCipherClientConn {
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
        if this.enc.is_none() {
            this.init_enc(&[])?;
        }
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

impl AsyncStream for StreamCipherClientConn {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.destination.clone())
    }
    fn need_handshake_for_write(&self) -> bool {
        self.enc.is_none()
    }
}

struct StreamClientPacketConn {
    inner: ArcPacketConn,
    server_addr: Socksaddr,
    kind: StreamKind,
    master_key: Vec<u8>,
}

#[async_trait]
impl AsyncPacketConn for StreamClientPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut raw = PacketBuf::with_size(65535);
        let _ = self.inner.read_packet(&mut raw).await?;
        let wire = raw.bytes();
        let iv_len = self.kind.iv_len();
        if wire.len() < iv_len + 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss stream UDP packet too short",
            ));
        }
        let mut dec = self.kind.build_decryptor(&self.master_key, &wire[..iv_len])?;
        let mut body = wire[iv_len..].to_vec();
        dec.apply(&mut body);
        let mut slice = body.as_slice();
        let addr = SOCKSADDR_SERIALIZER.read_addr_port(&mut slice)?;
        if buf.free_len() < slice.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
        }
        buf.extend(slice.len()).copy_from_slice(slice);
        Ok(addr)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let iv_len = self.kind.iv_len();
        let mut iv = vec![0u8; iv_len];
        rand::thread_rng().fill_bytes(&mut iv);
        let mut enc = self.kind.build_encryptor(&self.master_key, &iv)?;
        let mut body = Vec::with_capacity(MAX_SOCKSADDR_LENGTH + packet.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut body, destination)?;
        body.extend_from_slice(packet.bytes());
        enc.apply(&mut body);

        let mut out = Vec::with_capacity(iv_len + body.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&body);
        self.inner
            .write_packet(PacketBuf::from(out), &self.server_addr)
            .await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}
