use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::crypto::{AEAD_TAG_LEN, DynAead, increase_nonce};

pub const TRADITIONAL_MAX_PAYLOAD: usize = 0x3FFF;
pub const SS2022_MAX_PAYLOAD: usize = 0xFFFF;
pub const LEN_CHUNK_WIRE_SIZE: usize = 2 + AEAD_TAG_LEN;

enum RxFrameState {
    ReadingLen { buf: [u8; LEN_CHUNK_WIRE_SIZE], filled: usize },
    ReadingPayload { buf: Vec<u8>, filled: usize },
}

/// Async AEAD chunk reader supporting both streaming `poll_read` and SS2022 direct header chunks.
pub struct AeadStreamReader {
    cipher: DynAead,
    nonce: Vec<u8>,
    max_payload: usize,
    decoded: VecDeque<u8>,
    frame_state: RxFrameState,
}

impl AeadStreamReader {
    pub fn new(cipher: DynAead, max_payload: usize) -> Self {
        let nlen = cipher.nonce_len();
        Self {
            cipher,
            nonce: vec![0u8; nlen],
            max_payload,
            decoded: VecDeque::new(),
            frame_state: RxFrameState::ReadingLen {
                buf: [0u8; LEN_CHUNK_WIRE_SIZE],
                filled: 0,
            },
        }
    }

    pub fn decrypt_raw_chunk(&mut self, encrypted_with_tag: &[u8]) -> io::Result<Vec<u8>> {
        if encrypted_with_tag.len() < AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "aead chunk shorter than tag",
            ));
        }
        let mut work = encrypted_with_tag.to_vec();
        self.cipher.open_in_place(&self.nonce, &mut work)?;
        increase_nonce(&mut self.nonce);
        Ok(work)
    }

    pub async fn read_exact_decrypted_chunk<R: AsyncRead + Unpin>(
        &mut self,
        upstream: &mut R,
        plain_len: usize,
    ) -> io::Result<Vec<u8>> {
        let mut wire = vec![0u8; plain_len + AEAD_TAG_LEN];
        upstream.read_exact(&mut wire).await?;
        self.decrypt_raw_chunk(&wire)
    }

    pub fn push_initial_plaintext(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.decoded.extend(bytes);
        }
    }

    pub fn poll_read_from<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        upstream: &mut R,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.decoded.is_empty() {
                let n = out.remaining().min(self.decoded.len());
                let (front, back) = self.decoded.as_slices();
                if n <= front.len() {
                    out.put_slice(&front[..n]);
                } else {
                    let fl = front.len();
                    out.put_slice(front);
                    out.put_slice(&back[..n - fl]);
                }
                self.decoded.drain(..n);
                return Poll::Ready(Ok(()));
            }

            match &mut self.frame_state {
                RxFrameState::ReadingLen { buf, filled } => {
                    while *filled < LEN_CHUNK_WIRE_SIZE {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut *upstream).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    if *filled == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "ss aead EOF mid-length-chunk",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let mut len_vec = buf.to_vec();
                    self.cipher.open_in_place(&self.nonce, &mut len_vec)?;
                    increase_nonce(&mut self.nonce);
                    let plain_len = usize::from(u16::from_be_bytes([len_vec[0], len_vec[1]]));
                    if plain_len > self.max_payload {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("ss aead packet too large: {plain_len}"),
                        )));
                    }
                    self.frame_state = RxFrameState::ReadingPayload {
                        buf: vec![0u8; plain_len + AEAD_TAG_LEN],
                        filled: 0,
                    };
                }
                RxFrameState::ReadingPayload { buf, filled } => {
                    while *filled < buf.len() {
                        let mut sub = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut *upstream).poll_read(cx, &mut sub) {
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "ss aead EOF mid-payload-chunk",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let mut plain = std::mem::take(buf);
                    self.cipher.open_in_place(&self.nonce, &mut plain)?;
                    increase_nonce(&mut self.nonce);
                    self.decoded.extend(plain);
                    self.frame_state = RxFrameState::ReadingLen {
                        buf: [0u8; LEN_CHUNK_WIRE_SIZE],
                        filled: 0,
                    };
                }
            }
        }
    }
}

/// Async AEAD chunk writer supporting raw header chunks and length-prefixed data chunks.
pub struct AeadStreamWriter {
    cipher: DynAead,
    nonce: Vec<u8>,
    max_payload: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl AeadStreamWriter {
    pub fn new(cipher: DynAead, max_payload: usize) -> Self {
        let nlen = cipher.nonce_len();
        Self {
            cipher,
            nonce: vec![0u8; nlen],
            max_payload,
            tx_buf: Vec::new(),
            tx_pos: 0,
        }
    }

    pub fn append_raw_chunk(&mut self, dst: &mut Vec<u8>, plain: &[u8]) -> io::Result<()> {
        let mut chunk = Vec::with_capacity(plain.len() + AEAD_TAG_LEN);
        chunk.extend_from_slice(plain);
        self.cipher.seal_in_place(&self.nonce, &mut chunk)?;
        increase_nonce(&mut self.nonce);
        dst.extend_from_slice(&chunk);
        Ok(())
    }

    pub fn append_framed_chunk(&mut self, dst: &mut Vec<u8>, plain: &[u8]) -> io::Result<()> {
        let len_bytes = (plain.len() as u16).to_be_bytes();
        self.append_raw_chunk(dst, &len_bytes)?;
        self.append_raw_chunk(dst, plain)
    }

    pub fn queue_wire_bytes(&mut self, wire: Vec<u8>) {
        if self.tx_pos >= self.tx_buf.len() {
            self.tx_buf = wire;
            self.tx_pos = 0;
        } else {
            self.tx_buf.extend_from_slice(&wire);
        }
    }

    pub fn poll_flush_to<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        upstream: &mut W,
    ) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut *upstream).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss aead write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }

    pub fn poll_write_to<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        upstream: &mut W,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.poll_flush_to(cx, upstream) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        let take = data.len().min(self.max_payload);
        let mut wire = Vec::with_capacity(LEN_CHUNK_WIRE_SIZE + take + AEAD_TAG_LEN);
        self.append_framed_chunk(&mut wire, &data[..take])?;

        match Pin::new(&mut *upstream).poll_write(cx, &wire) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "ss aead write zero",
            ))),
            Poll::Ready(Ok(n)) if n >= wire.len() => Poll::Ready(Ok(take)),
            Poll::Ready(Ok(n)) => {
                self.tx_buf = wire;
                self.tx_pos = n;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // Keep nonce monotonic: queue the already-sealed frame!
                self.tx_buf = wire;
                self.tx_pos = 0;
                Poll::Ready(Ok(take))
            }
        }
    }
}
