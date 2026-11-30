use std::io;
use std::sync::Arc;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit, KeyIvInit, StreamCipher};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::aead::consts::U12;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use chacha20::{ChaCha20, XChaCha20};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

type Aes192Gcm = AesGcm<Aes192, U12>;

pub const AEAD_TAG_LEN: usize = 16;
pub const AES_BLOCK_LEN: usize = 16;

/// Normalizes cipher names including Xray subscription aliases (`h_method.go` parity).
pub fn normalize_method_name(method: &str) -> String {
    let lower = method.trim().to_ascii_lowercase();
    match lower.as_str() {
        "aead_aes_128_gcm" => "aes-128-gcm".to_string(),
        "aead_aes_256_gcm" => "aes-256-gcm".to_string(),
        "chacha20-poly1305" | "aead_chacha20_poly1305" => "chacha20-ietf-poly1305".to_string(),
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" => "xchacha20-ietf-poly1305".to_string(),
        "plain" | "" => "none".to_string(),
        _ => lower,
    }
}

/// Legacy OpenSSL `EVP_BytesToKey` MD5 key derivation (`shadowsocks.Key` parity).
pub fn evp_bytes_to_key(password: &[u8], key_size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_size + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_size {
        let mut h = Md5::new();
        if !prev.is_empty() {
            h.update(&prev);
        }
        h.update(password);
        let digest = h.finalize();
        prev = digest.to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_size);
    out
}

/// Shadowsocks traditional AEAD `HKDF-SHA1` session subkey derivation (`info = "ss-subkey"`).
pub fn hkdf_sha1_subkey(master_key: &[u8], salt: &[u8], out_len: usize) -> io::Result<Vec<u8>> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut out = vec![0u8; out_len];
    hk.expand(b"ss-subkey", &mut out)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "hkdf expand failed"))?;
    Ok(out)
}

/// Truncated SHA-256 key normalization when an oversized PSK is supplied in SS2022.
pub fn ss2022_normalize_psk(psk: &[u8], key_len: usize) -> io::Result<Vec<u8>> {
    if psk.len() < key_len {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad key"));
    }
    if psk.len() == key_len {
        return Ok(psk.to_vec());
    }
    let digest = Sha256::digest(psk);
    Ok(digest[..key_len].to_vec())
}

/// Shadowsocks 2022 BLAKE3 session subkey derivation.
pub fn ss2022_session_subkey(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
    hasher.update(&km);
    let mut out = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Shadowsocks 2022 BLAKE3 Extensible Identity Header (EIH) subkey derivation.
pub fn ss2022_identity_subkey(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 identity subkey");
    hasher.update(&km);
    let mut out = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// First 16 bytes of BLAKE3-512(`uPSK`) used as the EIH user identity tag.
pub fn ss2022_psk_hash16(psk: &[u8]) -> [u8; AES_BLOCK_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(psk);
    let mut out = [0u8; AES_BLOCK_LEN];
    hasher.finalize_xof().fill(&mut out);
    out
}

#[inline]
pub fn increase_nonce(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadKind {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl AeadKind {
    pub const fn key_salt_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes192Gcm => 24,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }

    pub fn build(self, key: &[u8]) -> io::Result<DynAead> {
        if key.len() != self.key_salt_len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad aead key"));
        }
        Ok(match self {
            Self::Aes128Gcm => DynAead::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aes128 key"))?,
            )),
            Self::Aes192Gcm => DynAead::Aes192(Box::new(
                Aes192Gcm::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aes192 key"))?,
            )),
            Self::Aes256Gcm => DynAead::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aes256 key"))?,
            )),
            Self::ChaCha20Poly1305 => DynAead::ChaCha20(Box::new(
                ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad chacha key"))?,
            )),
            Self::XChaCha20Poly1305 => DynAead::XChaCha20(Box::new(
                XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad xchacha key"))?,
            )),
        })
    }
}

pub enum DynAead {
    Aes128(Box<Aes128Gcm>),
    Aes192(Box<Aes192Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
    XChaCha20(Box<XChaCha20Poly1305>),
}

impl DynAead {
    pub const fn nonce_len(&self) -> usize {
        match self {
            Self::XChaCha20(_) => 24,
            _ => 12,
        }
    }

    pub fn seal_in_place(&self, nonce: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        let res = match self {
            Self::Aes128(c) => {
                c.encrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
            }
            Self::Aes192(c) => {
                c.encrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
            }
            Self::Aes256(c) => {
                c.encrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
            }
            Self::ChaCha20(c) => c.encrypt_in_place(
                chacha20poly1305::Nonce::from_slice(nonce),
                b"",
                buf,
            ),
            Self::XChaCha20(c) => c.encrypt_in_place(
                chacha20poly1305::XNonce::from_slice(nonce),
                b"",
                buf,
            ),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead seal failed"))
    }

    pub fn open_in_place(&self, nonce: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        let res = match self {
            Self::Aes128(c) => {
                c.decrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
            }
            Self::Aes192(c) => {
                c.decrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
            }
            Self::Aes256(c) => {
                c.decrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
            }
            Self::ChaCha20(c) => c.decrypt_in_place(
                chacha20poly1305::Nonce::from_slice(nonce),
                b"",
                buf,
            ),
            Self::XChaCha20(c) => c.decrypt_in_place(
                chacha20poly1305::XNonce::from_slice(nonce),
                b"",
                buf,
            ),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead open failed"))
    }
}

#[derive(Clone)]
pub enum AesBlockCipher {
    Aes128(Arc<Aes128>),
    Aes256(Arc<Aes256>),
}

impl AesBlockCipher {
    pub fn new(key: &[u8]) -> io::Result<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .map(|c| Self::Aes128(Arc::new(c)))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aes128 block key")),
            32 => Aes256::new_from_slice(key)
                .map(|c| Self::Aes256(Arc::new(c)))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aes256 block key")),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported aes block key size",
            )),
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        let ga = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(ga),
            Self::Aes256(c) => c.encrypt_block(ga),
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        let ga = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.decrypt_block(ga),
            Self::Aes256(c) => c.decrypt_block(ga),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    ChaCha20Ietf,
    XChaCha20,
}

impl StreamKind {
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Ctr | Self::Aes128Cfb => 16,
            Self::Aes192Ctr | Self::Aes192Cfb => 24,
            Self::Aes256Ctr | Self::Aes256Cfb | Self::ChaCha20Ietf | Self::XChaCha20 => 32,
        }
    }

    pub const fn iv_len(self) -> usize {
        match self {
            Self::ChaCha20Ietf => 12,
            Self::XChaCha20 => 24,
            _ => 16,
        }
    }

    pub fn build_encryptor(self, key: &[u8], iv: &[u8]) -> io::Result<DynStreamCipher> {
        type Aes128Ctr = ctr::Ctr128BE<Aes128>;
        type Aes192Ctr = ctr::Ctr128BE<Aes192>;
        type Aes256Ctr = ctr::Ctr128BE<Aes256>;

        let bad = |_| io::Error::new(io::ErrorKind::InvalidInput, "bad stream key/iv");
        Ok(match self {
            Self::Aes128Ctr => {
                DynStreamCipher::Aes128Ctr(Box::new(Aes128Ctr::new_from_slices(key, iv).map_err(bad)?))
            }
            Self::Aes192Ctr => {
                DynStreamCipher::Aes192Ctr(Box::new(Aes192Ctr::new_from_slices(key, iv).map_err(bad)?))
            }
            Self::Aes256Ctr => {
                DynStreamCipher::Aes256Ctr(Box::new(Aes256Ctr::new_from_slices(key, iv).map_err(bad)?))
            }
            Self::Aes128Cfb | Self::Aes192Cfb | Self::Aes256Cfb => {
                DynStreamCipher::Cfb(Box::new(StatefulCfb::new(key, iv, false)?))
            }
            Self::ChaCha20Ietf => DynStreamCipher::ChaCha20(Box::new(
                ChaCha20::new_from_slices(key, iv).map_err(bad)?,
            )),
            Self::XChaCha20 => DynStreamCipher::XChaCha20(Box::new(
                XChaCha20::new_from_slices(key, iv).map_err(bad)?,
            )),
        })
    }

    pub fn build_decryptor(self, key: &[u8], iv: &[u8]) -> io::Result<DynStreamCipher> {
        match self {
            Self::Aes128Cfb | Self::Aes192Cfb | Self::Aes256Cfb => Ok(DynStreamCipher::Cfb(
                Box::new(StatefulCfb::new(key, iv, true)?),
            )),
            other => other.build_encryptor(key, iv),
        }
    }
}

pub enum DynStreamCipher {
    Aes128Ctr(Box<ctr::Ctr128BE<Aes128>>),
    Aes192Ctr(Box<ctr::Ctr128BE<Aes192>>),
    Aes256Ctr(Box<ctr::Ctr128BE<Aes256>>),
    Cfb(Box<StatefulCfb>),
    ChaCha20(Box<ChaCha20>),
    XChaCha20(Box<XChaCha20>),
}

impl DynStreamCipher {
    pub fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128Ctr(c) => c.apply_keystream(data),
            Self::Aes192Ctr(c) => c.apply_keystream(data),
            Self::Aes256Ctr(c) => c.apply_keystream(data),
            Self::Cfb(c) => c.xor_key_stream(data),
            Self::ChaCha20(c) => c.apply_keystream(data),
            Self::XChaCha20(c) => c.apply_keystream(data),
        }
    }
}

///Wait: note CFB streaming across partial non-block-aligned TCP reads!
/// Let's implement stateful byte-granularity CFB-128 stream state directly on `Aes128`/`Aes192`/`Aes256`
/// so arbitrary non-16-byte TCP reads/writes match Go `cipher.NewCFBEncrypter` / `NewCFBDecrypter` 100%!
pub struct StatefulCfb {
    cipher_128: Option<Aes128>,
    cipher_192: Option<Aes192>,
    cipher_256: Option<Aes256>,
    next_iv: [u8; 16],
    out_buf: [u8; 16],
    pos: usize,
    decrypt: bool,
}

impl StatefulCfb {
    pub fn new(key: &[u8], iv: &[u8], decrypt: bool) -> io::Result<Self> {
        if iv.len() != 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cfb iv len"));
        }
        let mut next_iv = [0u8; 16];
        next_iv.copy_from_slice(iv);
        let bad = |_| io::Error::new(io::ErrorKind::InvalidInput, "cfb key len");
        let (c128, c192, c256) = match key.len() {
            16 => (Some(Aes128::new_from_slice(key).map_err(bad)?), None, None),
            24 => (None, Some(Aes192::new_from_slice(key).map_err(bad)?), None),
            32 => (None, None, Some(Aes256::new_from_slice(key).map_err(bad)?)),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "cfb key len")),
        };
        Ok(Self {
            cipher_128: c128,
            cipher_192: c192,
            cipher_256: c256,
            next_iv,
            out_buf: [0u8; 16],
            pos: 16,
            decrypt,
        })
    }

    pub fn xor_key_stream(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.out_buf = self.next_iv;
                let ga = GenericArray::from_mut_slice(&mut self.out_buf);
                if let Some(c) = &self.cipher_128 {
                    c.encrypt_block(ga);
                } else if let Some(c) = &self.cipher_192 {
                    c.encrypt_block(ga);
                } else if let Some(c) = &self.cipher_256 {
                    c.encrypt_block(ga);
                }
                self.pos = 0;
            }
            if self.decrypt {
                let ctext = *b;
                *b = ctext ^ self.out_buf[self.pos];
                self.next_iv[self.pos] = ctext;
            } else {
                let ctext = *b ^ self.out_buf[self.pos];
                *b = ctext;
                self.next_iv[self.pos] = ctext;
            }
            self.pos += 1;
        }
    }
}

/// 64-packet UDP anti-replay sliding window (`shadowaead_2022/slidingwindow.go` parity).
#[derive(Clone, Copy, Debug, Default)]
pub struct SlidingWindow {
    top: u64,
    bitmap: u64,
    initialized: bool,
}

impl SlidingWindow {
    pub fn check(&self, packet_id: u64) -> bool {
        if !self.initialized || packet_id > self.top {
            return true;
        }
        let diff = self.top - packet_id;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    pub fn add(&mut self, packet_id: u64) {
        if !self.initialized {
            self.initialized = true;
            self.top = packet_id;
            self.bitmap = 1;
            return;
        }
        if packet_id > self.top {
            let shift = packet_id - self.top;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.top = packet_id;
        } else {
            let diff = self.top - packet_id;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}
