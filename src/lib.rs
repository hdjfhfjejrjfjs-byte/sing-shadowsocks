#![forbid(unsafe_code)]

//! `sing-shadowsocks`: Unified pure-Rust Tokio async Shadowsocks crate for `hiddify-sing-box`.
//!
//! Consolidates client (`ShadowsocksMethod`) and server (`ShadowsocksService`,
//! `ShadowsocksMultiService`, `ShadowsocksRelayService`) implementations across:
//! - Plain / `"none"` mode
//! - Traditional AEAD (`aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`)
//! - Shadowsocks 2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`,
//!   EIH multi-PSK `MultiService` & zero-decrypt `RelayService`)
//! - Legacy stream ciphers (`aes-128/192/256-ctr`, `aes-128/192/256-cfb`, `chacha20-ietf`, `xchacha20`)
//! - Hiddify enhancements: Xray cipher alias normalization (`h_method.go`), SS2022 eager handshake
//!   salt-race fix (`h_outbound_2022.go`), 65535-byte `wholepacket` UDP buffers, and pre-auth
//!   decoy fallback recording (`ObfsFallbackRecorder`, `h_obfs.go`).

pub mod aead_stream;
pub mod crypto;
pub mod method;
pub mod service;

pub use crypto::{
    AEAD_TAG_LEN, AES_BLOCK_LEN, AeadKind, AesBlockCipher, DynAead, DynStreamCipher, SlidingWindow,
    StreamKind, evp_bytes_to_key, hkdf_sha1_subkey, normalize_method_name, ss2022_identity_subkey,
    ss2022_normalize_psk, ss2022_psk_hash16, ss2022_session_subkey,
};
pub use method::{MethodOptions, ShadowsocksMethod, TimeFn};
pub use service::{
    OBFS_RECORD_LIMIT, ObfsFallbackHandle, ObfsFallbackRecorder, ServiceOptions,
    ShadowsocksHandler, ShadowsocksMultiService, ShadowsocksRelayService, ShadowsocksService,
};
