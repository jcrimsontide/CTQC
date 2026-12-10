//! Bellare–Hoang §7 `RtC` `CMT-4` AEAD (`CTAI-AEAD-CMT4-v1`) and `CNSA-2.0-Strict` `AES-256-GCM`.
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod aegis256;
pub mod cnsa_gcm;
pub mod flightdeck;
pub mod rtc_cmt4;
pub mod session;
pub mod turbo_siv;
pub mod xchacha_siv;

pub use aegis256::{
    AEGIS256_CTX384_TAG_BYTES, AEGIS256_KEY_BYTES, AEGIS256_NONCE_BYTES, AEGIS256_RAW_TAG256_BYTES,
    Aegis256Ctx384Session, Aegis256State,
};
#[doc(hidden)]
pub use aegis256::{raw_aegis256_decrypt_in_place_256, raw_aegis256_encrypt_in_place};
pub use cnsa_gcm::{
    AES_GCM_NONCE_BYTES, AES_GCM_TAG_BYTES, CNSA_MAX_STREAM_CHUNKS, derive_cnsa_stream_nonce,
    open_aes256_gcm_detached, seal_aes256_gcm_detached,
};
pub use flightdeck::{
    FLIGHTDECK_KEY_BYTES, FLIGHTDECK_MAX_AAD_BYTES, FLIGHTDECK_MAX_MESSAGE_BYTES,
    FLIGHTDECK_NONCE_BYTES, FLIGHTDECK_TAG_BYTES, FlightDeckSession, flightdeck_open_detached,
    flightdeck_seal_detached,
};
pub use rtc_cmt4::{
    aes_gcm_siv_open_detached, aes_gcm_siv_seal_detached, derive_wrap_nonce, open_detached,
    seal_detached, unwrap_dek, unwrap_dek_ct, wrap_dek, xchacha20poly1305_open_detached,
    xchacha20poly1305_seal_detached,
};
pub use session::AeadSession;
pub use turbo_siv::{TURBO_SIV_NONCE_BYTES, TURBO_SIV_TAG_BYTES, XChaCha20TurboSivSession};
pub use xchacha_siv::{
    XCHACHA_SIV_NONCE_BYTES, XCHACHA_SIV_TAG_BYTES, XChaCha20SivSession,
    xchacha20_siv_open_detached, xchacha20_siv_seal_detached,
};
