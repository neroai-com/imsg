//! Pure-Rust ClearADI Anisette provisioning (`spim` → `cpim`, `ptm`/`tk` →
//! `ProvisionedData`) and offline one-time password (`X-Apple-I-MD` /
//! `X-Apple-I-MD-M`) generation.
//!
//! Runs with zero Apple binaries, zero `.so` libraries, and zero CPU
//! emulators—including on `wasm32-unknown-unknown` with `--features wasm`.
//!
//! Ported from [`open-madrid`](https://github.com/fenleon/open-madrid) under
//! the Apache License, Version 2.0.
//!
//! # Offline OTP Example
//!
//! ```
//! let metadata = [0x11u8; 16];
//! let client_secret = [0x22u8; 32];
//! let otp = apple_adi::anisette_otp(1, &metadata, &client_secret, 1_735_000_000);
//! assert!(!otp.is_empty());
//! ```

use thiserror::Error;

/// Error returned by ClearADI provisioning or OTP routines.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum AdiError {
    /// Cryptographic or framing validation failure inside ClearADI.
    #[error("ClearADI crypto error: {0}")]
    Crypto(String),
}

/// Crate-local result alias.
pub type Result<T> = std::result::Result<T, AdiError>;

pub mod otp;
pub mod provision;
pub(crate) mod tables;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use otp::anisette_otp;
pub use provision::{
    build_cpim, decode_spim, decrypt_ptm, encrypt, init_session, parse_ptm, parse_spim,
    CpimRandom, ProvisionedData, PtmParts, SpimParts,
};
