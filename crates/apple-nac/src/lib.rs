//! Pure-Rust Apple NAC ("Absinthe") validation-data algorithms:
//! - [`direct`]: certificate chain verification, 338-byte `NACInit` request
//!   generation, and `NACKeyEstablishment`.
//! - [`sign`]: direct 517-byte v5 `NACSign` validation-stamp assembly.
//! - [`v7`]: strict 597-byte v7 container parser and builder.
//! - [`device`]: hardware [`DeviceProperties`] container and offline defaults.
//!
//! Zero Apple binaries or CPU emulators at runtime. Ported from
//! [`open-madrid`](https://github.com/fenleon/open-madrid) under the Apache
//! License, Version 2.0.

use thiserror::Error;

/// Error returned by NAC certificate validation, key establishment, or signing.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum NacError {
    /// Cryptographic or container validation failure inside NAC.
    #[error("NAC crypto error: {0}")]
    Crypto(String),
}

/// Crate-local result alias.
pub type Result<T> = std::result::Result<T, NacError>;

pub mod device;
pub mod direct;
pub(crate) mod oaep;
pub mod sign;
pub mod v7;

pub use device::{golden_device_properties, DeviceProperties};
pub use oaep::oaep_sha1_encode;
