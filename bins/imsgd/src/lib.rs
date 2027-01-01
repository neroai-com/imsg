//! `imsgd`: one long-lived process per state directory.
//!
//! This crate never calls, wraps, or re-exports `imsg` approval writers.
//! Circuit-breaker approval files are created only by interactive `imsg approve`.

pub mod approvals;
pub mod backend;
pub mod daemon;
pub mod error;
pub mod eventlog;
pub mod handles;
pub mod paths;
pub mod peercred;
pub mod redact;
pub mod tty;

pub use backend::RenewalRegistrar;
pub use daemon::{rpc_call, write_send_grant_file, Daemon, DaemonConfig};
pub use error::{DaemonError, ErrorBody};

#[cfg(test)]
#[path = "../../../src/test_support.rs"]
mod test_support;
