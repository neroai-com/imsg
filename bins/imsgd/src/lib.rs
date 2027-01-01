//! `imsgd`: one long-lived process per state directory.

pub mod approvals;
pub mod backend;
pub mod daemon;
pub mod error;
pub mod eventlog;
pub mod handles;
pub mod paths;
pub mod peercred;
pub mod redact;

pub use backend::RenewalRegistrar;
pub use daemon::{rpc_call, write_send_grant_file, write_send_grant_file_unchecked, Daemon, DaemonConfig};
pub use error::{DaemonError, ErrorBody};
