//! Unix-socket peer authentication.
//!
//! `std::os::unix::net::UnixStream::peer_cred` is still unstable on the 1.89
//! MSRV (`peer_credentials_unix_socket`). Linux uses the safe `rustix`
//! `SO_PEERCRED` wrapper already present in `Cargo.lock`. macOS/BSD has no
//! safe rustix API yet, so this module uses a minimal `getpeereid` call.

use crate::error::{DaemonError, Result};
use std::os::unix::net::UnixStream;

/// Effective uid of this process.
pub fn daemon_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Effective uid of the connected peer.
pub fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    peer_uid_impl(stream)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid_impl(stream: &UnixStream) -> std::io::Result<u32> {
    let cred = rustix::net::sockopt::socket_peercred(stream).map_err(std::io::Error::from)?;
    Ok(cred.uid.as_raw())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_uid_impl(stream: &UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut euid: u32 = 0;
    let mut egid: u32 = 0;
    unsafe extern "C" {
        fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    }
    // SAFETY: `stream` is an open Unix socket borrowed for this call, and
    // `euid`/`egid` are valid writable u32 pointers. getpeereid writes only
    // those two ids.
    let rc = unsafe { getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc == 0 {
        Ok(euid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Require the peer uid to equal the daemon uid.
pub fn authorize_peer(stream: &UnixStream) -> Result<u32> {
    authorize_uids(
        peer_uid(stream).map_err(|e| {
            DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("peer credential read failed: {e}"),
                false,
            )
        })?,
        daemon_uid(),
    )
}

/// Pure uid check used by the accept path and tests.
pub fn authorize_uids(peer: u32, daemon: u32) -> Result<u32> {
    if peer != daemon {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "unix socket peer uid does not match the daemon uid",
            false,
        ));
    }
    Ok(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn matching_uid_is_accepted() {
        assert_eq!(authorize_uids(1000, 1000).unwrap(), 1000);
    }

    #[test]
    fn mismatched_uid_is_rejected() {
        let err = authorize_uids(1001, 1000).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(err.body.message.contains("peer uid"));
    }

    #[test]
    fn socket_pair_peer_uid_matches_daemon() {
        let (a, _b) = UnixStream::pair().unwrap();
        let uid = peer_uid(&a).unwrap();
        assert_eq!(uid, daemon_uid());
        assert_eq!(authorize_peer(&a).unwrap(), daemon_uid());
        let err = authorize_uids(daemon_uid().wrapping_add(1), daemon_uid()).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(err.body.message.contains("peer uid"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_getpeereid_reports_the_local_peer_uid() {
        let (a, _b) = UnixStream::pair().unwrap();
        let uid = peer_uid(&a).expect("getpeereid / LOCAL_PEERCRED");
        assert_eq!(uid, daemon_uid());
        assert_eq!(authorize_peer(&a).unwrap(), daemon_uid());
        let err = authorize_uids(daemon_uid().wrapping_add(1), daemon_uid()).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(err.body.message.contains("peer uid"));
    }
}
