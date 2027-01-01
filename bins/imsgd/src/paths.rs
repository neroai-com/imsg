//! State, runtime, inbox, and outbox path resolution plus start-up checks.

use crate::error::{DaemonError, Result};
use imsg::store::LocalStore;
use std::path::{Path, PathBuf};

const SECRET_FILES: &[&str] = &[
    "config.json",
    "device.json",
    "direct-state.json",
    "client.json",
    "ids_auth.json",
    "push_identity.json",
    "ids_cert.der",
    "ids_key.der",
    "ngm_identity.json",
    "store.json",
    "attempt_ledger.json",
    "sync_token",
    "push_token.bin",
    "pcs_messages3.bin",
];

/// Resolve the state directory the same way the CLI does.
pub fn resolve_state_dir() -> Result<PathBuf> {
    for var in ["IMSG_STATE_DIR", "LIVE_STATE_DIR"] {
        if let Ok(explicit) = std::env::var(var) {
            if !explicit.trim().is_empty() {
                return Ok(PathBuf::from(explicit));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let legacy = PathBuf::from(&home).join(".imsg-state");
        if legacy.exists() {
            return Ok(legacy);
        }
    }
    LocalStore::default_state_dir()
        .map_err(|e| DaemonError::new("IMSG_NOT_CONFIGURED", e.to_string(), false))
}

/// Runtime directory for the Unix socket. Never `/tmp`.
pub fn resolve_runtime_dir(state_dir: &Path) -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("IMSG_RUNTIME_DIR") {
        if !explicit.trim().is_empty() {
            let dir = PathBuf::from(explicit);
            refuse_unsafe_runtime_dir(&dir)?;
            return Ok(dir);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.trim().is_empty() {
            return Ok(PathBuf::from(xdg).join("imsg"));
        }
    }
    Ok(state_dir.join("run"))
}

fn refuse_unsafe_runtime_dir(dir: &Path) -> Result<()> {
    let raw = dir.to_path_buf();
    let canon = dir.canonicalize().unwrap_or(raw);
    if path_is_under_tmp(&canon) || path_is_under_tmp(dir) {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "IMSG_RUNTIME_DIR must not be under /tmp",
            false,
        ));
    }
    if dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir)
            .map_err(|e| {
                DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    format!("stat runtime dir: {e}"),
                    false,
                )
            })?
            .permissions()
            .mode();
        if mode & 0o002 != 0 {
            return Err(DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                "IMSG_RUNTIME_DIR is world-writable",
                false,
            ));
        }
    }
    Ok(())
}

/// Grant files live in the state directory. Refuse a grant directory that is
/// not `0700`, not owned by this process, or sits under `/tmp`.
pub fn refuse_grant_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let canon = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if path_is_under_tmp(&canon) || path_is_under_tmp(dir) {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "grant directory must not be under /tmp",
            false,
        ));
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| {
        DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!("stat grant directory {}: {e}", dir.display()),
            false,
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "grant directory must be a real directory",
            false,
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!(
                "grant directory {} must be 0700 (got {:o})",
                dir.display(),
                meta.permissions().mode() & 0o777
            ),
            false,
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "grant directory is not owned by the daemon user",
            false,
        ));
    }
    Ok(())
}

fn path_is_under_tmp(path: &Path) -> bool {
    path == Path::new("/tmp")
        || path.starts_with("/tmp/")
        || path == Path::new("/private/tmp")
        || path.starts_with("/private/tmp/")
}

pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("imsgd.sock")
}

pub fn inbox_dir(state_dir: &Path) -> PathBuf {
    std::env::var("IMSG_INBOX")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("inbox"))
}

pub fn outbox_dir(state_dir: &Path) -> PathBuf {
    std::env::var("IMSG_OUTBOX")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("outbox"))
}

pub fn ensure_dir_0700(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| {
                    DaemonError::new("IMSG_INVALID_ARGUMENT", format!("create dir: {e}"), false)
                })?;
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("chmod 0700: {e}"), false)
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("create dir: {e}"), false)
        })?;
    }
    Ok(())
}

/// Refuse to start when the state directory sits inside a Git work tree.
pub fn refuse_git_work_tree(state_dir: &Path) -> Result<()> {
    let mut cur = if state_dir.exists() {
        state_dir
            .canonicalize()
            .unwrap_or_else(|_| state_dir.to_path_buf())
    } else {
        state_dir.to_path_buf()
    };
    loop {
        if cur.join(".git").exists() {
            return Err(DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                "state directory is inside a Git work tree; refusing to start",
                false,
            ));
        }
        if !cur.pop() {
            break;
        }
    }
    Ok(())
}

/// Refuse group/other-readable secret files (F-3).
pub fn verify_secret_modes(state_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !state_dir.exists() {
            return Ok(());
        }
        let entries = std::fs::read_dir(state_dir).map_err(|e| {
            DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("read state dir: {e}"),
                false,
            )
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                return Err(DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    format!("refusing symlink in state directory ({name})"),
                    false,
                ));
            }
            if !meta.is_file() {
                continue;
            }
            let mode = meta.permissions().mode() & 0o777;
            let secret = SECRET_FILES.iter().any(|s| *s == name.as_ref())
                || name.starts_with("approval-")
                || name.ends_with(".der")
                || name.ends_with(".pem");
            if secret && mode & 0o077 != 0 {
                return Err(DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    format!("secret file {name} is group/other accessible (mode {mode:04o})"),
                    false,
                ));
            }
        }
    }
    let _ = SECRET_FILES;
    Ok(())
}

/// F-1: reject non-loopback `http://` BAA signer URLs at daemon start.
pub fn validate_baa_url_if_configured(state_dir: &Path) -> Result<()> {
    let cfg_path = state_dir.join("config.json");
    let Ok(text) = std::fs::read_to_string(&cfg_path) else {
        return Ok(());
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Ok(());
    };
    let Some(url) = value.get("baa_url").and_then(|v| v.as_str()) else {
        return Ok(());
    };
    if url.trim().is_empty() {
        return Ok(());
    }
    validate_baa_http_url(url)
}

pub fn validate_baa_http_url(url: &str) -> Result<()> {
    if url.contains('\\') {
        return Err(DaemonError::new(
            "IMSG_BAA_SIGNER_INSECURE_URL",
            "BAA signer URL contains a backslash; refusing ambiguous authority parsing",
            false,
        ));
    }
    let parsed = url::Url::parse(url.trim()).map_err(|_| {
        DaemonError::new(
            "IMSG_BAA_SIGNER_INSECURE_URL",
            "BAA signer URL is not a valid http(s) URL",
            false,
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DaemonError::new(
            "IMSG_BAA_SIGNER_INSECURE_URL",
            "BAA signer URL must not include userinfo",
            false,
        ));
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            if is_loopback_url(&parsed) {
                Ok(())
            } else {
                Err(DaemonError::new(
                    "IMSG_BAA_SIGNER_INSECURE_URL",
                    "http:// BAA signer URLs are allowed only for loopback hosts",
                    false,
                ))
            }
        }
        _ => Err(DaemonError::new(
            "IMSG_BAA_SIGNER_INSECURE_URL",
            "BAA signer URL must use http:// (loopback only) or https://",
            false,
        )),
    }
}

fn is_loopback_url(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Confine `file_ref` to `root` after canonicalization.
pub fn confine_to_dir(root: &Path, file_ref: &str) -> Result<PathBuf> {
    ensure_dir_0700(root)?;
    let candidate = {
        let p = PathBuf::from(file_ref);
        if p.is_absolute() {
            p
        } else {
            root.join(p)
        }
    };
    let root_canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let canon = candidate.canonicalize().map_err(|_| {
        DaemonError::new(
            "IMSG_PATH_NOT_ALLOWED",
            "file_ref does not resolve inside the allow-listed directory",
            false,
        )
    })?;
    if !canon.starts_with(&root_canon) {
        return Err(DaemonError::new(
            "IMSG_PATH_NOT_ALLOWED",
            "file_ref is outside the allow-listed directory",
            false,
        ));
    }
    Ok(canon)
}

pub fn sanitize_filename(name: &str) -> String {
    let Some(base) = name.rsplit(['/', '\\']).find(|seg| !seg.is_empty()) else {
        return "attachment.bin".to_string();
    };
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_start_matches('.');
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.' || c == '_') {
        return "attachment.bin".to_string();
    }
    trimmed[..trimmed.len().min(128)].to_string()
}

pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unix_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}
