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
            return runtime_dir_from_xdg(state_dir, Path::new(&xdg));
        }
    }
    refuse_state_dir_for_runtime(state_dir)?;
    Ok(state_dir.join("run"))
}

/// Use `$XDG_RUNTIME_DIR/imsg` only when that directory is safe.
/// If `XDG_RUNTIME_DIR` itself, or the `imsg` child, is under `/tmp` or
/// world-writable, fall back to `state_dir/run`. The fallback is refused
/// when the state directory is unowned, under `/tmp`, or has a
/// world-writable parent.
fn runtime_dir_from_xdg(state_dir: &Path, xdg: &Path) -> Result<PathBuf> {
    let candidate = xdg.join("imsg");
    if refuse_unsafe_runtime_dir(xdg).is_err() || refuse_unsafe_runtime_dir(&candidate).is_err() {
        refuse_state_dir_for_runtime(state_dir)?;
        let fallback = state_dir.join("run");
        refuse_unsafe_runtime_dir(&fallback)?;
        return Ok(fallback);
    }
    Ok(candidate)
}

/// State directory used for the socket fallback must be owned by the
/// daemon user, outside `/tmp`, and not sit under a world-writable parent.
pub fn refuse_state_dir_for_runtime(state_dir: &Path) -> Result<()> {
    refuse_symlink_loop(state_dir)?;
    if path_is_under_tmp(state_dir) {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "state directory must not be under /tmp",
            false,
        ));
    }
    refuse_os_purged_temp(state_dir, OS_PURGED_TEMP_STATE_MESSAGE)?;
    if state_dir.exists() {
        refuse_grant_dir(state_dir)?;
    }
    refuse_ancestors(state_dir)
}

/// Injected ancestor metadata check. World-writable is allowed only with the
/// sticky bit, and the owner must be root or the daemon UID.
pub fn refuse_ancestor_meta(uid: u32, mode: u32, daemon_uid: u32) -> Result<()> {
    if uid != 0 && uid != daemon_uid {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "directory ancestor is not owned by root or the daemon user",
            false,
        ));
    }
    if mode & 0o002 != 0 && mode & 0o1000 == 0 {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "directory ancestor is world-writable without the sticky bit",
            false,
        ));
    }
    Ok(())
}

/// One injected ancestor observation. Only `NotFound` is skipped.
#[derive(Clone, Copy, Debug)]
pub enum AncestorStep {
    Verified { uid: u32, mode: u32 },
    NotFound,
    PermissionDenied,
    CanonicalizeFailed,
}

/// Evaluate injected ancestor observations. Zero verified ancestors is a refusal.
pub fn refuse_ancestor_steps(steps: &[AncestorStep], daemon_uid: u32) -> Result<()> {
    let mut verified = 0usize;
    for step in steps {
        match step {
            AncestorStep::NotFound => {}
            AncestorStep::PermissionDenied => {
                return Err(DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    "ancestor stat failed: permission denied",
                    false,
                ));
            }
            AncestorStep::CanonicalizeFailed => {
                return Err(DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    "ancestor canonicalize failed",
                    false,
                ));
            }
            AncestorStep::Verified { uid, mode } => {
                refuse_ancestor_meta(*uid, *mode, daemon_uid)?;
                verified += 1;
            }
        }
    }
    if verified == 0 {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "no ancestor could be verified",
            false,
        ));
    }
    Ok(())
}

fn stat_ancestor(path: &Path) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!("stat ancestor {}: {err}", path.display()),
            false,
        )),
    }
}

fn canonicalize_ancestor(path: &Path) -> Result<PathBuf> {
    path.canonicalize().map_err(|err| {
        DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!("canonicalize {}: {err}", path.display()),
            false,
        )
    })
}

/// True when `path` is a tmp root or canonicalizes to one. Canonicalize
/// failure is left to the caller so a symlink loop still reports that error.
fn path_resolves_under_tmp_root(path: &Path) -> bool {
    if path_is_under_tmp_root(path) {
        return true;
    }
    path.canonicalize()
        .ok()
        .is_some_and(|canon| path_is_under_tmp_root(&canon))
}

/// Walk every ancestor of `dir` after canonicalize. Fail closed.
pub fn refuse_ancestors(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    refuse_symlink_loop(dir)?;
    if path_resolves_under_tmp_root(dir) {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "ancestor path must not be under /tmp",
            false,
        ));
    }
    let daemon_uid = rustix::process::geteuid().as_raw();
    let start = match stat_ancestor(dir)? {
        Some(_) => canonicalize_ancestor(dir)?,
        None => dir.to_path_buf(),
    };
    let mut cursor = start;
    if !cursor.pop() {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "no ancestor could be verified",
            false,
        ));
    }
    let mut steps = Vec::new();
    loop {
        match stat_ancestor(&cursor)? {
            None => {
                steps.push(AncestorStep::NotFound);
                if !cursor.pop() {
                    break;
                }
            }
            Some(_) => {
                let canon = canonicalize_ancestor(&cursor)?;
                for ancestor in canon.ancestors() {
                    if ancestor.as_os_str().is_empty() {
                        continue;
                    }
                    let meta = stat_ancestor(ancestor)?.ok_or_else(|| {
                        DaemonError::new(
                            "IMSG_INVALID_ARGUMENT",
                            format!("ancestor {} disappeared", ancestor.display()),
                            false,
                        )
                    })?;
                    steps.push(AncestorStep::Verified {
                        uid: meta.uid(),
                        mode: meta.mode(),
                    });
                }
                break;
            }
        }
    }
    refuse_ancestor_steps(&steps, daemon_uid)
}

/// Render the grant-send preview, then sanitize the whole string once.
pub fn format_grant_preview(draft: &serde_json::Value) -> String {
    let preview = draft
        .get("preview")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let mut out = String::from("Send draft preview (no secrets):\n  recipients:\n");
    match preview.get("recipients").and_then(|v| v.as_array()) {
        Some(recipients) if !recipients.is_empty() => {
            for recipient in recipients {
                let text = recipient
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| recipient.to_string());
                out.push_str("    ");
                out.push_str(&text);
                out.push('\n');
            }
        }
        _ => out.push_str("    (none)\n"),
    }
    let body = preview.get("body").and_then(|v| v.as_str()).unwrap_or("");
    out.push_str("  body:\n");
    out.push_str(body);
    out.push('\n');
    let subject = preview
        .get("subject")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    out.push_str("  subject:\n");
    out.push_str(subject);
    out.push('\n');
    if let Some(action) = preview.get("action").and_then(|v| v.as_str()) {
        out.push_str("  action: ");
        out.push_str(action);
        out.push('\n');
    }
    if let Some(file_ref) = preview.get("file_ref").and_then(|v| v.as_str()) {
        out.push_str("  file_ref: ");
        out.push_str(file_ref);
        out.push('\n');
    }
    if let Some(file_sha256) = preview.get("file_sha256").and_then(|v| v.as_str()) {
        out.push_str("  file_sha256: ");
        out.push_str(file_sha256);
        out.push('\n');
    }
    if let Some(caption) = preview.get("caption").and_then(|v| v.as_str()) {
        out.push_str("  caption:\n");
        out.push_str(caption);
        out.push('\n');
    }
    if let Some(payload) = preview.get("payload") {
        out.push_str("  payload: ");
        out.push_str(&preview_payload_json(payload));
        out.push('\n');
    }
    match preview.get("attachments").and_then(|v| v.as_array()) {
        Some(attachments) if !attachments.is_empty() => {
            for att in attachments {
                let name = att
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("attachment");
                let size = att
                    .get("size")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".into());
                out.push_str("  attachment: ");
                out.push_str(name);
                out.push_str(" (");
                out.push_str(&size);
                out.push_str(" bytes)\n");
            }
        }
        _ => out.push_str("  attachments: none\n"),
    }
    escape_preview_text(&out)
}

fn preview_payload_json(payload: &serde_json::Value) -> String {
    serde_json::to_string(payload).unwrap_or_else(|_| "null".into())
}

fn is_bidi_or_separator(code: u32) -> bool {
    matches!(
        code,
        0x061C
            | 0x200B..=0x200F
            | 0x2028
            | 0x2029
            | 0x202A..=0x202E
            | 0x2060
            | 0x2066..=0x2069
            | 0xFEFF
    )
}

/// Replace C0 (except newline), DEL, C1, and bidi/format controls so a grant
/// preview cannot emit terminal or direction-changing sequences.
pub fn escape_preview_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        let c0 = code <= 0x1f && ch != '\n';
        let del = code == 0x7f;
        let c1 = (0x80..=0x9f).contains(&code);
        if c0 || del || c1 {
            out.push_str(&format!("\\x{code:02x}"));
        } else if is_bidi_or_separator(code) {
            out.push_str(&format!("\\u{{{code:04X}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn refuse_unsafe_runtime_dir(dir: &Path) -> Result<()> {
    refuse_symlink_loop(dir)?;
    if path_is_under_tmp(dir) {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "runtime directory must not be under /tmp",
            false,
        ));
    }
    refuse_os_purged_temp(dir, OS_PURGED_TEMP_RUNTIME_MESSAGE)?;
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
                "runtime directory is world-writable",
                false,
            ));
        }
    }
    refuse_ancestors(dir)?;
    Ok(())
}

/// Grant files live in the state directory. Refuse a grant directory that is
/// not `0700`, not owned by this process, or sits under `/tmp`.
pub fn refuse_grant_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    refuse_symlink_loop(dir)?;
    if path_is_under_tmp(dir) {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "grant directory must not be under /tmp",
            false,
        ));
    }
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            refuse_os_purged_temp(dir, OS_PURGED_TEMP_GRANT_MESSAGE)?;
            return Err(DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("stat grant directory {}: {err}", dir.display()),
                false,
            ));
        }
        Err(err) => {
            return Err(DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("stat grant directory {}: {err}", dir.display()),
                false,
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        refuse_os_purged_temp(dir, OS_PURGED_TEMP_GRANT_MESSAGE)?;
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
            "state directory is not owned by the daemon user",
            false,
        ));
    }
    refuse_os_purged_temp(dir, OS_PURGED_TEMP_GRANT_MESSAGE)?;
    refuse_ancestors(dir)?;
    Ok(())
}

fn refuse_symlink_loop(path: &Path) -> Result<()> {
    match path.canonicalize() {
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => Err(
            DaemonError::new("IMSG_INVALID_ARGUMENT", "symlink loop in path", false),
        ),
        _ => Ok(()),
    }
}

fn path_is_under_tmp(path: &Path) -> bool {
    if path_is_under_tmp_root(path) {
        return true;
    }
    match path.canonicalize() {
        Ok(canon) => path_is_under_tmp_root(&canon),
        // Missing paths are not yet created. Any other canonicalize error
        // (including a symlink loop) is treated as under tmp and refused.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn path_is_under_tmp_root(path: &Path) -> bool {
    const ROOTS: &[&str] = &[
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/dev/shm",
    ];
    ROOTS
        .iter()
        .any(|root| path == Path::new(root) || path.starts_with(format!("{root}/")))
}

const OS_PURGED_TEMP_STATE_MESSAGE: &str =
    "state directory must not be in the OS-purged temp area ($TMPDIR, /var/folders)";
const OS_PURGED_TEMP_RUNTIME_MESSAGE: &str =
    "runtime directory must not be in the OS-purged temp area ($TMPDIR, /var/folders)";
const OS_PURGED_TEMP_GRANT_MESSAGE: &str =
    "grant directory must not be in the OS-purged temp area ($TMPDIR, /var/folders)";

#[cfg(test)]
thread_local! {
    static TEST_TEMP_ROOT: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

fn current_temp_root() -> PathBuf {
    #[cfg(test)]
    {
        if let Some(root) = TEST_TEMP_ROOT.with(|slot| slot.borrow().clone()) {
            return root;
        }
    }
    std::env::temp_dir()
}

fn refuse_os_purged_temp(dir: &Path, message: &str) -> Result<()> {
    if path_is_os_purged_temp(dir) {
        return Err(DaemonError::new("IMSG_INVALID_ARGUMENT", message, false));
    }
    Ok(())
}

/// Nearest ancestor that exists, without following the final component.
fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(_) => return Some(cur),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !cur.pop() {
                    return None;
                }
            }
            Err(_) => return Some(cur),
        }
    }
}

fn ancestor_is_os_purged_temp(path: &Path, temp_root: &Path) -> bool {
    let Some(ancestor) = nearest_existing_ancestor(path) else {
        return false;
    };
    if path_matches_os_purged_roots(&ancestor, temp_root) {
        return true;
    }
    if let Some(target) = symlink_target_path(&ancestor) {
        if path_matches_os_purged_roots(&target, temp_root) {
            return true;
        }
        match target.canonicalize() {
            Ok(canon) if path_matches_os_purged_roots(&canon, temp_root) => return true,
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return true,
            _ => {}
        }
    }
    match ancestor.canonicalize() {
        Ok(canon) => path_matches_os_purged_roots(&canon, temp_root),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn path_is_under_root(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

fn temp_root_is_usable_e12_root(temp_root: &Path) -> bool {
    !temp_root.as_os_str().is_empty() && temp_root.is_absolute() && temp_root != Path::new("/")
}

fn os_purged_temp_roots(temp_root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    // Empty, relative, or `/` temp roots are skipped, including their
    // canonical form. `/var/folders` stays unconditional.
    if temp_root_is_usable_e12_root(temp_root) {
        roots.push(temp_root.to_path_buf());
        if let Ok(canon) = temp_root.canonicalize() {
            if temp_root_is_usable_e12_root(&canon) && canon.as_path() != temp_root {
                roots.push(canon);
            }
        }
    }
    // OS purging of `$TMPDIR` or `/var/folders` forces a new login and
    // registration, which burns Anisette machine IDs and IDS registration
    // slots. Literal macOS purge roots are checked on every OS so Linux
    // tests can cover `/var/folders` and `/private/var/folders`.
    roots.push(PathBuf::from("/var/folders"));
    roots.push(PathBuf::from("/private/var/folders"));
    roots
}

fn path_matches_os_purged_roots(path: &Path, temp_root: &Path) -> bool {
    os_purged_temp_roots(temp_root)
        .iter()
        .any(|root| path_is_under_root(path, root))
}

fn symlink_target_path(path: &Path) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let target = std::fs::read_link(path).ok()?;
    if target.is_absolute() {
        Some(target)
    } else {
        Some(path.parent().unwrap_or_else(|| Path::new("/")).join(target))
    }
}

/// True when `path` is in the OS-purged temp area. Separate from
/// `path_is_under_tmp`. OS purging forces a new login and registration,
/// which burns Anisette and IDS registrations. Canonicalize errors other
/// than `NotFound` refuse. A missing path is judged by its nearest
/// existing ancestor after canonicalization.
fn path_is_os_purged_temp(path: &Path) -> bool {
    path_is_os_purged_temp_with_root(path, &current_temp_root())
}

fn path_is_os_purged_temp_with_root(path: &Path, temp_root: &Path) -> bool {
    if path_matches_os_purged_roots(path, temp_root) {
        return true;
    }
    if let Some(target) = symlink_target_path(path) {
        if path_matches_os_purged_roots(&target, temp_root) {
            return true;
        }
        match target.canonicalize() {
            Ok(canon) if path_matches_os_purged_roots(&canon, temp_root) => return true,
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return true,
            _ => {}
        }
    }
    match path.canonicalize() {
        Ok(canon) => path_matches_os_purged_roots(&canon, temp_root),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ancestor_is_os_purged_temp(path, temp_root)
        }
        Err(_) => true,
    }
}

#[cfg(test)]
pub(crate) fn set_test_temp_root(root: Option<PathBuf>) {
    TEST_TEMP_ROOT.with(|slot| *slot.borrow_mut() = root);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{ensure_shared_test_root, shared_test_root, unique_scratch_name};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn unsafe_xdg_runtime_dir_falls_back_to_state_run() {
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let scratch = root.join(unique_scratch_name("xdg-fallback-scratch"));
        std::fs::create_dir(&scratch).unwrap();
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tmp_scratch = PathBuf::from("/tmp").join(unique_scratch_name("xdg-fallback-tmp"));
        std::fs::create_dir(&tmp_scratch).unwrap();
        std::fs::set_permissions(&tmp_scratch, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _guard = TestCleanup(vec![scratch.clone(), tmp_scratch.clone()]);

        let state = scratch.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();

        let tmp_xdg = tmp_scratch.join("xdg");
        std::fs::create_dir(&tmp_xdg).unwrap();
        std::fs::set_permissions(&tmp_xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
        let chosen = runtime_dir_from_xdg(&state, &tmp_xdg).unwrap();
        assert_eq!(chosen, state.join("run"));

        let writable = scratch.join("world-writable");
        std::fs::create_dir(&writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        let chosen = runtime_dir_from_xdg(&state, &writable).unwrap();
        assert_eq!(chosen, state.join("run"));

        let safe = scratch.join("safe");
        std::fs::create_dir(&safe).unwrap();
        std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let chosen = runtime_dir_from_xdg(&state, &safe).unwrap();
        assert_eq!(chosen, safe.join("imsg"));

        let tmp_xdg_again = tmp_scratch.join("xdg-again");
        std::fs::create_dir(&tmp_xdg_again).unwrap();
        std::fs::set_permissions(&tmp_xdg_again, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tmp_state = tmp_scratch.join("state");
        std::fs::create_dir(&tmp_state).unwrap();
        std::fs::set_permissions(&tmp_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = runtime_dir_from_xdg(&tmp_state, &tmp_xdg_again).unwrap_err();
        assert!(err.body.message.contains("/tmp"));

        let ww_parent = scratch.join("ww-parent");
        std::fs::create_dir(&ww_parent).unwrap();
        std::fs::set_permissions(&ww_parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        let ww_state = ww_parent.join("state");
        std::fs::create_dir(&ww_state).unwrap();
        std::fs::set_permissions(&ww_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tmp_xdg_ww = tmp_scratch.join("xdg-ww");
        std::fs::create_dir(&tmp_xdg_ww).unwrap();
        std::fs::set_permissions(&tmp_xdg_ww, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = runtime_dir_from_xdg(&ww_state, &tmp_xdg_ww).unwrap_err();
        assert!(err.body.message.contains("world-writable"));
    }

    #[test]
    fn tmp_detection_covers_var_tmp_and_dev_shm() {
        assert!(path_is_under_tmp(Path::new("/tmp")));
        assert!(path_is_under_tmp(Path::new("/tmp/imsg-runtime")));
        assert!(path_is_under_tmp(Path::new("/var/tmp")));
        assert!(path_is_under_tmp(Path::new("/var/tmp/imsg-runtime")));
        assert!(path_is_under_tmp(Path::new("/dev/shm")));
        assert!(path_is_under_tmp(Path::new("/dev/shm/imsg-runtime")));
        assert!(!path_is_under_tmp(&shared_test_root()));

        for root in ["/var/tmp", "/dev/shm"] {
            if !path_is_existing_dir_nofollow_final(Path::new(root)) {
                continue;
            }
            let dir = PathBuf::from(root).join(unique_scratch_name("imsgd-tmp-detect"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let err = refuse_grant_dir(&dir).unwrap_err();
            assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
            assert!(
                err.body.message.contains("/tmp"),
                "{}: {}",
                dir.display(),
                err.body.message
            );
            let canon = dir.canonicalize().unwrap();
            assert!(path_is_under_tmp(&canon), "{}", canon.display());

            let link_root = shared_test_root();
            ensure_shared_test_root(&link_root);
            let link = link_root.join(unique_scratch_name("tmp-link"));
            let _guard = TestCleanup(vec![link.clone(), dir.clone()]);
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&dir, &link).unwrap();
            assert!(
                path_is_under_tmp(&link),
                "canonicalized symlink {} must count as under {root}",
                link.display()
            );
            let err = refuse_grant_dir(&link).unwrap_err();
            assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        }
    }

    #[test]
    fn ancestor_metadata_refuses_world_writable_without_sticky_or_foreign_owner() {
        let daemon = 1000;
        refuse_ancestor_meta(0, 0o755, daemon).unwrap();
        refuse_ancestor_meta(daemon, 0o700, daemon).unwrap();
        refuse_ancestor_meta(0, 0o1777, daemon).unwrap();
        let world = refuse_ancestor_meta(daemon, 0o777, daemon).unwrap_err();
        assert!(
            world.body.message.contains("world-writable"),
            "{}",
            world.body.message
        );
        let foreign = refuse_ancestor_meta(daemon + 1, 0o755, daemon).unwrap_err();
        assert!(
            foreign.body.message.contains("owned"),
            "{}",
            foreign.body.message
        );
    }

    #[test]
    fn grant_dir_refuses_world_writable_grandparent() {
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let grand = root.join(unique_scratch_name("ww-grand"));
        let _guard = TestCleanup(vec![grand.clone()]);
        let parent = grand.join("parent");
        let dir = parent.join("state");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&grand, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = refuse_grant_dir(&dir).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(
            err.body.message.contains("world-writable"),
            "{}",
            err.body.message
        );
    }

    #[test]
    fn preview_escape_replaces_c0_del_and_c1() {
        let raw = "ok\u{1b}[31mred\r\u{7f}\u{9b}end\nkeep";
        let escaped = escape_preview_text(raw);
        assert!(!escaped.contains('\u{1b}'), "{escaped:?}");
        assert!(!escaped.contains('\r'), "{escaped:?}");
        assert!(!escaped.contains('\u{7f}'), "{escaped:?}");
        assert!(!escaped.contains('\u{9b}'), "{escaped:?}");
        assert!(escaped.contains('\n'), "{escaped:?}");
        assert!(escaped.contains("keep"), "{escaped:?}");
    }

    #[test]
    fn grant_preview_sanitizes_the_whole_string_once() {
        let draft = serde_json::json!({
            "preview": {
                "recipients": ["tel:+15550100\u{1b}[31m\r"],
                "body": "body\u{1b}[0m\r\u{9b}",
                "subject": "sub\rject\u{1b}",
                "action": "send_message\u{1b}[31m\r\u{9b}",
                "file_ref": "note\r.txt",
                "file_sha256": "abcd\u{1b}[31m\r\u{9b}",
                "caption": "cap\rtion",
                "payload": {"text": "pay\u{1b}[31m\rload\u{9b}"},
                "attachments": [{"name": "att\u{1b}\r\u{9b}.bin", "size": 4}]
            }
        });
        let printed = format_grant_preview(&draft);
        assert!(!printed.as_bytes().contains(&0x1b), "{printed:?}");
        assert!(!printed.contains('\r'), "{printed:?}");
        assert!(!printed.contains('\u{9b}'), "{printed:?}");
        assert!(!printed.contains('\u{7f}'), "{printed:?}");
        assert!(printed.contains("send_message"), "{printed:?}");
        assert!(printed.contains("abcd"), "{printed:?}");
        assert!(printed.contains("payload"), "{printed:?}");
        assert!(
            printed.contains("\"text\":"),
            "payload must be JSON-encoded: {printed:?}"
        );
        let quoted = serde_json::json!({
            "preview": {
                "payload": {"text": "say \"hi\" \\ path"}
            }
        });
        let quoted_printed = format_grant_preview(&quoted);
        let encoded = serde_json::to_string(&quoted["preview"]["payload"]).unwrap();
        assert!(
            quoted_printed.contains(&encoded),
            "payload must use serde_json string encoding: {quoted_printed:?} encoded={encoded}"
        );
        assert!(
            quoted_printed.contains("\\\""),
            "quotes in payload must be JSON-escaped: {quoted_printed:?}"
        );
    }

    #[test]
    fn path_is_under_tmp_fails_closed_when_canonicalize_errors() {
        use std::os::unix::fs::symlink;
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let link = root.join(unique_scratch_name("tmp-canon-loop"));
        let other = root.join(unique_scratch_name("tmp-canon-loop-b"));
        let _guard = TestCleanup(vec![link.clone(), other.clone()]);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&other);
        symlink(&other, &link).unwrap();
        symlink(&link, &other).unwrap();
        assert!(
            path_is_under_tmp(&link),
            "canonicalize failure must be treated as under tmp"
        );
    }

    #[test]
    fn symlink_loop_is_refused_fail_closed() {
        use std::os::unix::fs::symlink;
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let a = root.join(unique_scratch_name("loop-a"));
        let b = root.join(unique_scratch_name("loop-b"));
        let _guard = TestCleanup(vec![a.clone(), b.clone()]);
        let _ = std::fs::remove_file(&a);
        let _ = std::fs::remove_file(&b);
        symlink(&b, &a).unwrap();
        symlink(&a, &b).unwrap();
        let grant_err = refuse_grant_dir(&a).unwrap_err();
        assert_eq!(grant_err.body.code, "IMSG_INVALID_ARGUMENT");
        assert_eq!(grant_err.body.message, "symlink loop in path");
        let ancestor_err = refuse_ancestors(&a).unwrap_err();
        assert_eq!(ancestor_err.body.code, "IMSG_INVALID_ARGUMENT");
        assert_eq!(ancestor_err.body.message, "symlink loop in path");
        let state_err = refuse_state_dir_for_runtime(&a).unwrap_err();
        assert_eq!(state_err.body.message, "symlink loop in path");
        let runtime_err = refuse_unsafe_runtime_dir(&a).unwrap_err();
        assert_eq!(runtime_err.body.message, "symlink loop in path");
    }

    fn assert_production_checks_refuse(path: &Path) {
        let runtime = refuse_unsafe_runtime_dir(path).unwrap_err();
        assert_eq!(
            runtime.body.code,
            "IMSG_INVALID_ARGUMENT",
            "{}",
            path.display()
        );
        let state = refuse_state_dir_for_runtime(path).unwrap_err();
        assert_eq!(
            state.body.code,
            "IMSG_INVALID_ARGUMENT",
            "{}",
            path.display()
        );
        let grant = refuse_grant_dir(path).unwrap_err();
        assert_eq!(
            grant.body.code,
            "IMSG_INVALID_ARGUMENT",
            "{}",
            path.display()
        );
        let ancestors = refuse_ancestors(path).unwrap_err();
        assert_eq!(
            ancestors.body.code,
            "IMSG_INVALID_ARGUMENT",
            "{}",
            path.display()
        );
    }

    #[test]
    fn private_tmp_literals_are_refused_by_production_checks() {
        for path in [
            "/private/tmp",
            "/private/tmp/imsg-runtime",
            "/private/var/tmp",
            "/private/var/tmp/imsg-runtime",
        ] {
            let path = Path::new(path);
            assert!(path_is_under_tmp(path), "{}", path.display());
            assert_production_checks_refuse(path);
            let grant = refuse_grant_dir(path).unwrap_err();
            assert!(
                grant.body.message.contains("/tmp"),
                "{}: {}",
                path.display(),
                grant.body.message
            );
            let ancestors = refuse_ancestors(path).unwrap_err();
            assert!(
                ancestors.body.message.contains("/tmp"),
                "{}: {}",
                path.display(),
                ancestors.body.message
            );
        }
    }

    #[test]
    fn symlinks_into_private_tmp_are_refused_by_production_checks() {
        use std::os::unix::fs::symlink;
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let tmp_link = root.join(unique_scratch_name("private-tmp"));
        let var_link = root.join(unique_scratch_name("private-var-tmp"));
        let _guard = TestCleanup(vec![tmp_link.clone(), var_link.clone()]);
        let _ = std::fs::remove_file(&tmp_link);
        let _ = std::fs::remove_file(&var_link);
        symlink("/private/tmp", &tmp_link).unwrap();
        symlink("/private/var/tmp", &var_link).unwrap();
        for (link, target) in [(&tmp_link, "/private/tmp"), (&var_link, "/private/var/tmp")] {
            let before = snapshot_symlink_target(Path::new(target));
            assert_production_checks_refuse(link);
            let grant = refuse_grant_dir(link).unwrap_err();
            assert_eq!(grant.body.code, "IMSG_INVALID_ARGUMENT");
            assert!(!grant.body.retryable, "{}", link.display());
            let state = refuse_state_dir_for_runtime(link).unwrap_err();
            assert_eq!(state.body.code, "IMSG_INVALID_ARGUMENT");
            assert!(!state.body.retryable, "{}", link.display());
            let runtime = refuse_unsafe_runtime_dir(link).unwrap_err();
            assert_eq!(runtime.body.code, "IMSG_INVALID_ARGUMENT");
            assert!(!runtime.body.retryable, "{}", link.display());
            if std::fs::symlink_metadata(target).is_ok() {
                assert_eq!(
                    grant.body.message,
                    "grant directory must not be under /tmp",
                    "{} -> {target}",
                    link.display()
                );
                assert_eq!(
                    state.body.message,
                    "state directory must not be under /tmp",
                    "{} -> {target}",
                    link.display()
                );
                assert_eq!(
                    runtime.body.message,
                    "runtime directory must not be under /tmp",
                    "{} -> {target}",
                    link.display()
                );
            } else {
                assert_eq!(
                    grant.body.message,
                    "grant directory must be a real directory",
                    "{} -> {target}",
                    link.display()
                );
                let canon_msg = format!(
                    "canonicalize {}: No such file or directory (os error 2)",
                    link.display()
                );
                assert_eq!(
                    state.body.message,
                    canon_msg,
                    "{} -> {target}",
                    link.display()
                );
                assert_eq!(
                    runtime.body.message,
                    canon_msg,
                    "{} -> {target}",
                    link.display()
                );
            }
            assert_symlink_refusal_created_nothing(link, Path::new(target), &before);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_tmp_canonicalizes_to_private_tmp_and_is_refused() {
        for (raw, private) in [("/tmp", "/private/tmp"), ("/var/tmp", "/private/var/tmp")] {
            let canon = Path::new(raw)
                .canonicalize()
                .expect("canonicalize tmp root");
            assert!(
                canon == Path::new(private) || canon.starts_with(format!("{private}/")),
                "{} -> {}",
                raw,
                canon.display()
            );
            assert!(path_is_under_tmp(Path::new(raw)));
            assert!(path_is_under_tmp(&canon));
            assert_production_checks_refuse(Path::new(raw));
            assert_production_checks_refuse(&canon);
        }
    }

    fn path_is_existing_dir_nofollow_final(path: &Path) -> bool {
        std::fs::symlink_metadata(path)
            .map(|meta| meta.is_dir())
            .unwrap_or(false)
    }

    struct TargetSnapshot {
        children: [bool; 3],
    }

    const REFUSAL_CHILD_NAMES: [&str; 3] = ["run", "imsgd-send-grant.json", ".imsg.lock"];

    fn snapshot_symlink_target(target: &Path) -> TargetSnapshot {
        let mut children = [false; 3];
        for (idx, name) in REFUSAL_CHILD_NAMES.iter().enumerate() {
            children[idx] = std::fs::symlink_metadata(target.join(name)).is_ok();
        }
        TargetSnapshot { children }
    }

    fn assert_symlink_refusal_created_nothing(link: &Path, target: &Path, before: &TargetSnapshot) {
        let meta = std::fs::symlink_metadata(link).unwrap_or_else(|err| {
            panic!("{} must remain a symlink: {err}", link.display());
        });
        assert!(
            meta.file_type().is_symlink(),
            "{} must remain a symlink",
            link.display()
        );
        for (idx, name) in REFUSAL_CHILD_NAMES.iter().enumerate() {
            let child = target.join(name);
            match std::fs::symlink_metadata(&child) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    assert!(!before.children[idx], "refusal removed {}", child.display());
                }
                Ok(_) => {
                    assert!(
                        before.children[idx],
                        "refusal must not create {}",
                        child.display()
                    );
                }
                Err(err) => panic!("stat {}: {err}", child.display()),
            }
        }
    }

    struct TestCleanup(Vec<PathBuf>);

    impl Drop for TestCleanup {
        fn drop(&mut self) {
            for path in &self.0 {
                let is_symlink = std::fs::symlink_metadata(path)
                    .map(|meta| meta.file_type().is_symlink())
                    .unwrap_or(false);
                if is_symlink {
                    let _ = std::fs::remove_file(path);
                    continue;
                }
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::remove_file(path);
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }

    #[test]
    fn preview_escape_renders_each_bidi_and_separator_class() {
        let classes: &[(&str, char)] = &[
            ("bidi-202a-202e", '\u{202A}'),
            ("bidi-202a-202e", '\u{202E}'),
            ("isolate-2066-2069", '\u{2066}'),
            ("isolate-2066-2069", '\u{2069}'),
            ("mark-200e", '\u{200E}'),
            ("mark-200f", '\u{200F}'),
            ("mark-061c", '\u{061C}'),
            ("zwsp-200b", '\u{200B}'),
            ("zwnj-200c", '\u{200C}'),
            ("zwj-200d", '\u{200D}'),
            ("wj-2060", '\u{2060}'),
            ("bom-feff", '\u{FEFF}'),
            ("sep-2028", '\u{2028}'),
            ("sep-2029", '\u{2029}'),
        ];
        for (class, ch) in classes {
            let raw = format!("left{ch}right");
            let escaped = escape_preview_text(&raw);
            assert!(!escaped.contains(*ch), "{class}: {escaped:?}");
            let visible = format!("\\u{{{:04X}}}", *ch as u32);
            assert!(escaped.contains(&visible), "{class}: {escaped:?}");
        }
        let draft = serde_json::json!({
            "preview": {
                "action": "send\u{202E}message",
                "payload": {"text": "pay\u{2066}load\u{2028}"}
            }
        });
        let printed = format_grant_preview(&draft);
        assert!(!printed.contains('\u{202E}'), "{printed:?}");
        assert!(!printed.contains('\u{2066}'), "{printed:?}");
        assert!(!printed.contains('\u{2028}'), "{printed:?}");
        assert!(printed.contains("\\u{202E}"), "{printed:?}");
        assert!(printed.contains("\\u{2066}"), "{printed:?}");
        assert!(printed.contains("\\u{2028}"), "{printed:?}");
    }

    #[test]
    fn ancestor_steps_fail_closed_on_injected_errors() {
        let daemon = 1000;
        refuse_ancestor_steps(
            &[
                AncestorStep::NotFound,
                AncestorStep::Verified {
                    uid: 0,
                    mode: 0o755,
                },
            ],
            daemon,
        )
        .unwrap();
        let denied = refuse_ancestor_steps(&[AncestorStep::PermissionDenied], daemon).unwrap_err();
        assert!(denied.body.message.contains("permission denied"));
        let canon = refuse_ancestor_steps(&[AncestorStep::CanonicalizeFailed], daemon).unwrap_err();
        assert!(canon.body.message.contains("canonicalize"));
        let none = refuse_ancestor_steps(&[AncestorStep::NotFound], daemon).unwrap_err();
        assert!(none.body.message.contains("no ancestor"));
        let empty = refuse_ancestor_steps(&[], daemon).unwrap_err();
        assert!(empty.body.message.contains("no ancestor"));
    }

    #[test]
    fn refuse_ancestors_fails_closed_on_permission_and_canonicalize_errors() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let parent = root.join(unique_scratch_name("anc-deny"));
        let dangling = root.join(unique_scratch_name("anc-dangle"));
        let _guard = TestCleanup(vec![parent.clone(), dangling.clone()]);
        let child = parent.join("state");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = refuse_ancestors(&child);
        let denied = denied.unwrap_err();
        assert_eq!(denied.body.code, "IMSG_INVALID_ARGUMENT");

        let _ = std::fs::remove_file(&dangling);
        symlink(root.join("missing-ancestor-target"), &dangling).unwrap();
        let canon_err = refuse_ancestors(&dangling).unwrap_err();
        assert_eq!(canon_err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(
            canon_err.body.message.contains("canonicalize"),
            "{}",
            canon_err.body.message
        );
    }

    fn assert_os_purged_refusal(err: &crate::error::DaemonError, path: &Path, message: &str) {
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT", "{}", path.display());
        assert!(!err.body.retryable, "{}", path.display());
        assert_eq!(err.body.message, message, "{}", path.display());
    }

    fn assert_os_purged_production_checks(path: &Path) {
        let state = refuse_state_dir_for_runtime(path).unwrap_err();
        assert_os_purged_refusal(&state, path, OS_PURGED_TEMP_STATE_MESSAGE);
        let runtime = refuse_unsafe_runtime_dir(path).unwrap_err();
        assert_os_purged_refusal(&runtime, path, OS_PURGED_TEMP_RUNTIME_MESSAGE);
        let grant = refuse_grant_dir(path).unwrap_err();
        assert_eq!(
            grant.body.code,
            "IMSG_INVALID_ARGUMENT",
            "{}",
            path.display()
        );
        assert!(!grant.body.retryable, "{}", path.display());
        let grant_ready = std::fs::symlink_metadata(path)
            .ok()
            .filter(|meta| meta.is_dir() && !meta.file_type().is_symlink())
            .is_some_and(|meta| meta.permissions().mode() & 0o777 == 0o700);
        if std::fs::symlink_metadata(path).is_err() || grant_ready {
            assert_os_purged_refusal(&grant, path, OS_PURGED_TEMP_GRANT_MESSAGE);
        }
    }

    #[test]
    fn os_purged_temp_literals_are_refused() {
        for path in [
            "/var/folders",
            "/var/folders/zz/imsg-os-purged",
            "/private/var/folders",
            "/private/var/folders/zz/imsg-os-purged",
        ] {
            let path = Path::new(path);
            assert!(path_is_os_purged_temp(path), "{}", path.display());
            assert!(
                !path_is_under_tmp(path) || path_is_os_purged_temp(path),
                "{}",
                path.display()
            );
            let created_before = std::fs::symlink_metadata(path).is_ok();
            assert_os_purged_production_checks(path);
            assert_eq!(
                std::fs::symlink_metadata(path).is_ok(),
                created_before,
                "refusal must not create {}",
                path.display()
            );
        }
        assert!(!path_is_os_purged_temp(&shared_test_root()));
    }

    #[test]
    fn os_purged_temp_symlinks_are_refused_without_creating_dirs() {
        use std::os::unix::fs::symlink;
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let folders_link = root.join(unique_scratch_name("var-folders-link"));
        let private_link = root.join(unique_scratch_name("private-var-folders-link"));
        let _guard = TestCleanup(vec![folders_link.clone(), private_link.clone()]);
        let _ = std::fs::remove_file(&folders_link);
        let _ = std::fs::remove_file(&private_link);
        symlink("/var/folders", &folders_link).unwrap();
        symlink("/private/var/folders", &private_link).unwrap();
        for (link, target) in [
            (&folders_link, "/var/folders"),
            (&private_link, "/private/var/folders"),
        ] {
            let before = snapshot_symlink_target(Path::new(target));
            assert!(path_is_os_purged_temp(link), "{}", link.display());
            assert_os_purged_production_checks(link);
            let grant = refuse_grant_dir(link).unwrap_err();
            assert_os_purged_refusal(&grant, link, OS_PURGED_TEMP_GRANT_MESSAGE);
            assert_symlink_refusal_created_nothing(link, Path::new(target), &before);
        }
    }

    #[test]
    fn path_is_os_purged_temp_fails_closed_when_canonicalize_errors() {
        use std::os::unix::fs::symlink;
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let link = root.join(unique_scratch_name("os-purged-canon-loop"));
        let other = root.join(unique_scratch_name("os-purged-canon-loop-b"));
        let _guard = TestCleanup(vec![link.clone(), other.clone()]);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&other);
        symlink(&other, &link).unwrap();
        symlink(&link, &other).unwrap();
        assert!(
            path_is_os_purged_temp(&link),
            "canonicalize failure must be treated as OS-purged temp"
        );
        let err = refuse_state_dir_for_runtime(&link).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(!err.body.retryable);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn linux_injected_temp_root_is_refused_without_mutating_tmpdir() {
        let before = std::env::var_os("TMPDIR");
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let injected = root.join(unique_scratch_name("injected-temp-root"));
        let _guard = TestCleanup(vec![injected.clone()]);
        std::fs::create_dir(&injected).unwrap();
        std::fs::set_permissions(&injected, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = injected.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(path_is_os_purged_temp_with_root(&state, &injected));
        assert!(!path_is_os_purged_temp(&state));

        TEST_TEMP_ROOT.with(|slot| *slot.borrow_mut() = Some(injected.clone()));
        struct ClearOverride;
        impl Drop for ClearOverride {
            fn drop(&mut self) {
                TEST_TEMP_ROOT.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _clear = ClearOverride;
        assert!(path_is_os_purged_temp(&state));
        assert_os_purged_production_checks(&state);
        assert!(
            path_is_existing_dir_nofollow_final(&state),
            "refusal must not remove the existing dir"
        );
        assert_eq!(std::env::var_os("TMPDIR"), before);
    }

    #[test]
    fn missing_dir_under_injected_temp_root_is_refused_without_creating_it() {
        use std::os::unix::fs::symlink;
        let tmpdir_before = std::env::var_os("TMPDIR");
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        let injected = root.join(unique_scratch_name("injected-temp-missing"));
        let link = root.join(unique_scratch_name("injected-temp-missing-link"));
        let _guard = TestCleanup(vec![injected.clone(), link.clone()]);
        std::fs::create_dir(&injected).unwrap();
        std::fs::set_permissions(&injected, std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing = injected.join("not-yet-created-state");
        let runtime = root.join(unique_scratch_name("injected-temp-missing-run"));
        let _runtime_guard = TestCleanup(vec![runtime.clone()]);
        let _ = std::fs::remove_file(&link);
        symlink(&injected, &link).unwrap();
        let missing_via_link = link.join("not-yet-created-via-link");

        set_test_temp_root(Some(injected.clone()));
        struct ClearOverride;
        impl Drop for ClearOverride {
            fn drop(&mut self) {
                set_test_temp_root(None);
            }
        }
        let _clear = ClearOverride;

        assert!(std::fs::symlink_metadata(&missing).is_err());
        assert!(path_is_os_purged_temp(&missing));
        let err = refuse_state_dir_for_runtime(&missing).unwrap_err();
        assert_os_purged_refusal(&err, &missing, OS_PURGED_TEMP_STATE_MESSAGE);
        assert!(
            std::fs::symlink_metadata(&missing).is_err(),
            "refusal must not create {}",
            missing.display()
        );

        let start_err = match crate::daemon::Daemon::start(crate::daemon::DaemonConfig {
            state_dir: missing.clone(),
            runtime_dir: runtime.clone(),
            mock: true,
        }) {
            Ok(_) => panic!("missing state dir under injected temp must be refused"),
            Err(err) => err,
        };
        assert_os_purged_refusal(&start_err, &missing, OS_PURGED_TEMP_STATE_MESSAGE);
        assert!(
            std::fs::symlink_metadata(&missing).is_err(),
            "daemon start must not create {}",
            missing.display()
        );

        assert!(std::fs::symlink_metadata(&missing_via_link).is_err());
        assert!(path_is_os_purged_temp(&missing_via_link));
        let link_err = refuse_state_dir_for_runtime(&missing_via_link).unwrap_err();
        assert_os_purged_refusal(&link_err, &missing_via_link, OS_PURGED_TEMP_STATE_MESSAGE);
        assert!(
            std::fs::symlink_metadata(&missing_via_link).is_err(),
            "refusal must not create {}",
            missing_via_link.display()
        );

        let missing_runtime = injected.join("not-yet-created-runtime");
        assert!(std::fs::symlink_metadata(&missing_runtime).is_err());
        assert!(path_is_os_purged_temp(&missing_runtime));
        let runtime_err = refuse_unsafe_runtime_dir(&missing_runtime).unwrap_err();
        assert_os_purged_refusal(
            &runtime_err,
            &missing_runtime,
            OS_PURGED_TEMP_RUNTIME_MESSAGE,
        );
        assert!(
            std::fs::symlink_metadata(&missing_runtime).is_err(),
            "refusal must not create {}",
            missing_runtime.display()
        );

        let missing_grant = injected.join("not-yet-created-grant");
        assert!(std::fs::symlink_metadata(&missing_grant).is_err());
        assert!(path_is_os_purged_temp(&missing_grant));
        let grant_err = refuse_grant_dir(&missing_grant).unwrap_err();
        assert_os_purged_refusal(&grant_err, &missing_grant, OS_PURGED_TEMP_GRANT_MESSAGE);
        assert!(
            std::fs::symlink_metadata(&missing_grant).is_err(),
            "refusal must not create {}",
            missing_grant.display()
        );

        let missing_runtime_via_link = link.join("not-yet-created-runtime-via-link");
        let runtime_link_err = refuse_unsafe_runtime_dir(&missing_runtime_via_link).unwrap_err();
        assert_os_purged_refusal(
            &runtime_link_err,
            &missing_runtime_via_link,
            OS_PURGED_TEMP_RUNTIME_MESSAGE,
        );
        assert!(
            std::fs::symlink_metadata(&missing_runtime_via_link).is_err(),
            "refusal must not create {}",
            missing_runtime_via_link.display()
        );

        let missing_grant_via_link = link.join("not-yet-created-grant-via-link");
        let grant_link_err = refuse_grant_dir(&missing_grant_via_link).unwrap_err();
        assert_os_purged_refusal(
            &grant_link_err,
            &missing_grant_via_link,
            OS_PURGED_TEMP_GRANT_MESSAGE,
        );
        assert!(
            std::fs::symlink_metadata(&missing_grant_via_link).is_err(),
            "refusal must not create {}",
            missing_grant_via_link.display()
        );

        let ok_state = root.join(unique_scratch_name("injected-temp-missing-ok-state"));
        let _ok_state_guard = TestCleanup(vec![ok_state.clone()]);
        std::fs::create_dir(&ok_state).unwrap();
        std::fs::set_permissions(&ok_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let start_runtime_err = match crate::daemon::Daemon::start(crate::daemon::DaemonConfig {
            state_dir: ok_state.clone(),
            runtime_dir: missing_runtime.clone(),
            mock: true,
        }) {
            Ok(_) => panic!("missing runtime dir under injected temp must be refused"),
            Err(err) => err,
        };
        assert_os_purged_refusal(
            &start_runtime_err,
            &missing_runtime,
            OS_PURGED_TEMP_RUNTIME_MESSAGE,
        );
        assert!(
            std::fs::symlink_metadata(&missing_runtime).is_err(),
            "daemon start must not create {}",
            missing_runtime.display()
        );
        assert_eq!(std::env::var_os("TMPDIR"), tmpdir_before);
    }

    #[test]
    fn degenerate_temp_roots_are_skipped_but_var_folders_stays() {
        let home_state = shared_test_root().join("degenerate-home-state");
        for raw in ["", "/", "relative-tmp"] {
            let root = Path::new(raw);
            assert!(
                !path_is_os_purged_temp_with_root(&home_state, root),
                "degenerate temp root {raw:?} must not refuse {}",
                home_state.display()
            );
            assert!(
                path_is_os_purged_temp_with_root(Path::new("/var/folders/zz/imsg"), root),
                "degenerate temp root {raw:?} must still refuse /var/folders"
            );
            assert!(
                path_is_os_purged_temp_with_root(Path::new("/private/var/folders/zz/imsg"), root),
                "degenerate temp root {raw:?} must still refuse /private/var/folders"
            );
        }
        let usable = shared_test_root().join("usable-temp-root");
        assert!(path_is_os_purged_temp_with_root(
            &usable.join("state"),
            &usable
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_var_folders_canonicalizes_and_is_refused() {
        for raw in ["/var/folders", "/private/var/folders"] {
            if std::fs::symlink_metadata(raw).is_err() {
                continue;
            }
            let canon = Path::new(raw).canonicalize().expect("canonicalize folders");
            assert!(path_is_os_purged_temp(Path::new(raw)));
            assert!(path_is_os_purged_temp(&canon));
            assert_os_purged_production_checks(Path::new(raw));
            assert_os_purged_production_checks(&canon);
        }
        let temp = std::env::temp_dir();
        assert!(path_is_os_purged_temp(&temp), "{}", temp.display());
        let canon_temp = temp.canonicalize().unwrap_or(temp.clone());
        assert!(
            path_is_os_purged_temp(&canon_temp),
            "{}",
            canon_temp.display()
        );
    }
}
