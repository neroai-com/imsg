//! Long-lived account daemon: state lock, JSON-RPC, guards, approvals.

use crate::approvals::ApprovalStore;
use crate::backend::{
    client_has_valid_session, client_needs_2fa, hardware_serial, ids_cert_present,
    read_default_handle, AccountBackend, MockBackend, ProductionBackend, RenewalRegistrar,
};
use crate::error::{not_configured, operator_cli, DaemonError, Result};
use crate::eventlog::EventLog;
use crate::handles::normalize_handle;
use crate::paths::{
    confine_to_dir, ensure_dir_0700, inbox_dir, outbox_dir, refuse_git_work_tree, refuse_grant_dir,
    resolve_runtime_dir, resolve_state_dir, sanitize_filename, socket_path, unix_now_secs,
    validate_baa_url_if_configured, verify_secret_modes,
};
use crate::peercred::authorize_peer;
use crate::redact::{conversation_json, message_json, scrub};
use imsg::store::{AttemptLedger, LocalStore, StateDirLock};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_LINE: usize = 1024 * 1024;

/// How the daemon is started.
#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub mock: bool,
}

impl DaemonConfig {
    pub fn from_env(mock: bool) -> Result<Self> {
        let state_dir = resolve_state_dir()?;
        let runtime_dir = resolve_runtime_dir(&state_dir)?;
        Ok(Self {
            state_dir,
            runtime_dir,
            mock,
        })
    }
}

struct Inner {
    store: LocalStore,
    events: EventLog,
    approvals: ApprovalStore,
    backend: Box<dyn AccountBackend>,
    renewal: Box<dyn RenewalRegistrar>,
    blocked: bool,
}

/// Running daemon. Dropping it releases the state lock and removes the socket.
pub struct Daemon {
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
    _lock: StateDirLock,
    inner: Arc<Mutex<Inner>>,
    stop: Arc<AtomicBool>,
}

impl Daemon {
    /// Bind the daemon. Fails if another owner holds [`StateDirLock`].
    pub fn start(config: DaemonConfig) -> Result<Self> {
        refuse_git_work_tree(&config.state_dir)?;
        crate::paths::refuse_state_dir_for_runtime(&config.state_dir)?;
        if config.state_dir.exists() {
            refuse_grant_dir(&config.state_dir)?;
        }
        // refuse_state_dir_for_runtime already canonicalized the nearest
        // existing ancestor for a missing state dir, so create cannot land
        // under the OS-purged temp area.
        ensure_dir_0700(&config.state_dir)?;
        refuse_grant_dir(&config.state_dir)?;
        crate::paths::refuse_state_dir_for_runtime(&config.state_dir)?;
        let lock = StateDirLock::acquire(&config.state_dir)
            .map_err(|e| DaemonError::new("IMSG_STATE_LOCKED", e.to_string(), false))?;
        let purged = purge_stale_grant_files(&config.state_dir)?;
        if purged > 0 {
            eprintln!("imsgd: purged {purged} stale grant files");
        }
        verify_secret_modes(&config.state_dir)?;
        validate_baa_url_if_configured(&config.state_dir)?;
        crate::paths::refuse_unsafe_runtime_dir(&config.runtime_dir)?;
        ensure_dir_0700(&config.runtime_dir)?;
        crate::paths::refuse_unsafe_runtime_dir(&config.runtime_dir)?;
        crate::paths::refuse_ancestors(&config.runtime_dir)?;
        let sock = socket_path(&config.runtime_dir);
        if sock.exists() {
            let _ = std::fs::remove_file(&sock);
        }
        let store = LocalStore::open(&config.state_dir)
            .map_err(|e| DaemonError::new("IMSG_NOT_CONFIGURED", e.to_string(), false))?;
        let events = EventLog::open(&config.state_dir)?;
        let (backend, renewal): (Box<dyn AccountBackend>, Box<dyn RenewalRegistrar>) =
            if config.mock {
                (Box::new(MockBackend::new()), Box::new(MockBackend::new()))
            } else {
                (
                    Box::new(ProductionBackend::new()),
                    Box::new(ProductionBackend::new()),
                )
            };
        Ok(Self {
            state_dir: config.state_dir,
            runtime_dir: config.runtime_dir,
            socket_path: sock,
            _lock: lock,
            inner: Arc::new(Mutex::new(Inner {
                store,
                events,
                approvals: ApprovalStore::default(),
                backend,
                renewal,
                blocked: false,
            })),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Serve until `stop` is set. Used by the binary.
    pub fn serve_forever(&self) -> Result<()> {
        set_socket_umask();
        let listener = UnixListener::bind(&self.socket_path).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("listen: {e}"), false)
        })?;
        std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    format!("chmod 0600 socket: {e}"),
                    false,
                )
            })?;
        listener
            .set_nonblocking(true)
            .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
        while !self.stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let inner = Arc::clone(&self.inner);
                    let state_dir = self.state_dir.clone();
                    std::thread::spawn(move || {
                        let _ = handle_client(stream, inner, &state_dir);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        Ok(())
    }

    /// Serve on a background thread. Tests use this.
    pub fn serve_background(&self) -> std::thread::JoinHandle<()> {
        let listener_path = self.socket_path.clone();
        let inner = Arc::clone(&self.inner);
        let state_dir = self.state_dir.clone();
        let stop = Arc::clone(&self.stop);
        std::thread::spawn(move || {
            set_socket_umask();
            let listener = match UnixListener::bind(&listener_path) {
                Ok(l) => l,
                Err(_) => {
                    let _ = std::fs::remove_file(&listener_path);
                    match UnixListener::bind(&listener_path) {
                        Ok(l) => l,
                        Err(_) => return,
                    }
                }
            };
            if std::fs::set_permissions(&listener_path, std::fs::Permissions::from_mode(0o600))
                .is_err()
            {
                return;
            }
            let _ = listener.set_nonblocking(true);
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let inner = Arc::clone(&inner);
                        let state_dir = state_dir.clone();
                        std::thread::spawn(move || {
                            let _ = handle_client(stream, inner, &state_dir);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Direct in-process RPC. Sets `operator_channel`, so this is test-only.
    #[cfg(test)]
    pub(crate) fn call(&self, method: &str, params: Value) -> Result<Value> {
        let mut inner = self.inner.lock().map_err(|_| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", "daemon lock poisoned", false)
        })?;
        dispatch(&mut inner, &self.state_dir, method, params, true)
    }

    pub fn mock_login_calls(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.backend.login_calls())
            .unwrap_or(0)
    }

    pub fn mock_register_calls(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.backend.register_calls())
            .unwrap_or(0)
    }

    pub fn mock_sends(&self) -> Vec<crate::backend::SendRecord> {
        self.inner
            .lock()
            .map(|g| g.backend.send_records())
            .unwrap_or_default()
    }

    /// Mark the mock courier unavailable so send paths fail closed.
    /// Test-only: integration tests cannot call this; unit tests can.
    #[cfg(test)]
    pub(crate) fn set_courier_available(&self, available: bool) {
        if let Ok(inner) = self.inner.lock() {
            inner.backend.set_courier_available(available);
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn handle_client(stream: UnixStream, inner: Arc<Mutex<Inner>>, state_dir: &Path) -> Result<()> {
    authorize_peer(&stream)?;
    let _ = stream.set_nonblocking(false);
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?,
    );
    let mut writer = stream;
    loop {
        let mut line = String::new();
        let n = read_capped_line(&mut reader, &mut line)
            .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_LINE {
            let resp = rpc_error(Value::Null, -32600, "request too large");
            let _ = writeln!(writer, "{resp}");
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_rpc_value(&inner, state_dir, req),
            Err(_) => rpc_error(Value::Null, -32700, "parse error"),
        };
        if writeln!(writer, "{response}").is_err() {
            break;
        }
    }
    Ok(())
}

fn handle_rpc_value(inner: &Arc<Mutex<Inner>>, state_dir: &Path, req: Value) -> String {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return rpc_error(id, -32600, "invalid json-rpc");
    }
    let mut guard = match inner.lock() {
        Ok(g) => g,
        Err(_) => return rpc_error(id, -32603, "daemon lock poisoned"),
    };
    match dispatch(&mut guard, state_dir, method, params, false) {
        Ok(result) => json!({"jsonrpc":"2.0","id": id, "result": scrub(result)}).to_string(),
        Err(err) => json!({
            "jsonrpc":"2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": err.body.message,
                "data": err.to_json()
            }
        })
        .to_string(),
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({"jsonrpc":"2.0","id": id, "error": {"code": code, "message": message}}).to_string()
}

fn dispatch(
    inner: &mut Inner,
    state_dir: &Path,
    method: &str,
    params: Value,
    operator_channel: bool,
) -> Result<Value> {
    reject_secret_args(&params)?;
    match method {
        "hello" => Ok(json!({
            "protocol": "imsgd-1",
            "version": env!("CARGO_PKG_VERSION"),
            "stdin_is_terminal": crate::tty::stdin_is_terminal(),
        })),
        "doctor" => doctor(state_dir),
        "status" => status(inner, state_dir),
        "handles" => inner.backend.handles(state_dir),
        "query_peer" => {
            let handle = required_str(&params, "handle")?;
            let mut out = inner.backend.query_peer(state_dir, handle)?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("kt_verified".into(), Value::Null);
            }
            Ok(out)
        }
        "list_chats" => list_chats(inner, &params),
        "history" => history(inner, &params),
        "get_message" => get_message(inner, &params),
        "verify" => verify(inner, state_dir, &params),
        "guard_status" => guard_status(state_dir),
        "events.since" | "imsg_events_since" => events_since(inner, &params),
        "prepare_send" => prepare_send(inner, state_dir, &params),
        "get_draft" => get_draft(inner, state_dir, &params),
        "request_approval" => request_approval(inner, &params),
        "operator.grant_send" => grant_send(inner, state_dir, &params, operator_channel),
        "send_message" => send_message(inner, state_dir, &params),
        "send_attachment" => send_attachment(inner, state_dir, &params),
        "react" | "edit_message" | "unsend_message" | "group_rename" | "group_participants"
        | "group_photo" => approved_mutation(inner, state_dir, method, &params),
        "send_receipt" => send_receipt(inner, &params),
        "typing" => typing(inner, &params),
        "mark_chat_read" => mark_chat_read(inner, &params),
        "download_attachment" => download_attachment(inner, state_dir, &params),
        "operator.login" => operator_login(inner, state_dir, &params, operator_channel),
        "operator.register" => operator_register(inner, state_dir, &params, operator_channel),
        "operator.twofa" => operator_twofa(inner, state_dir, operator_channel),
        "operator.renew" => operator_renew(inner, state_dir, operator_channel),
        "operator.provision"
        | "operator.auth_cert"
        | "operator.import_push"
        | "imsg_operator_provision"
        | "imsg_operator_login_begin"
        | "imsg_operator_auth_cert"
        | "imsg_operator_import_push"
        | "imsg_operator_register"
        | "imsg_operator_renew" => Err(operator_cli(method)),
        other => Err(DaemonError::invalid(format!("unknown method {other}"))),
    }
}

fn reject_secret_args(params: &Value) -> Result<()> {
    let keys = crate::redact::secret_keys_in(params);
    if keys.is_empty() {
        return Ok(());
    }
    Err(DaemonError::new(
        "IMSG_INVALID_ARGUMENT",
        "Apple passwords, 2FA codes, tokens, and key material are not accepted as arguments",
        false,
    ))
}

fn required_str<'a>(params: &'a Value, key: &str) -> Result<&'a str> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DaemonError::invalid(format!("missing {key}")))
}

fn doctor(state_dir: &Path) -> Result<Value> {
    let mut checks = Vec::new();
    let mut missing = 0u32;
    let mut push = |name: &str, ok: bool, detail: &str| {
        if !ok {
            missing += 1;
        }
        checks.push(json!({
            "name": name,
            "status": if ok { "ok" } else { "missing" },
            "detail": detail,
        }));
    };
    push(
        "device",
        state_dir.join("device.json").exists(),
        "device identity",
    );
    push(
        "anisette",
        state_dir.join("direct-state.json").exists(),
        "ClearADI state",
    );
    push(
        "session",
        client_has_valid_session(state_dir),
        if client_needs_2fa(state_dir) {
            "session pending 2FA"
        } else {
            "Apple ID session"
        },
    );
    push(
        "ids_auth",
        state_dir.join("ids_auth.json").exists(),
        "IDS auth certificate present",
    );
    push(
        "push_identity",
        state_dir.join("push_identity.json").exists(),
        "APNs push identity present",
    );
    let cert_ok = ids_cert_present(state_dir);
    let cert_detail = ids_cert_detail(state_dir);
    push("ids_cert", cert_ok, &cert_detail);
    push(
        "ngm",
        state_dir.join("ngm_identity.json").exists(),
        "PQ3/NGM identity",
    );
    push(
        "default_handle",
        read_default_handle(state_dir).is_some(),
        "default handle configured",
    );
    Ok(json!({
        "ready": missing == 0,
        "checks": checks,
        "exit_equivalent": if missing == 0 { 0 } else { 1 },
        "kt_verified": Value::Null,
    }))
}

fn ids_cert_detail(state_dir: &Path) -> String {
    let Ok(cert) = std::fs::read(state_dir.join("ids_cert.der")) else {
        return "IDS registration certificate missing".into();
    };
    match imsg::csr::cert_validity_unix(&cert) {
        Ok((_, na)) => {
            let now = unix_now_secs();
            if na > now {
                format!("valid for {}d", (na - now) / 86_400)
            } else {
                "expired".into()
            }
        }
        Err(_) => "present".into(),
    }
}

fn lifecycle_state(state_dir: &Path, blocked: bool) -> &'static str {
    if blocked {
        return "blocked";
    }
    if !state_dir.join("direct-state.json").exists() {
        return "unprovisioned";
    }
    if client_needs_2fa(state_dir) {
        return "needs_2fa";
    }
    if !client_has_valid_session(state_dir) {
        return "provisioned";
    }
    if !state_dir.join("ids_auth.json").exists() {
        return "signed_in";
    }
    if !state_dir.join("push_identity.json").exists() {
        return "signed_in";
    }
    if !ids_cert_present(state_dir) {
        return "push_ready";
    }
    if let Ok(cert) = std::fs::read(state_dir.join("ids_cert.der")) {
        if let Ok((_, na)) = imsg::csr::cert_validity_unix(&cert) {
            if na <= unix_now_secs().saturating_add(7 * 86_400) {
                return "renewal_due";
            }
        }
    }
    "registered"
}

fn status(inner: &Inner, state_dir: &Path) -> Result<Value> {
    let schedule = inner.store.registration_schedule();
    Ok(json!({
        "lifecycle_state": lifecycle_state(state_dir, inner.blocked),
        "courier": inner.backend.courier_state(),
        "default_handle_set": read_default_handle(state_dir).is_some(),
        "registration_expires_at": schedule.map(|(_, renew)| renew),
        "renew_at": schedule.map(|(_, renew)| renew),
        "store_message_count": inner.store.message_count(),
        "kt_verified": Value::Null,
    }))
}

fn list_chats(inner: &Inner, params: &Value) -> Result<Value> {
    let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
    let unread_only = params
        .get("unread_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut chats: Vec<Value> = inner
        .store
        .conversations()
        .into_iter()
        .filter(|c| !unread_only || c.unread_count > 0)
        .map(conversation_json)
        .collect();
    chats.truncate(limit);
    Ok(json!({ "chats": chats }))
}

fn history(inner: &Inner, params: &Value) -> Result<Value> {
    let chat_id = required_str(params, "chat_id")?;
    let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
    let before = params.get("before_ns").and_then(|v| v.as_u64());
    let mut msgs: Vec<Value> = inner
        .store
        .messages_for_chat(chat_id)
        .into_iter()
        .filter(|m| {
            before
                .map(|b| m.timestamp_ns.unwrap_or(0) < b)
                .unwrap_or(true)
        })
        .map(message_json)
        .collect();
    if msgs.len() > limit {
        msgs = msgs.split_off(msgs.len() - limit);
    }
    Ok(json!({ "messages": msgs }))
}

fn get_message(inner: &Inner, params: &Value) -> Result<Value> {
    let guid = required_str(params, "guid")?;
    Ok(match inner.store.get_message(guid) {
        Some(m) => message_json(m),
        None => Value::Null,
    })
}

fn verify(inner: &mut Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    let mode = params
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("baa_only");
    match mode {
        "baa_only" => inner.backend.verify_baa_only(state_dir),
        "reachability" => inner.backend.verify_reachability(state_dir),
        "loopback" => {
            let approval_id = required_str(params, "approval_id")?;
            let payload = json!({"mode": "loopback"});
            require_courier_available(inner)?;
            inner
                .approvals
                .consume_for_action(approval_id, "loopback", &payload)?;
            inner.backend.verify_loopback(state_dir)
        }
        other => Err(DaemonError::invalid(format!("unknown verify mode {other}"))),
    }
}

fn guard_status(state_dir: &Path) -> Result<Value> {
    match AttemptLedger::load(state_dir) {
        Ok(ledger) => {
            let now = unix_now_secs();
            let cooldown_until = ledger
                .login
                .last_failure_s
                .into_iter()
                .chain(ledger.register.last_failure_s)
                .map(|t| t.saturating_add(imsg::store::ATTEMPT_FAILURE_COOLDOWN_SECS))
                .max()
                .filter(|t| *t > now);
            let slots: usize = ledger
                .register
                .attempts_by_serial
                .values()
                .map(Vec::len)
                .sum();
            Ok(json!({
                "login_attempts_window": ledger.login.consecutive_failures,
                "register_attempts_total": slots,
                "serial_slots_used": slots,
                "cooldown_until": cooldown_until,
                "blocked": false,
            }))
        }
        Err(e) => Ok(json!({
            "login_attempts_window": Value::Null,
            "register_attempts_total": Value::Null,
            "serial_slots_used": Value::Null,
            "cooldown_until": Value::Null,
            "blocked": false,
            "ledger_error": e.to_string(),
        })),
    }
}

fn events_since(inner: &Inner, params: &Value) -> Result<Value> {
    let seq = params.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
    let events = inner.events.since(seq, limit)?;
    Ok(json!({ "events": events, "last_seq": inner.events.last_seq() }))
}

fn normalize_recipients(params: &Value) -> Result<Vec<String>> {
    let arr = params
        .get("to")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DaemonError::invalid("to must be a non-empty array"))?;
    if arr.is_empty() {
        return Err(DaemonError::invalid("to must contain at least one handle"));
    }
    Ok(arr
        .iter()
        .filter_map(|v| v.as_str())
        .map(normalize_handle)
        .collect())
}

fn attachment_payload(state_dir: &Path, params: &Value) -> Result<Value> {
    let to = normalize_recipients(params)?;
    let file_ref = required_str(params, "file_ref")?;
    let path = confine_to_dir(&outbox_dir(state_dir), file_ref)?;
    let bytes = std::fs::read(&path).map_err(|e| DaemonError::invalid(e.to_string()))?;
    let file_sha256 = hex::encode(Sha256::digest(&bytes));
    Ok(json!({
        "to": to,
        "file_ref": file_ref,
        "file_sha256": file_sha256,
        "caption": params.get("caption"),
    }))
}

fn prepare_send(inner: &mut Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    let action = params
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("send_message");
    let payload = match action {
        "send_message" => {
            let to = normalize_recipients(params)?;
            let text = required_str(params, "text")?;
            json!({"to": to, "text": text, "subject": params.get("subject")})
        }
        "send_attachment" => attachment_payload(state_dir, params)?,
        "loopback" => json!({"mode": "loopback"}),
        other => {
            let mut payload = params.clone();
            if let Some(obj) = payload.as_object_mut() {
                obj.remove("action");
                if let Some(handle) = obj.get("handle").and_then(|v| v.as_str()) {
                    obj.insert("handle".into(), json!(normalize_handle(handle)));
                }
            }
            let _ = other;
            payload
        }
    };
    let preview = json!({
        "action": action,
        "payload": payload,
        "untrusted_preview": true,
    });
    let draft = inner.approvals.prepare(action, payload, preview)?;
    Ok(json!({
        "draft_id": draft.draft_id,
        "preview": draft.preview,
        "expires_at": draft.expires_at,
        "draft_hash": draft.draft_hash,
    }))
}

fn get_draft(inner: &Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    let draft_id = required_str(params, "draft_id")?;
    let draft = inner.approvals.get_draft(draft_id)?;
    Ok(json!({
        "draft_id": draft.draft_id,
        "action": draft.action,
        "draft_hash": draft.draft_hash,
        "expires_at": draft.expires_at,
        "preview": draft_preview(state_dir, draft),
    }))
}

fn draft_preview(state_dir: &Path, draft: &crate::approvals::Draft) -> Value {
    let recipients = draft
        .payload
        .get("to")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let body = draft
        .payload
        .get("text")
        .or_else(|| draft.payload.get("caption"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut attachments = Vec::new();
    if let Some(file_ref) = draft.payload.get("file_ref").and_then(|v| v.as_str()) {
        let name = Path::new(file_ref)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(file_ref);
        let size = confine_to_dir(&crate::paths::outbox_dir(state_dir), file_ref)
            .ok()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len());
        attachments.push(json!({"name": name, "size": size}));
    }
    crate::redact::scrub(json!({
        "action": draft.action,
        "recipients": recipients,
        "body": body,
        "subject": draft.payload.get("subject").cloned().unwrap_or(Value::Null),
        "file_ref": draft.payload.get("file_ref").cloned().unwrap_or(Value::Null),
        "file_sha256": draft.payload.get("file_sha256").cloned().unwrap_or(Value::Null),
        "caption": draft.payload.get("caption").cloned().unwrap_or(Value::Null),
        "attachments": attachments,
        "payload": draft.payload,
    }))
}

fn request_approval(inner: &mut Inner, params: &Value) -> Result<Value> {
    let draft_id = required_str(params, "draft_id")?;
    let pending = inner.approvals.request(draft_id)?;
    if pending.granted {
        return Ok(json!({
            "status": "granted",
            "approval_id": pending.approval_id,
            "draft_id": pending.draft_id,
            "draft_hash": pending.draft_hash,
            "expires_at": pending.expires_at,
        }));
    }
    Ok(json!({
        "status": "pending",
        "draft_id": pending.draft_id,
        "draft_hash": pending.draft_hash,
        "expires_at": pending.expires_at,
        "operator_action": "a human must grant this draft with `imsgd grant-send` on a terminal; agents cannot approve",
    }))
}

fn grant_send(
    inner: &mut Inner,
    state_dir: &Path,
    params: &Value,
    operator_channel: bool,
) -> Result<Value> {
    let draft_id = required_str(params, "draft_id")?;
    let draft = inner.approvals.get_draft(draft_id)?.clone();
    if !operator_channel {
        consume_send_grant_file(
            state_dir,
            draft_id,
            &draft.action,
            &hardware_serial(state_dir),
            &draft.draft_hash,
        )?;
    }
    let approval_id = inner.approvals.grant(draft_id)?;
    Ok(json!({"approval_id": approval_id, "draft_id": draft_id}))
}

/// Operator `imsgd grant-send` writes this file after a terminal check.
/// The daemon consumes it; agents cannot mint it through MCP.
pub fn write_send_grant_file(
    state_dir: &Path,
    draft_id: &str,
    action: &str,
    serial: &str,
    draft_hash: &str,
) -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_REQUIRED",
            "send approvals require an interactive terminal; run `imsgd grant-send` on a terminal",
            false,
        ));
    }
    confirm_grant_on_tty()?;
    refuse_grant_dir(state_dir)?;
    write_send_grant_file_unchecked(state_dir, draft_id, action, serial, draft_hash)
}

fn confirm_grant_on_tty() -> Result<()> {
    use std::io::{BufRead, Write};
    eprint!("Grant this send? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| {
        DaemonError::new(
            "IMSG_APPROVAL_REQUIRED",
            format!("read confirmation: {e}"),
            false,
        )
    })?;
    let answer = line.trim();
    if answer.eq_ignore_ascii_case("y") {
        return Ok(());
    }
    Err(DaemonError::new(
        "IMSG_APPROVAL_REQUIRED",
        "send grant was not confirmed",
        false,
    ))
}

fn write_send_grant_file_unchecked(
    state_dir: &Path,
    draft_id: &str,
    action: &str,
    serial: &str,
    draft_hash: &str,
) -> Result<()> {
    let body = json!({
        "draft_id": draft_id,
        "action": action,
        "serial": serial,
        "draft_hash": draft_hash,
        "expires_at": unix_now_secs().saturating_add(crate::approvals::DRAFT_TTL_SECS),
    });
    let bytes = serde_json::to_vec(&body).map_err(|e| DaemonError::invalid(e.to_string()))?;
    imsg::store::save_bytes_0600(&state_dir.join("imsgd-send-grant.json"), &bytes)
        .map_err(|e| DaemonError::new("IMSG_APPROVAL_INVALID", e.to_string(), false))
}

fn consume_send_grant_file(
    state_dir: &Path,
    draft_id: &str,
    action: &str,
    serial: &str,
    draft_hash: &str,
) -> Result<()> {
    refuse_grant_dir(state_dir)?;
    let path = state_dir.join("imsgd-send-grant.json");
    refuse_grant_symlink(&path)?;
    validate_send_grant_file(&path, draft_id, action, serial, draft_hash)?;
    let consumed = state_dir.join(consumed_grant_name()?);
    std::fs::rename(&path, &consumed).map_err(|e| {
        DaemonError::new(
            "IMSG_APPROVAL_REQUIRED",
            format!(
                "missing or unreadable send-grant file {}: {e}",
                path.display()
            ),
            false,
        )
    })?;
    let claimed = validate_send_grant_file(&consumed, draft_id, action, serial, draft_hash);
    std::fs::remove_file(&consumed).map_err(|e| {
        DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            format!("unlink consumed send-grant {}: {e}", consumed.display()),
            false,
        )
    })?;
    claimed
}

fn csprng_hex() -> Result<String> {
    use std::io::Read;
    let mut rnd = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rnd))
        .map_err(|e| {
            DaemonError::new(
                "IMSG_APPROVAL_INVALID",
                format!("OS randomness unavailable: {e}"),
                false,
            )
        })?;
    Ok(hex::encode(rnd))
}

fn consumed_grant_name() -> Result<String> {
    Ok(format!(".imsgd-send-grant.consumed.{}", csprng_hex()?))
}

fn grant_slot_name(name: &str) -> bool {
    name == "imsgd-send-grant.json"
        || name.starts_with(".imsgd-send-grant.consumed.")
        || name.starts_with(".imsgd-send-grant.corrupt-")
}

fn purge_stale_grant_files(state_dir: &Path) -> Result<usize> {
    let entries = std::fs::read_dir(state_dir).map_err(|e| {
        DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!("read grant directory: {e}"),
            false,
        )
    })?;
    let mut purged = 0usize;
    for entry in entries {
        let entry = entry.map_err(|e| {
            DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("read grant directory: {e}"),
                false,
            )
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| {
            DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("stat grant directory entry: {e}"),
                false,
            )
        })?;
        if meta.file_type().is_symlink() {
            if !grant_slot_name(&name) {
                // Leave unexpected entries in place. verify_secret_modes
                // fails closed on a remaining symlink.
                continue;
            }
            // Unlink the grant-slot link itself. Never follow it.
            std::fs::remove_file(entry.path()).map_err(|e| {
                DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    format!("purge grant directory symlink: {e}"),
                    false,
                )
            })?;
            purged += 1;
            continue;
        }
        if name.starts_with(".imsgd-send-grant.consumed.")
            || name.starts_with(".imsgd-send-grant.corrupt-")
        {
            std::fs::remove_file(entry.path()).map_err(|e| {
                DaemonError::new(
                    "IMSG_INVALID_ARGUMENT",
                    format!("purge stale grant file: {e}"),
                    false,
                )
            })?;
            purged += 1;
            continue;
        }
        if name == "imsgd-send-grant.json" {
            match grant_file_expired(&entry.path()) {
                Ok(true) => {
                    std::fs::remove_file(entry.path()).map_err(|e| {
                        DaemonError::new(
                            "IMSG_INVALID_ARGUMENT",
                            format!("purge stale grant file: {e}"),
                            false,
                        )
                    })?;
                    purged += 1;
                }
                Ok(false) => {}
                Err(_) => {
                    set_corrupt_grant_aside(&entry.path())?;
                    purged += 1;
                }
            }
        }
    }
    Ok(purged)
}

fn set_corrupt_grant_aside(path: &Path) -> Result<()> {
    let dest = path.with_file_name(format!(".imsgd-send-grant.corrupt-{}", csprng_hex()?));
    if std::fs::rename(path, &dest).is_err() {
        std::fs::remove_file(path).map_err(|e| {
            DaemonError::new(
                "IMSG_INVALID_ARGUMENT",
                format!("purge stale grant file: {e}"),
                false,
            )
        })?;
    }
    Ok(())
}

fn grant_file_expired(path: &Path) -> Result<bool> {
    let bytes = read_grant_nofollow(path)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
        DaemonError::new("IMSG_APPROVAL_INVALID", "send-grant file is corrupt", false)
    })?;
    let expires = value
        .get("expires_at")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Ok(unix_now_secs() > expires)
}

fn refuse_grant_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            format!("refusing symlink {}", path.display()),
            false,
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            format!("stat {}: {e}", path.display()),
            false,
        )),
    }
}

fn validate_send_grant_file(
    path: &Path,
    draft_id: &str,
    action: &str,
    serial: &str,
    draft_hash: &str,
) -> Result<()> {
    let bytes = read_grant_nofollow(path)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
        DaemonError::new("IMSG_APPROVAL_INVALID", "send-grant file is corrupt", false)
    })?;
    if !grant_field_eq(value.get("draft_id").and_then(|v| v.as_str()), draft_id) {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file is bound to a different draft",
            false,
        ));
    }
    if !grant_field_eq(value.get("action").and_then(|v| v.as_str()), action) {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file is bound to a different action",
            false,
        ));
    }
    if !grant_field_eq(value.get("serial").and_then(|v| v.as_str()), serial) {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file is bound to a different serial",
            false,
        ));
    }
    if !grant_field_eq(value.get("draft_hash").and_then(|v| v.as_str()), draft_hash) {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file is bound to a different draft hash",
            false,
        ));
    }
    let expires = value
        .get("expires_at")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let now = unix_now_secs();
    if now > expires {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file has expired",
            false,
        ));
    }
    if expires > now.saturating_add(crate::approvals::DRAFT_TTL_SECS) {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant expiry is more than 10 minutes away",
            false,
        ));
    }
    Ok(())
}

fn read_grant_nofollow(path: &Path) -> Result<Vec<u8>> {
    read_grant_nofollow_uid(path, rustix::process::geteuid().as_raw())
}

fn open_grant_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(imsg::store::unix_nofollow_flag())
        .open(path)
}

fn refuse_grant_owner(file_uid: u32, expected_uid: u32) -> Result<()> {
    if file_uid != expected_uid {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file is not owned by the current user",
            false,
        ));
    }
    Ok(())
}

fn read_grant_nofollow_uid(path: &Path, expected_uid: u32) -> Result<Vec<u8>> {
    let file = open_grant_nofollow(path).map_err(|e| {
        DaemonError::new(
            "IMSG_APPROVAL_REQUIRED",
            format!(
                "missing or unreadable send-grant file {}: {e}",
                path.display()
            ),
            false,
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            format!("stat send-grant {}: {e}", path.display()),
            false,
        )
    })?;
    if meta.permissions().mode() & 0o777 != 0o600 {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            format!(
                "send-grant file {} must be 0600 (got {:o})",
                path.display(),
                meta.permissions().mode() & 0o777
            ),
            false,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            format!("send-grant file {} must be a regular file", path.display()),
            false,
        ));
    }
    refuse_grant_owner(meta.uid(), expected_uid)?;
    let mut bytes = Vec::new();
    file.take(4096)
        .read_to_end(&mut bytes)
        .map_err(|e| DaemonError::new("IMSG_APPROVAL_INVALID", e.to_string(), false))?;
    Ok(bytes)
}

fn set_socket_umask() {
    let _ = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}

fn confined_attachment_source(inbox: &Path, local: &str) -> Result<PathBuf> {
    let candidate = PathBuf::from(local);
    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(DaemonError::new(
                "IMSG_PATH_NOT_ALLOWED",
                "attachment source is a symlink",
                false,
            ));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(DaemonError::new(
                "IMSG_PATH_NOT_ALLOWED",
                format!("attachment source: {e}"),
                false,
            ));
        }
    }
    confine_to_dir(inbox, local)
}

fn require_registered(state_dir: &Path) -> Result<()> {
    if !ids_cert_present(state_dir) || !client_has_valid_session(state_dir) {
        return Err(not_configured("lifecycle state is before registered"));
    }
    Ok(())
}

fn grant_field_eq(actual: Option<&str>, expected: &str) -> bool {
    match actual {
        Some(value) => imsg::messages::ct_eq(value.as_bytes(), expected.as_bytes()),
        None => false,
    }
}

fn require_courier_available(inner: &Inner) -> Result<()> {
    if inner.backend.courier_available() {
        return Ok(());
    }
    Err(courier_offline(
        "courier is offline; the approval was not consumed",
    ))
}

fn send_message(inner: &mut Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    require_registered(state_dir)?;
    let approval_id = required_str(params, "approval_id")?;
    let to = normalize_recipients(params)?;
    let text = required_str(params, "text")?;
    let payload = json!({"to": to, "text": text, "subject": params.get("subject")});
    require_courier_available(inner)?;
    inner
        .approvals
        .consume_for_action(approval_id, "send_message", &payload)?;
    let rec = inner.backend.send_with_5032_retry(state_dir, &to, text)?;
    if !rec.used_5032_retry {
        return Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "send path must use the single 5032 retry",
            false,
        ));
    }
    let _ = inner.events.append(
        "message.confirmed",
        "local",
        json!({"uuid": rec.guid, "status": 0}),
    );
    Ok(json!({
        "guid": rec.guid,
        "group_id": rec.group_id,
        "submitted": true,
    }))
}

fn send_attachment(inner: &mut Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    require_registered(state_dir)?;
    let approval_id = required_str(params, "approval_id")?;
    let to = normalize_recipients(params)?;
    let file_ref = required_str(params, "file_ref")?;
    let path = confine_to_dir(&outbox_dir(state_dir), file_ref)?;
    let payload = attachment_payload(state_dir, params)?;
    require_courier_available(inner)?;
    inner
        .approvals
        .consume_for_action(approval_id, "send_attachment", &payload)?;
    let meta = std::fs::metadata(&path).map_err(|e| DaemonError::invalid(e.to_string()))?;
    let rec = inner.backend.send_with_5032_retry(
        state_dir,
        &to,
        params.get("caption").and_then(|v| v.as_str()).unwrap_or(""),
    )?;
    Ok(json!({
        "guid": rec.guid,
        "file_name": path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        "size": meta.len(),
    }))
}

fn approved_mutation(
    inner: &mut Inner,
    state_dir: &Path,
    method: &str,
    params: &Value,
) -> Result<Value> {
    require_registered(state_dir)?;
    let approval_id = required_str(params, "approval_id")?;
    let mut payload = params.clone();
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("approval_id");
        obj.remove("idempotency_key");
        if let Some(handle) = obj.get("handle").and_then(|v| v.as_str()) {
            obj.insert("handle".into(), json!(normalize_handle(handle)));
        }
    }
    let _ = (inner, approval_id, payload, method);
    Err(courier_offline(
        "this mutation has no courier backend and does not consume the approval",
    ))
}

fn send_receipt(inner: &mut Inner, params: &Value) -> Result<Value> {
    let _ = required_str(params, "kind")?;
    let _ = (inner, params);
    Err(courier_offline(
        "receipts have no courier backend and do not consume the approval",
    ))
}

fn typing(_inner: &mut Inner, params: &Value) -> Result<Value> {
    let _ = required_str(params, "handle")?;
    Err(courier_offline("typing has no courier backend"))
}

fn courier_offline(message: &str) -> DaemonError {
    DaemonError::new("IMSG_COURIER_OFFLINE", message, true)
}

fn mark_chat_read(inner: &mut Inner, params: &Value) -> Result<Value> {
    let chat_id = required_str(params, "chat_id")?;
    inner.store.mark_chat_read(chat_id);
    inner
        .store
        .save()
        .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
    Ok(json!({"ok": true}))
}

fn download_attachment(inner: &Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    let guid = required_str(params, "guid")?;
    let idx = params
        .get("attachment_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let msg = inner
        .store
        .get_message(guid)
        .ok_or_else(|| DaemonError::invalid("unknown guid"))?;
    let att = msg
        .attachments
        .get(idx)
        .ok_or_else(|| DaemonError::invalid("unknown attachment_index"))?;
    let inbox = inbox_dir(state_dir);
    ensure_dir_0700(&inbox)?;
    let dest_name = params
        .get("dest_name")
        .and_then(|v| v.as_str())
        .unwrap_or(att.filename.as_deref().unwrap_or("attachment.bin"));
    let safe = sanitize_filename(dest_name);
    let dest = inbox.join(&safe);
    if dest.exists() {
        return Err(DaemonError::new(
            "IMSG_PATH_NOT_ALLOWED",
            "destination already exists",
            false,
        ));
    }
    // Without a live courier the daemon cannot fetch MMCS bytes. Tests seed
    // local_path; production returns courier offline rather than writing keys.
    if let Some(local) = &att.local_path {
        let source = confined_attachment_source(&inbox, local)?;
        let bytes = std::fs::read(&source).map_err(|e| DaemonError::invalid(e.to_string()))?;
        imsg::store::save_bytes_0600(&dest, &bytes)
            .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
        return Ok(json!({
            "saved_path": dest.file_name().and_then(|s| s.to_str()),
            "size": bytes.len(),
            "sha256": hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)),
        }));
    }
    Err(DaemonError::new(
        "IMSG_COURIER_OFFLINE",
        "attachment download requires the daemon courier",
        true,
    ))
}

fn load_ledger(state_dir: &Path) -> Result<AttemptLedger> {
    AttemptLedger::load(state_dir).map_err(|e| {
        DaemonError::new("IMSG_LOGIN_COOLDOWN", e.to_string(), false)
            .operator_action("re-seed the ledger with interactive `imsg approve reseed-ledger`")
    })
}

fn refuse_retired_env() -> Result<()> {
    let mut set = Vec::new();
    if std::env::var_os("IMSG_ALLOW_RELOGIN").is_some() {
        set.push("IMSG_ALLOW_RELOGIN");
    }
    if std::env::var_os("IMSG_OVERRIDE_REGISTER_SLOT_CAP").is_some() {
        set.push("IMSG_OVERRIDE_REGISTER_SLOT_CAP");
    }
    if std::env::var_os("IMSG_CONFIRM_FORCE_REGISTER").is_some() {
        set.push("IMSG_CONFIRM_FORCE_REGISTER");
    }
    if set.is_empty() {
        Ok(())
    } else {
        Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!(
                "{} is no longer honored; create a single-use approval with `imsg approve` on an interactive terminal",
                set.join(", ")
            ),
            false,
        ))
    }
}

fn operator_login(
    inner: &mut Inner,
    state_dir: &Path,
    params: &Value,
    operator_channel: bool,
) -> Result<Value> {
    if !operator_channel {
        return Err(operator_cli("operator.login"));
    }
    refuse_retired_env()?;
    if params.get("password").is_some() || params.get("apple_id_password").is_some() {
        return Err(DaemonError::invalid(
            "passwords are never accepted as arguments",
        ));
    }
    let ledger = load_ledger(state_dir)?;
    ledger.check_login_cooldown(unix_now_secs()).map_err(|e| {
        DaemonError::new("IMSG_LOGIN_COOLDOWN", e.to_string(), true).retry_after(60)
    })?;
    if client_has_valid_session(state_dir) {
        return Err(DaemonError::new(
            "IMSG_LOGIN_COOLDOWN",
            "valid client.json session already exists; refusing fresh login to protect Anisette machine IDs",
            false,
        )
        .operator_action("keep the existing session, or run `imsg approve relogin` on a terminal"));
    }
    let mut ledger = ledger;
    ledger.record_login_attempt(unix_now_secs());
    ledger
        .save(state_dir)
        .map_err(|e| DaemonError::new("IMSG_LOGIN_COOLDOWN", e.to_string(), false))?;
    match inner.backend.login(state_dir) {
        Ok(v) => {
            ledger.record_login_success(unix_now_secs());
            ledger
                .save(state_dir)
                .map_err(|e| DaemonError::new("IMSG_LOGIN_COOLDOWN", e.to_string(), false))?;
            Ok(v)
        }
        Err(e) => {
            ledger.record_login_failure(unix_now_secs());
            ledger.save(state_dir).map_err(|save_err| {
                DaemonError::new("IMSG_LOGIN_COOLDOWN", save_err.to_string(), false)
            })?;
            Err(e)
        }
    }
}

fn operator_register(
    inner: &mut Inner,
    state_dir: &Path,
    params: &Value,
    operator_channel: bool,
) -> Result<Value> {
    if !operator_channel {
        return Err(operator_cli("operator.register"));
    }
    refuse_retired_env()?;
    if params.get("force").is_some() {
        return Err(DaemonError::new(
            "IMSG_REGISTER_APPROVAL_REQUIRED",
            "the daemon has no force-register path; use interactive `imsg approve register-force` and `imsg register --force` on a terminal",
            false,
        ));
    }
    if ids_cert_present(state_dir) {
        return Err(DaemonError::new(
            "IMSG_REGISTER_REFUSED_REDUNDANT",
            "valid ids_cert.der exists; refusing redundant id-register",
            false,
        ));
    }
    let ledger = load_ledger(state_dir)?;
    ledger
        .check_register_cooldown(unix_now_secs())
        .map_err(|e| DaemonError::new("IMSG_RATE_LIMITED", e.to_string(), true).retry_after(60))?;
    ledger
        .check_register_slot_cap(&hardware_serial(state_dir), false)
        .map_err(|e| DaemonError::new("IMSG_REGISTRATION_LIMIT_RISK", e.to_string(), false))?;
    let mut ledger = ledger;
    ledger.record_register_attempt(&hardware_serial(state_dir), unix_now_secs());
    ledger
        .save(state_dir)
        .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
    match inner.backend.register(state_dir) {
        Ok(v) => {
            ledger.record_register_success();
            ledger
                .save(state_dir)
                .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
            Ok(v)
        }
        Err(e) => {
            ledger.record_register_failure(unix_now_secs());
            ledger.save(state_dir).map_err(|save_err| {
                DaemonError::new("IMSG_INVALID_ARGUMENT", save_err.to_string(), false)
            })?;
            Err(e)
        }
    }
}

fn operator_renew(inner: &mut Inner, state_dir: &Path, operator_channel: bool) -> Result<Value> {
    if !operator_channel {
        return Err(operator_cli("operator.renew"));
    }
    inner.renewal.renew(state_dir)
}

fn operator_twofa(inner: &mut Inner, state_dir: &Path, operator_channel: bool) -> Result<Value> {
    if !operator_channel {
        return Err(operator_cli("operator.twofa"));
    }
    refuse_retired_env()?;
    let ledger = load_ledger(state_dir)?;
    ledger.check_login_cooldown(unix_now_secs()).map_err(|e| {
        DaemonError::new("IMSG_LOGIN_COOLDOWN", e.to_string(), true).retry_after(60)
    })?;
    if client_has_valid_session(state_dir) {
        return Err(DaemonError::new(
            "IMSG_LOGIN_COOLDOWN",
            "valid session exists; refusing twofa re-login",
            false,
        ));
    }
    if !client_needs_2fa(state_dir) {
        return Err(DaemonError::new(
            "IMSG_TWO_FACTOR_REQUIRED",
            "twofa is allowed only while a login session is pending 2FA",
            false,
        ));
    }
    let _ = inner;
    Err(DaemonError::new(
        "IMSG_TWO_FACTOR_REQUIRED",
        "enter the 2FA code through interactive `imsg twofa`; codes are never IPC arguments",
        false,
    ))
}

/// Client helper used by `imsg-mcp` and tests.
pub fn rpc_call(socket: &Path, method: &str, params: Value) -> Result<Value> {
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        DaemonError::new(
            "IMSG_COURIER_OFFLINE",
            format!("cannot connect to imsgd: {e}"),
            true,
        )
    })?;
    let req = json!({"jsonrpc":"2.0","id": 1, "method": method, "params": params});
    writeln!(stream, "{req}").map_err(|e| DaemonError::invalid(e.to_string()))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    read_capped_line(&mut reader, &mut line).map_err(|e| DaemonError::invalid(e.to_string()))?;
    if line.len() > MAX_LINE {
        return Err(DaemonError::invalid("rpc response too large"));
    }
    let value: Value = serde_json::from_str(line.trim())
        .map_err(|e| DaemonError::invalid(format!("rpc decode: {e}")))?;
    if let Some(err) = value.get("error") {
        if let Some(data) = err.get("data") {
            if let Ok(body) = serde_json::from_value::<crate::error::ErrorBody>(data.clone()) {
                return Err(DaemonError { body });
            }
        }
        return Err(DaemonError::invalid(
            err.get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("rpc error"),
        ));
    }
    Ok(value.get("result").cloned().unwrap_or(Value::Null))
}

fn read_capped_line<R: BufRead>(reader: &mut R, line: &mut String) -> std::io::Result<usize> {
    line.clear();
    reader
        .by_ref()
        .take((MAX_LINE as u64).saturating_add(1))
        .read_line(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    struct TempState(PathBuf);

    impl TempState {
        fn to_path_buf(&self) -> PathBuf {
            self.0.clone()
        }
    }

    impl std::ops::Deref for TempState {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl AsRef<Path> for TempState {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_state() -> TempState {
        TempState(crate::test_support::test_scratch_dir("imsgd-grant"))
    }

    fn write_grant(state: &Path, draft_id: &str, expires_at: u64, mode: u32) {
        write_grant_bound(
            state,
            draft_id,
            "send_message",
            "default",
            "hash-1",
            expires_at,
            mode,
        );
    }

    fn write_grant_bound(
        state: &Path,
        draft_id: &str,
        action: &str,
        serial: &str,
        draft_hash: &str,
        expires_at: u64,
        mode: u32,
    ) {
        let body = json!({
            "draft_id": draft_id,
            "action": action,
            "serial": serial,
            "draft_hash": draft_hash,
            "expires_at": expires_at,
        });
        let path = state.join("imsgd-send-grant.json");
        std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn consume_ok(state: &Path) -> Result<()> {
        consume_send_grant_file(state, "draft-1", "send_message", "default", "hash-1")
    }

    fn start_grant_daemon(state: &Path) -> Daemon {
        seed_ledger(state);
        Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("daemon start")
    }

    fn assert_grant_unconsumed_and_unsent(state: &Path, daemon: &Daemon) {
        let path = state.join("imsgd-send-grant.json");
        assert!(
            std::fs::symlink_metadata(&path).is_ok(),
            "refused grant must remain unconsumed"
        );
        assert!(
            daemon.mock_sends().is_empty(),
            "refused grant must not reach the courier"
        );
    }

    #[test]
    fn send_grant_consume_is_single_use() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        consume_ok(&state).unwrap();
        let err = consume_ok(&state).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_REQUIRED");
        assert!(
            !state.join("imsgd-send-grant.json").exists(),
            "replay must not leave a consumable grant"
        );
        assert!(
            daemon.mock_sends().is_empty(),
            "replay must not reach the courier"
        );
        drop(daemon);
    }

    #[test]
    fn grant_slot_symlink_is_unlinked_without_blocking_startup() {
        let state = temp_state();
        seed_ledger(&state);
        let target = state.join("outside-target.txt");
        std::fs::write(&target, b"keep-me").unwrap();
        let link = state.join("imsgd-send-grant.json");
        symlink(&target, &link).unwrap();
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("grant-slot symlink must not block startup");
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "grant-slot symlink must be unlinked, not followed"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"keep-me");
        assert!(daemon.mock_sends().is_empty());
        drop(daemon);
    }

    #[test]
    fn unexpected_state_entry_is_not_deleted_at_startup() {
        let state = temp_state();
        seed_ledger(&state);
        let kept = state.join("notes.txt");
        std::fs::write(&kept, b"leave-me").unwrap();
        let target = state.join("outside-target.txt");
        std::fs::write(&target, b"keep-me").unwrap();
        let link = state.join("sneaky-link");
        symlink(&target, &link).unwrap();
        let err = match Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        }) {
            Ok(_) => panic!("unexpected symlink must fail closed"),
            Err(err) => err,
        };
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "unexpected symlink must be left in place"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"keep-me");
        assert_eq!(std::fs::read(&kept).unwrap(), b"leave-me");

        std::fs::remove_file(&link).unwrap();
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("unexpected regular file must not block startup");
        assert_eq!(std::fs::read(&kept).unwrap(), b"leave-me");
        drop(daemon);
    }

    #[test]
    fn send_grant_action_mismatch_does_not_consume() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        let err =
            consume_send_grant_file(&state, "draft-1", "react", "default", "hash-1").unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    #[test]
    fn send_grant_serial_mismatch_does_not_consume() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        let err =
            consume_send_grant_file(&state, "draft-1", "send_message", "other-serial", "hash-1")
                .unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    #[test]
    fn send_grant_hash_mismatch_does_not_consume() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        let err =
            consume_send_grant_file(&state, "draft-1", "send_message", "default", "other-hash")
                .unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    #[test]
    fn send_grant_symlink_is_refused() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        let target = state.join("grant-target.json");
        let body = json!({
            "draft_id": "draft-1",
            "expires_at": unix_now_secs().saturating_add(60),
        });
        std::fs::write(&target, serde_json::to_vec(&body).unwrap()).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, state.join("imsgd-send-grant.json")).unwrap();
        let err = consume_ok(&state).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert!(err.body.message.contains("symlink"));
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    #[test]
    fn grant_nofollow_open_rejects_symlink_with_eloop() {
        assert_eq!(
            imsg::store::unix_nofollow_flag(),
            libc::O_NOFOLLOW,
            "production O_NOFOLLOW must match libc::O_NOFOLLOW"
        );
        let state = temp_state();
        let target = state.join("grant-target.json");
        std::fs::write(&target, b"{}").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = state.join("grant-nofollow-link.json");
        symlink(&target, &link).unwrap();
        let raw = open_grant_nofollow(&link).unwrap_err();
        assert_eq!(raw.raw_os_error(), Some(libc::ELOOP));
        let err = read_grant_nofollow(&link).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_REQUIRED");
        assert!(
            err.body
                .message
                .contains(&format!("os error {}", libc::ELOOP)),
            "{}",
            err.body.message
        );
    }

    #[test]
    fn send_grant_wrong_mode_is_refused() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o644);
        let err = consume_ok(&state).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert!(err.body.message.contains("0600"));
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    #[test]
    fn send_grant_far_future_expiry_is_refused() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(
            &state,
            "draft-1",
            unix_now_secs().saturating_add(crate::approvals::DRAFT_TTL_SECS + 60),
            0o600,
        );
        let err = consume_ok(&state).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert!(err.body.message.contains("10 minutes"));
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    fn seed_ledger(state: &Path) {
        let path = state.join("attempt_ledger.json");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn operator_login_and_register_loops_stay_on_the_private_channel() {
        let state = temp_state();
        seed_ledger(&state);
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .unwrap();
        daemon
            .call("operator.login", json!({}))
            .expect("first login");
        assert_eq!(daemon.mock_login_calls(), 1);
        let err = daemon.call("operator.login", json!({})).unwrap_err();
        assert!(
            err.body.message.contains("refusing fresh login")
                || err.body.code == "IMSG_LOGIN_COOLDOWN"
        );
        assert_eq!(daemon.mock_login_calls(), 1);

        daemon
            .call("operator.register", json!({}))
            .expect("first register");
        assert_eq!(daemon.mock_register_calls(), 1);
        let err = daemon.call("operator.register", json!({})).unwrap_err();
        assert_eq!(err.body.code, "IMSG_REGISTER_REFUSED_REDUNDANT");
        assert_eq!(daemon.mock_register_calls(), 1);

        let err = daemon
            .call("operator.register", json!({"force": true}))
            .unwrap_err();
        assert_eq!(err.body.code, "IMSG_REGISTER_APPROVAL_REQUIRED");
    }

    #[test]
    fn send_grant_expired_is_refused() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_sub(5), 0o600);
        let err = consume_ok(&state).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert!(err.body.message.contains("expired"));
        assert_grant_unconsumed_and_unsent(&state, &daemon);
    }

    #[test]
    fn send_grant_wrong_owner_is_refused() {
        let state = temp_state();
        let daemon = start_grant_daemon(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        let path = state.join("imsgd-send-grant.json");
        let file_uid = std::fs::metadata(&path).unwrap().uid();
        let other = real_other_uid(file_uid);
        let err = read_grant_nofollow_uid(&path, other).unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        assert!(err.body.message.contains("not owned"));
        assert_grant_unconsumed_and_unsent(&state, &daemon);
        let helper = refuse_grant_owner(file_uid, other).unwrap_err();
        assert_eq!(helper.body.code, "IMSG_APPROVAL_INVALID");
    }

    /// Prefer a real UID that is not the grant owner: the owner of `/`
    /// (root) or `nobody` (65534). `uid + 1` is only the fallback when the
    /// process already runs as both of those identities.
    fn real_other_uid(file_uid: u32) -> u32 {
        if let Ok(meta) = std::fs::metadata("/") {
            if meta.uid() != file_uid {
                return meta.uid();
            }
        }
        const NOBODY: u32 = 65534;
        if NOBODY != file_uid {
            return NOBODY;
        }
        file_uid.wrapping_add(1)
    }

    fn assert_tmp_grant_dir_refused(dir: &Path) {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = refuse_grant_dir(dir).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert_eq!(
            err.body.message,
            "grant directory must not be under /tmp",
            "{}: {}",
            dir.display(),
            err.body.message
        );
    }

    #[test]
    fn grant_dir_under_tmp_is_refused() {
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let scratch =
            PathBuf::from("/tmp").join(crate::test_support::unique_scratch_name("imsgd-tmp-grant"));
        let _guard = RemoveOnDrop(scratch.clone());
        std::fs::create_dir(&scratch).unwrap();
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_tmp_grant_dir_refused(&scratch.join("grant"));
        #[cfg(target_os = "macos")]
        {
            let private = PathBuf::from("/private/tmp")
                .join(crate::test_support::unique_scratch_name("imsgd-tmp-grant"));
            let _private_guard = RemoveOnDrop(private.clone());
            std::fs::create_dir(&private).unwrap();
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_tmp_grant_dir_refused(&private.join("grant"));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_temp_dir_grant_dir_0700_is_refused() {
        let scratch = std::env::temp_dir().join(crate::test_support::unique_scratch_name(
            "imsgd-macos-temp-grant",
        ));
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = RemoveOnDrop(scratch.clone());
        std::fs::create_dir(&scratch).unwrap();
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = scratch.join("grant");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(dir.starts_with(std::env::temp_dir()), "{}", dir.display());
        let err = refuse_grant_dir(&dir).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(!err.body.retryable);
        assert_eq!(
            err.body.message,
            "grant directory must not be in the OS-purged temp area ($TMPDIR, /var/folders)"
        );
        let state_err = crate::paths::refuse_state_dir_for_runtime(&dir).unwrap_err();
        assert_eq!(
            state_err.body.message,
            "state directory must not be in the OS-purged temp area ($TMPDIR, /var/folders)"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_temp_dir_grant_dir_0755_is_refused_by_mode() {
        let scratch = std::env::temp_dir().join(crate::test_support::unique_scratch_name(
            "imsgd-macos-temp-grant-mode",
        ));
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = RemoveOnDrop(scratch.clone());
        std::fs::create_dir(&scratch).unwrap();
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = scratch.join("grant");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = refuse_grant_dir(&dir).unwrap_err();
        assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
        assert!(
            err.body.message.contains("must be 0700") && err.body.message.contains("755"),
            "{}",
            err.body.message
        );
    }

    #[test]
    fn grant_dir_wrong_mode_is_refused() {
        let state = temp_state();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = refuse_grant_dir(&state).unwrap_err();
        assert!(err.body.message.contains("0700"));
    }

    #[test]
    fn state_dir_world_writable_parent_is_refused() {
        let root = crate::test_support::shared_test_root();
        crate::test_support::ensure_shared_test_root(&root);
        let parent = root.join(crate::test_support::unique_scratch_name("imsgd-ww-parent"));
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = RemoveOnDrop(parent.clone());
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        let state = parent.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        seed_ledger(&state);
        match Daemon::start(DaemonConfig {
            state_dir: state,
            runtime_dir: parent.join("run"),
            mock: true,
        }) {
            Ok(_) => panic!("world-writable parent must fail daemon start"),
            Err(err) => assert!(
                err.body.message.contains("world-writable"),
                "{}",
                err.body.message
            ),
        }
    }

    #[test]
    fn daemon_start_purges_expired_and_consumed_grants() {
        let state = temp_state();
        seed_ledger(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_sub(5), 0o600);
        let leftover = state.join(".imsgd-send-grant.consumed.1.deadbeef");
        std::fs::write(&leftover, b"{}").unwrap();
        std::fs::set_permissions(&leftover, std::fs::Permissions::from_mode(0o600)).unwrap();
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("start");
        assert!(!state.join("imsgd-send-grant.json").exists());
        assert!(!leftover.exists());
        drop(daemon);
    }

    #[test]
    fn daemon_start_keeps_unexpired_grant() {
        let state = temp_state();
        seed_ledger(&state);
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("start");
        assert!(state.join("imsgd-send-grant.json").exists());
        drop(daemon);
    }

    #[test]
    fn second_daemon_does_not_purge_live_grant() {
        let state = temp_state();
        seed_ledger(&state);
        let first = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("first start");
        write_grant(&state, "draft-1", unix_now_secs().saturating_add(60), 0o600);
        match Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run2"),
            mock: true,
        }) {
            Ok(_) => panic!("second daemon must fail on the state lock"),
            Err(err) => assert_eq!(err.body.code, "IMSG_STATE_LOCKED"),
        }
        assert!(state.join("imsgd-send-grant.json").exists());
        assert!(first.mock_sends().is_empty());
        drop(first);
    }

    #[test]
    fn corrupt_grant_does_not_block_startup() {
        let state = temp_state();
        seed_ledger(&state);
        let path = state.join("imsgd-send-grant.json");
        std::fs::write(&path, b"not-json").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("corrupt grant must not block startup");
        assert!(!path.exists());
        let renamed = std::fs::read_dir(&state).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".imsgd-send-grant.corrupt-")
        });
        assert!(renamed, "corrupt grant must be renamed aside");
        drop(daemon);
    }

    #[test]
    fn corrupt_grant_aside_is_purged_on_next_startup() {
        let state = temp_state();
        seed_ledger(&state);
        let path = state.join("imsgd-send-grant.json");
        std::fs::write(&path, b"not-json").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let first = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("first start moves the corrupt grant aside");
        drop(first);
        let aside = std::fs::read_dir(&state).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".imsgd-send-grant.corrupt-")
        });
        assert!(aside, "first startup must leave the aside file");
        let second = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .expect("second start");
        let still_aside = std::fs::read_dir(&state).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".imsgd-send-grant.corrupt-")
        });
        assert!(
            !still_aside,
            "next startup must purge .corrupt-* after the lock"
        );
        drop(second);
    }

    #[test]
    fn send_paths_check_courier_before_consuming_approval() {
        use std::os::unix::fs::PermissionsExt;
        let state = temp_state();
        seed_ledger(&state);
        let client = br#"{"login":{"dsid":"1","adsid":"a","idms_token":"x","pet_token":"x","session_key":"YQ==","cookie":"c","service_tokens":{},"needs_2fa":false,"identity_token":"i"}}"#;
        std::fs::write(state.join("client.json"), client).unwrap();
        std::fs::set_permissions(
            state.join("client.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::write(state.join("ids_cert.der"), b"mock-cert").unwrap();
        std::fs::set_permissions(
            state.join("ids_cert.der"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let outbox = state.join("outbox");
        std::fs::create_dir_all(&outbox).unwrap();
        std::fs::set_permissions(&outbox, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(outbox.join("note.txt"), b"courier-bytes").unwrap();
        let daemon = Daemon::start(DaemonConfig {
            state_dir: state.to_path_buf(),
            runtime_dir: state.join("run"),
            mock: true,
        })
        .unwrap();
        daemon.serve_background();
        std::thread::sleep(std::time::Duration::from_millis(50));

        let draft = rpc_call(
            &daemon.socket_path,
            "prepare_send",
            json!({"to": ["alice@example.com"], "text": "offline-send"}),
        )
        .unwrap();
        let draft_id = draft["draft_id"].as_str().unwrap().to_string();
        rpc_call(
            &daemon.socket_path,
            "request_approval",
            json!({"draft_id": draft_id}),
        )
        .unwrap();
        write_grant_bound(
            &state,
            &draft_id,
            "send_message",
            &crate::backend::hardware_serial(&state),
            draft["draft_hash"].as_str().unwrap(),
            unix_now_secs().saturating_add(60),
            0o600,
        );
        let granted = rpc_call(
            &daemon.socket_path,
            "operator.grant_send",
            json!({"draft_id": draft_id}),
        )
        .unwrap();
        let approval_id = granted["approval_id"].as_str().unwrap().to_string();
        daemon.set_courier_available(false);
        let send_params = json!({
            "to": ["alice@example.com"],
            "text": "offline-send",
            "approval_id": approval_id
        });
        let err = rpc_call(&daemon.socket_path, "send_message", send_params.clone()).unwrap_err();
        assert_eq!(err.body.code, "IMSG_COURIER_OFFLINE");
        let again = rpc_call(&daemon.socket_path, "send_message", send_params.clone()).unwrap_err();
        assert_eq!(again.body.code, "IMSG_COURIER_OFFLINE");
        assert!(daemon.mock_sends().is_empty());
        daemon.set_courier_available(true);
        let sent = rpc_call(&daemon.socket_path, "send_message", send_params).unwrap();
        assert_eq!(sent["submitted"], true);

        let attach = rpc_call(
            &daemon.socket_path,
            "prepare_send",
            json!({
                "action": "send_attachment",
                "to": ["alice@example.com"],
                "file_ref": "note.txt",
                "caption": "offline-attach"
            }),
        )
        .unwrap();
        let attach_id = attach["draft_id"].as_str().unwrap().to_string();
        rpc_call(
            &daemon.socket_path,
            "request_approval",
            json!({"draft_id": attach_id}),
        )
        .unwrap();
        write_grant_bound(
            &state,
            &attach_id,
            "send_attachment",
            &crate::backend::hardware_serial(&state),
            attach["draft_hash"].as_str().unwrap(),
            unix_now_secs().saturating_add(60),
            0o600,
        );
        let attach_granted = rpc_call(
            &daemon.socket_path,
            "operator.grant_send",
            json!({"draft_id": attach_id}),
        )
        .unwrap();
        daemon.set_courier_available(false);
        let attach_params = json!({
            "to": ["alice@example.com"],
            "file_ref": "note.txt",
            "caption": "offline-attach",
            "approval_id": attach_granted["approval_id"]
        });
        let err = rpc_call(
            &daemon.socket_path,
            "send_attachment",
            attach_params.clone(),
        )
        .unwrap_err();
        assert_eq!(err.body.code, "IMSG_COURIER_OFFLINE");
        let again = rpc_call(&daemon.socket_path, "send_attachment", attach_params).unwrap_err();
        assert_eq!(again.body.code, "IMSG_COURIER_OFFLINE");

        let loop_draft = rpc_call(
            &daemon.socket_path,
            "prepare_send",
            json!({"action": "loopback"}),
        )
        .unwrap();
        let loop_id = loop_draft["draft_id"].as_str().unwrap().to_string();
        rpc_call(
            &daemon.socket_path,
            "request_approval",
            json!({"draft_id": loop_id}),
        )
        .unwrap();
        write_grant_bound(
            &state,
            &loop_id,
            "loopback",
            &crate::backend::hardware_serial(&state),
            loop_draft["draft_hash"].as_str().unwrap(),
            unix_now_secs().saturating_add(60),
            0o600,
        );
        let loop_granted = rpc_call(
            &daemon.socket_path,
            "operator.grant_send",
            json!({"draft_id": loop_id}),
        )
        .unwrap();
        let loop_params = json!({
            "mode": "loopback",
            "approval_id": loop_granted["approval_id"]
        });
        let err = rpc_call(&daemon.socket_path, "verify", loop_params.clone()).unwrap_err();
        assert_eq!(err.body.code, "IMSG_COURIER_OFFLINE");
        let again = rpc_call(&daemon.socket_path, "verify", loop_params).unwrap_err();
        assert_eq!(again.body.code, "IMSG_COURIER_OFFLINE");
        drop(daemon);
    }
}
