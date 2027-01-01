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
    confine_to_dir, ensure_dir_0700, inbox_dir, outbox_dir, refuse_git_work_tree,
    resolve_runtime_dir, resolve_state_dir, sanitize_filename, socket_path, unix_now_secs,
    validate_baa_url_if_configured, verify_secret_modes,
};
use crate::peercred::authorize_peer;
use crate::redact::{conversation_json, message_json, scrub};
use imsg::store::{AttemptLedger, LocalStore, StateDirLock};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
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
        let runtime_dir = resolve_runtime_dir(&state_dir);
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
        ensure_dir_0700(&config.state_dir)?;
        let lock = StateDirLock::acquire(&config.state_dir).map_err(|e| {
            DaemonError::new("IMSG_STATE_LOCKED", e.to_string(), false)
        })?;
        verify_secret_modes(&config.state_dir)?;
        validate_baa_url_if_configured(&config.state_dir)?;
        ensure_dir_0700(&config.runtime_dir)?;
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
        let listener = UnixListener::bind(&self.socket_path).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("listen: {e}"), false)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o600));
        }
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&listener_path, std::fs::Permissions::from_mode(0o600));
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

    /// Direct in-process RPC for tests (still runs the same guards).
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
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
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| {
        DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false)
    })?);
    let mut writer = stream;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false)
        })?;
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
        "prepare_send" => prepare_send(inner, &params),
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
    push("device", state_dir.join("device.json").exists(), "device identity");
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
        .filter(|m| before.map(|b| m.timestamp_ns.unwrap_or(0) < b).unwrap_or(true))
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

fn prepare_send(inner: &mut Inner, params: &Value) -> Result<Value> {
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
        "send_attachment" => {
            let to = normalize_recipients(params)?;
            let file_ref = required_str(params, "file_ref")?;
            json!({"to": to, "file_ref": file_ref, "caption": params.get("caption")})
        }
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
    let draft = inner.approvals.prepare(action, payload, preview);
    Ok(json!({
        "draft_id": draft.draft_id,
        "preview": draft.preview,
        "expires_at": draft.expires_at,
        "draft_hash": draft.draft_hash,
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
    if !operator_channel {
        consume_send_grant_file(state_dir, draft_id)?;
    }
    let approval_id = inner.approvals.grant(draft_id)?;
    Ok(json!({"approval_id": approval_id, "draft_id": draft_id}))
}

/// Operator `imsgd grant-send` writes this file after a terminal check.
/// The daemon consumes it; agents cannot mint it through MCP.
pub fn write_send_grant_file(state_dir: &Path, draft_id: &str) -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_REQUIRED",
            "send approvals require an interactive terminal; run `imsgd grant-send` on a terminal",
            false,
        ));
    }
    write_send_grant_file_unchecked(state_dir, draft_id)
}

pub fn write_send_grant_file_unchecked(state_dir: &Path, draft_id: &str) -> Result<()> {
    let body = json!({
        "draft_id": draft_id,
        "expires_at": unix_now_secs().saturating_add(crate::approvals::DRAFT_TTL_SECS),
    });
    let bytes = serde_json::to_vec(&body).map_err(|e| DaemonError::invalid(e.to_string()))?;
    imsg::store::save_bytes_0600(&state_dir.join("imsgd-send-grant.json"), &bytes)
        .map_err(|e| DaemonError::new("IMSG_APPROVAL_INVALID", e.to_string(), false))
}

fn consume_send_grant_file(state_dir: &Path, draft_id: &str) -> Result<()> {
    let path = state_dir.join("imsgd-send-grant.json");
    let bytes = std::fs::read(&path).map_err(|_| {
        DaemonError::new(
            "IMSG_APPROVAL_REQUIRED",
            "no operator send-grant is present; a human must run `imsgd grant-send` on a terminal",
            false,
        )
    })?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| DaemonError::new("IMSG_APPROVAL_INVALID", "send-grant file is corrupt", false))?;
    let _ = std::fs::remove_file(&path);
    if value.get("draft_id").and_then(|v| v.as_str()) != Some(draft_id) {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file is bound to a different draft",
            false,
        ));
    }
    let expires = value.get("expires_at").and_then(|v| v.as_u64()).unwrap_or(0);
    if unix_now_secs() > expires {
        return Err(DaemonError::new(
            "IMSG_APPROVAL_INVALID",
            "send-grant file has expired",
            false,
        ));
    }
    Ok(())
}

fn require_registered(state_dir: &Path) -> Result<()> {
    if !ids_cert_present(state_dir) || !client_has_valid_session(state_dir) {
        return Err(not_configured("lifecycle state is before registered"));
    }
    Ok(())
}

fn send_message(inner: &mut Inner, state_dir: &Path, params: &Value) -> Result<Value> {
    require_registered(state_dir)?;
    let approval_id = required_str(params, "approval_id")?;
    let to = normalize_recipients(params)?;
    let text = required_str(params, "text")?;
    let payload = json!({"to": to, "text": text, "subject": params.get("subject")});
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
    let payload = json!({"to": to, "file_ref": file_ref, "caption": params.get("caption")});
    inner
        .approvals
        .consume_for_action(approval_id, "send_attachment", &payload)?;
    let meta = std::fs::metadata(&path).map_err(|e| DaemonError::invalid(e.to_string()))?;
    let rec = inner
        .backend
        .send_with_5032_retry(state_dir, &to, params.get("caption").and_then(|v| v.as_str()).unwrap_or(""))?;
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
    inner
        .approvals
        .consume_for_action(approval_id, method, &payload)?;
    Ok(json!({"ok": true, "guid": payload.get("guid").cloned().unwrap_or(Value::Null)}))
}

fn send_receipt(inner: &mut Inner, params: &Value) -> Result<Value> {
    let kind = required_str(params, "kind")?;
    if kind == "read" {
        let approval_id = required_str(params, "approval_id")?;
        let mut payload = params.clone();
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("approval_id");
        }
        inner
            .approvals
            .consume_for_action(approval_id, "send_receipt", &payload)?;
    }
    let _ = inner;
    Ok(json!({"ok": true}))
}

fn typing(_inner: &mut Inner, params: &Value) -> Result<Value> {
    let _ = required_str(params, "handle")?;
    Ok(json!({"ok": true}))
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
        let bytes = std::fs::read(local).map_err(|e| DaemonError::invalid(e.to_string()))?;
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
            let _ = ledger.save(state_dir);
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
            let _ = ledger.save(state_dir);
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
    reader
        .read_line(&mut line)
        .map_err(|e| DaemonError::invalid(e.to_string()))?;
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
