//! Offline golden-rule tests for `imsgd`. No Apple endpoints.

use imsgd::daemon::{rpc_call, Daemon, DaemonConfig};
use imsgd::peercred::authorize_uids;
use imsgd::redact::secret_keys_in;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn test_state_root() -> PathBuf {
    let root = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".into()))
        .join(".cache")
        .join("imsgd-tests");
    if let Some(parent) = root.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    match std::fs::create_dir(&root) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => panic!("create shared test root {}: {err}", root.display()),
    }
    root
}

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

impl AsRef<std::ffi::OsStr> for TempState {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_state() -> TempState {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = test_state_root().join(format!("imsgd-test-{nanos}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    TempState(dir)
}

fn runtime_dir(state: &Path) -> PathBuf {
    let runtime = state.join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    runtime
}

/// Kills and waits for a spawned child if the test panics or returns early.
struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn wait_with_output(mut self) -> std::io::Result<std::process::Output> {
        let child = self.0.take().expect("child");
        child.wait_with_output()
    }

    fn kill_and_wait(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.0 = None;
    }

    fn take_stderr(&mut self) -> std::process::ChildStderr {
        self.0
            .as_mut()
            .and_then(|child| child.stderr.take())
            .expect("child stderr")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_output(cmd: &mut std::process::Command) -> std::process::Output {
    let child = cmd.spawn().expect("spawn child");
    ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for child")
}

fn start_mock(state: &Path) -> Daemon {
    let runtime = runtime_dir(state);
    let daemon = Daemon::start(DaemonConfig {
        state_dir: state.to_path_buf(),
        runtime_dir: runtime,
        mock: true,
    })
    .expect("daemon start");
    daemon.serve_background();
    std::thread::sleep(std::time::Duration::from_millis(50));
    daemon
}

fn call(daemon: &Daemon, method: &str, params: Value) -> imsgd::error::Result<Value> {
    rpc_call(&daemon.socket_path, method, params)
}

fn write_send_grant_fixture(state: &Path, draft: &Value) {
    let body = json!({
        "draft_id": draft["draft_id"],
        "action": draft
            .get("action")
            .and_then(|v| v.as_str())
            .or_else(|| draft.pointer("/preview/action").and_then(|v| v.as_str()))
            .unwrap_or("send_message"),
        "serial": imsgd::backend::hardware_serial(state),
        "draft_hash": draft["draft_hash"],
        "expires_at": std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_add(600),
    });
    let path = state.join("imsgd-send-grant.json");
    std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn seed_ledger(state: &Path) {
    let path = state.join("attempt_ledger.json");
    std::fs::write(&path, b"{}").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn seed_registered(state: &Path) {
    seed_ledger(state);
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
    for name in [
        "direct-state.json",
        "ids_auth.json",
        "push_identity.json",
        "device.json",
        "ngm_identity.json",
    ] {
        std::fs::write(state.join(name), b"{}").unwrap();
        std::fs::set_permissions(state.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(
        state.join("config.json"),
        br#"{"default_handle":"mailto:me@example.com"}"#,
    )
    .unwrap();
    std::fs::set_permissions(
        state.join("config.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

fn assert_no_secrets(value: &Value) {
    let found = secret_keys_in(value);
    assert!(
        found.is_empty(),
        "secret keys in output: {found:?} value={value}"
    );
}

fn circuit_breaker_approval_files(state: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(entries) = std::fs::read_dir(state) else {
        return names;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("approval-") && name.ends_with(".json") {
            names.push(name);
        }
    }
    names.sort();
    names
}

fn assert_no_circuit_breaker_approvals(state: &Path) {
    let found = circuit_breaker_approval_files(state);
    assert!(
        found.is_empty(),
        "daemon must not create imsg approve files: {found:?}"
    );
}

#[test]
fn login_loop_is_refused_through_the_daemon() {
    let state = temp_state();
    seed_ledger(&state);
    let daemon = start_mock(&state);
    let err = call(&daemon, "operator.login", json!({})).unwrap_err();
    assert!(
        err.body.message.contains("operator-only") || err.body.message.contains("interactive"),
        "{}",
        err.body.message
    );
    assert_eq!(daemon.mock_login_calls(), 0);
}

#[test]
fn register_loop_is_refused_through_the_daemon() {
    let state = temp_state();
    seed_ledger(&state);
    let daemon = start_mock(&state);
    let err = call(&daemon, "operator.register", json!({})).unwrap_err();
    assert!(
        err.body.message.contains("operator-only") || err.body.message.contains("interactive"),
        "{}",
        err.body.message
    );
    assert_eq!(daemon.mock_register_calls(), 0);
}

#[test]
fn daemon_cannot_reach_a_force_register_path() {
    let state = temp_state();
    seed_ledger(&state);
    let daemon = start_mock(&state);
    let before = daemon.mock_register_calls();

    let err = call(&daemon, "operator.register", json!({"force": true})).unwrap_err();
    assert!(
        err.body.message.contains("operator-only")
            || err.body.code == "IMSG_REGISTER_APPROVAL_REQUIRED",
        "{}",
        err.body.message
    );

    for method in [
        "operator.register_force",
        "register_force",
        "register.force",
        "imsg_operator_register_force",
        "cmd_register",
    ] {
        let err = call(&daemon, method, json!({"force": true})).unwrap_err();
        assert!(
            err.body.message.contains("unknown method")
                || err.body.message.contains("operator-only")
                || err.body.message.contains("force"),
            "{method}: {}",
            err.body.message
        );
        let sock_err = rpc_call(&daemon.socket_path, method, json!({"force": true})).unwrap_err();
        assert!(
            sock_err.body.message.contains("unknown method")
                || sock_err.body.message.contains("operator-only")
                || sock_err.body.message.contains("force"),
            "socket {method}: {}",
            sock_err.body.message
        );
    }

    let sock_force = rpc_call(
        &daemon.socket_path,
        "operator.register",
        json!({"force": true}),
    )
    .unwrap_err();
    assert!(
        sock_force.body.message.contains("operator-only")
            || sock_force.body.code == "IMSG_REGISTER_APPROVAL_REQUIRED"
    );

    assert_eq!(daemon.mock_register_calls(), before);

    let renewed = call(&daemon, "operator.renew", json!({})).unwrap_err();
    assert!(
        renewed.body.message.contains("operator-only")
            || renewed.body.code == "IMSG_NOT_CONFIGURED",
        "{}",
        renewed.body.message
    );
    assert_eq!(daemon.mock_register_calls(), before);
}

#[test]
fn daemon_cannot_create_approval_files() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    assert_no_circuit_breaker_approvals(&state);

    let _ = call(&daemon, "operator.login", json!({}));
    let _ = call(&daemon, "operator.register", json!({}));
    let _ = call(&daemon, "operator.register", json!({"force": true}));
    for method in [
        "operator.approve",
        "approve",
        "imsg_approve",
        "write_operator_approval",
        "write_operator_approval_with_terminal",
    ] {
        let err = call(&daemon, method, json!({"action": "relogin"})).unwrap_err();
        assert!(
            err.body.message.contains("unknown method")
                || err.body.message.contains("operator-only")
                || err.body.message.contains("interactive"),
            "{method}: {}",
            err.body.message
        );
        let _ = rpc_call(
            &daemon.socket_path,
            method,
            json!({"action": "register-force"}),
        );
    }

    let draft = call(
        &daemon,
        "prepare_send",
        json!({"to": ["alice@example.com"], "text": "hello"}),
    )
    .unwrap();
    let draft_id = draft["draft_id"].as_str().unwrap();
    call(&daemon, "request_approval", json!({"draft_id": draft_id})).unwrap();
    write_send_grant_fixture(&state, &draft);
    call(
        &daemon,
        "operator.grant_send",
        json!({"draft_id": draft_id}),
    )
    .unwrap();

    assert_no_circuit_breaker_approvals(&state);
}

const FORBIDDEN_SOURCE_IDS: &[&str] = &[
    "write_operator_approval",
    "write_operator_approval_with_terminal",
    "cmd_approve",
    "mint_setup_relogin_approval",
    "register_force",
    "cmd_register",
    "write_send_grant_file_unchecked",
    "pub fn call",
    "set_courier_available",
];

fn collect_rs_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn assert_crate_src_has_no_forbidden_ids(crate_src: &Path) {
    let mut files = Vec::new();
    collect_rs_sources(crate_src, &mut files);
    assert!(
        !files.is_empty(),
        "expected Rust sources under {}",
        crate_src.display()
    );
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let non_test = strip_cfg_test_items(&text);
        for id in FORBIDDEN_SOURCE_IDS {
            if *id == "set_courier_available" {
                assert!(
                    !non_test.contains(id),
                    "{} references forbidden identifier {id} outside cfg(test)",
                    path.display()
                );
                continue;
            }
            if *id == "write_send_grant_file_unchecked"
                && path.file_name().and_then(|n| n.to_str()) == Some("daemon.rs")
            {
                assert!(
                    !text.contains("pub fn write_send_grant_file_unchecked")
                        && !text.contains("pub(crate) fn write_send_grant_file_unchecked"),
                    "{} exports the unchecked send-grant writer",
                    path.display()
                );
                continue;
            }
            assert!(
                !text.contains(id),
                "{} references forbidden identifier {id}",
                path.display()
            );
        }
    }
}

#[test]
fn daemon_and_mcp_sources_do_not_reference_approval_writers_or_force_register() {
    let imsgd_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mcp_root = imsgd_root.join("../imsg-mcp");
    assert_crate_src_has_no_forbidden_ids(&imsgd_root.join("src"));
    assert_crate_src_has_no_forbidden_ids(&mcp_root.join("src"));
    assert_build_rs_has_no_forbidden_ids(&imsgd_root);
    assert_build_rs_has_no_forbidden_ids(&mcp_root);
}

/// Drop `#[cfg(test)]` items so the ban list applies to non-test code only.
fn strip_cfg_test_items(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(idx) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + "#[cfg(test)]".len()..];
        rest = skip_cfg_test_item(after);
    }
    out.push_str(rest);
    out
}

fn skip_cfg_test_item(after_attr: &str) -> &str {
    let bytes = after_attr.as_bytes();
    let mut i = 0;
    let mut depth = 0i32;
    let mut seen_brace = false;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'{' {
            depth += 1;
            seen_brace = true;
        } else if b == b'}' {
            depth -= 1;
            if seen_brace && depth == 0 {
                return &after_attr[i + 1..];
            }
        } else if b == b';' && !seen_brace && depth == 0 {
            return &after_attr[i + 1..];
        }
        i += 1;
    }
    ""
}

fn assert_build_rs_has_no_forbidden_ids(crate_root: &Path) {
    let path = crate_root.join("build.rs");
    if !path.exists() {
        return;
    }
    let text = std::fs::read_to_string(&path).unwrap();
    for id in FORBIDDEN_SOURCE_IDS {
        assert!(
            !text.contains(id),
            "{} references forbidden identifier {id}",
            path.display()
        );
    }
}

#[test]
fn second_imsgd_fails_on_the_lock() {
    let state = temp_state();
    seed_ledger(&state);
    let _first = start_mock(&state);
    match Daemon::start(DaemonConfig {
        state_dir: state.to_path_buf(),
        runtime_dir: state.join("run2"),
        mock: true,
    }) {
        Ok(_) => panic!("second daemon must fail on the state lock"),
        Err(err) => assert_eq!(err.body.code, "IMSG_STATE_LOCKED"),
    }
}

#[test]
fn peer_uid_mismatch_is_rejected() {
    let err = authorize_uids(1, 2).unwrap_err();
    assert!(err.body.message.contains("peer uid"));
}

#[test]
fn unapproved_send_is_refused() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    let err = call(
        &daemon,
        "send_message",
        json!({"to": ["alice@example.com"], "text": "hi", "approval_id": "missing"}),
    )
    .unwrap_err();
    assert_eq!(err.body.code, "IMSG_APPROVAL_REQUIRED");
    assert!(daemon.mock_sends().is_empty());
}

#[test]
fn approvals_are_single_use_and_bound_to_draft_hash() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    let draft = call(
        &daemon,
        "prepare_send",
        json!({"to": ["alice@example.com"], "text": "hello"}),
    )
    .unwrap();
    assert_no_secrets(&draft);
    let draft_id = draft["draft_id"].as_str().unwrap();
    let pending = call(&daemon, "request_approval", json!({"draft_id": draft_id})).unwrap();
    assert_eq!(pending["status"], "pending");
    assert!(pending.get("approval_id").is_none());
    write_send_grant_fixture(&state, &draft);
    let granted = call(
        &daemon,
        "operator.grant_send",
        json!({"draft_id": draft_id}),
    )
    .unwrap();
    let approval_id = granted["approval_id"].as_str().unwrap().to_string();

    let mismatch = call(
        &daemon,
        "send_message",
        json!({"to": ["alice@example.com"], "text": "other", "approval_id": approval_id}),
    )
    .unwrap_err();
    assert_eq!(mismatch.body.code, "IMSG_APPROVAL_INVALID");

    let sent = call(
        &daemon,
        "send_message",
        json!({"to": ["alice@example.com"], "text": "hello", "approval_id": approval_id}),
    )
    .unwrap();
    assert_no_secrets(&sent);
    assert_eq!(sent["submitted"], true);
    let sends = daemon.mock_sends();
    assert_eq!(sends.len(), 1);
    assert!(sends[0].used_5032_retry);
    assert_eq!(sends[0].recipients, vec!["mailto:alice@example.com"]);

    let reuse = call(
        &daemon,
        "send_message",
        json!({"to": ["alice@example.com"], "text": "hello", "approval_id": approval_id}),
    )
    .unwrap_err();
    assert_eq!(reuse.body.code, "IMSG_APPROVAL_INVALID");
}

#[test]
fn tool_outputs_contain_no_secret_keys() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    for (method, params) in [
        ("doctor", json!({})),
        ("status", json!({})),
        ("handles", json!({})),
        ("query_peer", json!({"handle": "bob@example.com"})),
        ("list_chats", json!({})),
        ("guard_status", json!({})),
        ("verify", json!({"mode": "baa_only"})),
        ("events.since", json!({"seq": 0})),
    ] {
        let out = call(&daemon, method, params).unwrap();
        assert_no_secrets(&out);
        if method == "query_peer" {
            assert!(out["kt_verified"].is_null());
        }
        if method == "status" || method == "doctor" {
            assert!(out["kt_verified"].is_null());
        }
    }
}

#[test]
fn password_arguments_are_rejected() {
    let state = temp_state();
    seed_ledger(&state);
    let daemon = start_mock(&state);
    let err = call(&daemon, "operator.login", json!({"password": "nope"})).unwrap_err();
    assert_eq!(err.body.code, "IMSG_INVALID_ARGUMENT");
    assert_eq!(daemon.mock_login_calls(), 0);
}

#[test]
fn socket_rpc_round_trip_and_peercred() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    let status = rpc_call(&daemon.socket_path, "status", json!({})).unwrap();
    assert_no_secrets(&status);
    assert_eq!(status["lifecycle_state"], "registered");
}

#[test]
fn socket_grant_requires_operator_file() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    let draft = rpc_call(
        &daemon.socket_path,
        "prepare_send",
        json!({"to": ["tel:+15550100"], "text": "yo"}),
    )
    .unwrap();
    let draft_id = draft["draft_id"].as_str().unwrap();
    rpc_call(
        &daemon.socket_path,
        "request_approval",
        json!({"draft_id": draft_id}),
    )
    .unwrap();
    let err = rpc_call(
        &daemon.socket_path,
        "operator.grant_send",
        json!({"draft_id": draft_id}),
    )
    .unwrap_err();
    assert_eq!(err.body.code, "IMSG_APPROVAL_REQUIRED");
    write_send_grant_fixture(&state, &draft);
    let granted = rpc_call(
        &daemon.socket_path,
        "operator.grant_send",
        json!({"draft_id": draft_id}),
    )
    .unwrap();
    assert!(granted.get("approval_id").is_some());
}

#[test]
fn insecure_baa_url_fails_start() {
    let state = temp_state();
    seed_ledger(&state);
    std::fs::write(
        state.join("config.json"),
        br#"{"baa_url":"http://evil.example/certs"}"#,
    )
    .unwrap();
    std::fs::set_permissions(
        state.join("config.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    match Daemon::start(DaemonConfig {
        state_dir: state.to_path_buf(),
        runtime_dir: state.join("run"),
        mock: true,
    }) {
        Ok(_) => panic!("insecure BAA URL must fail daemon start"),
        Err(err) => assert_eq!(err.body.code, "IMSG_BAA_SIGNER_INSECURE_URL"),
    }
}

fn open_pty_pair() -> (std::fs::File, std::fs::File) {
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
    grantpt(&master).expect("grantpt");
    unlockpt(&master).expect("unlockpt");
    let name = ptsname(&master, Vec::new()).expect("ptsname");
    let slave = rustix::fs::open(
        name.as_c_str(),
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
        rustix::fs::Mode::empty(),
    )
    .expect("open pty slave");
    (master.into(), slave.into())
}

#[test]
fn daemon_under_pty_detaches_stdin_and_cannot_write_approvals() {
    use std::io::IsTerminal;
    use std::process::Stdio;

    let state = temp_state();
    seed_ledger(&state);
    let runtime = state.join("run");
    let (master, slave) = open_pty_pair();
    assert!(
        slave.is_terminal(),
        "pty slave must be a terminal before the daemon detaches"
    );

    let _ = runtime_dir(&state);
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
        .arg("--mock")
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", state.join("run"))
        .stdin(slave)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn imsgd under pty");
    let mut child = ChildGuard::new(child);
    let _master = master;

    let sock = runtime.join("imsgd.sock");
    let mut hello = None;
    for _ in 0..100 {
        if sock.exists() {
            if let Ok(value) = rpc_call(&sock, "hello", json!({})) {
                hello = Some(value);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let hello = hello.expect("daemon hello under pty");
    assert_eq!(hello["stdin_is_terminal"], false);
    assert_no_circuit_breaker_approvals(&state);

    for method in ["operator.login", "operator.register", "operator.renew"] {
        let _ = rpc_call(&sock, method, json!({}));
    }
    let _ = rpc_call(
        &sock,
        "prepare_send",
        json!({"to": ["alice@example.com"], "text": "pty"}),
    );
    assert_no_circuit_breaker_approvals(&state);

    child.kill_and_wait();
    assert_no_circuit_breaker_approvals(&state);
}

#[test]
fn permissive_secret_file_fails_start() {
    let state = temp_state();
    seed_ledger(&state);
    std::fs::write(state.join("client.json"), b"{}").unwrap();
    std::fs::set_permissions(
        state.join("client.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    match Daemon::start(DaemonConfig {
        state_dir: state.to_path_buf(),
        runtime_dir: state.join("run"),
        mock: true,
    }) {
        Ok(_) => panic!("group/other-readable secret file must fail daemon start"),
        Err(err) => assert!(err.body.message.contains("group/other")),
    }
}

#[test]
fn grant_send_refuses_non_tty_stdin_and_succeeds_on_a_pty() {
    use std::io::IsTerminal;
    use std::process::Stdio;

    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    let full_body = "grant-body-line-one\ngrant-body-line-two";
    let draft = rpc_call(
        &daemon.socket_path,
        "prepare_send",
        json!({
            "to": ["tel:+15550100", "alice@example.com"],
            "text": full_body,
            "subject": "grant-subject-line"
        }),
    )
    .unwrap();
    let draft_id = draft["draft_id"].as_str().unwrap().to_string();
    rpc_call(
        &daemon.socket_path,
        "request_approval",
        json!({"draft_id": draft_id}),
    )
    .unwrap();

    let refused_first = spawn_output(
        std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
            .args(["grant-send", "draft-does-not-exist"])
            .env_remove("XDG_RUNTIME_DIR")
            .env("IMSG_STATE_DIR", &state)
            .env("IMSG_RUNTIME_DIR", state.join("missing-run"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert!(
        !refused_first.status.success(),
        "grant-send must refuse non-TTY stdin before get_draft: {refused_first:?}"
    );
    let first_err = String::from_utf8_lossy(&refused_first.stderr);
    assert!(first_err.contains("terminal"), "{first_err}");
    assert!(
        !first_err.contains("draft-does-not-exist") && !first_err.contains("connect"),
        "is_terminal must run before get_draft: {first_err}"
    );

    let refused = spawn_output(
        std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
            .args(["grant-send", &draft_id])
            .env_remove("XDG_RUNTIME_DIR")
            .env("IMSG_STATE_DIR", &state)
            .env("IMSG_RUNTIME_DIR", state.join("run"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert!(
        !refused.status.success(),
        "grant-send must refuse non-TTY stdin: {refused:?}"
    );
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("terminal"), "{err}");
    assert!(!state.join("imsgd-send-grant.json").exists());
    assert!(daemon.mock_sends().is_empty());

    let crafted = rpc_call(
        &daemon.socket_path,
        "prepare_send",
        json!({
            "to": ["tel:+15550100"],
            "text": "body\u{1b}[31mRED\rINJECT",
            "subject": "sub\u{1b}[0m\rject"
        }),
    )
    .unwrap();
    let crafted_id = crafted["draft_id"].as_str().unwrap().to_string();
    rpc_call(
        &daemon.socket_path,
        "request_approval",
        json!({"draft_id": crafted_id}),
    )
    .unwrap();
    let (mut master, slave) = open_pty_pair();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
        .args(["grant-send", &crafted_id])
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", state.join("run"))
        .stdin(slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("crafted grant-send under pty");
    let child = ChildGuard::new(child);
    use std::io::Write;
    master
        .write_all(b"n\n")
        .expect("decline crafted grant on pty");
    let crafted_declined = child
        .wait_with_output()
        .expect("crafted grant-send decline output");
    let crafted_err = String::from_utf8_lossy(&crafted_declined.stderr);
    assert!(
        !crafted_err.as_bytes().contains(&0x1b),
        "preview must not contain ESC: {crafted_err:?}"
    );
    assert!(
        !crafted_err.contains('\r'),
        "preview must not contain CR: {crafted_err:?}"
    );
    assert!(
        !crafted_err.contains('\u{9b}'),
        "preview must not contain C1: {crafted_err:?}"
    );
    assert!(!state.join("imsgd-send-grant.json").exists());
    assert!(daemon.mock_sends().is_empty());

    let (mut master, slave) = open_pty_pair();
    assert!(slave.is_terminal());
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
        .args(["grant-send", &draft_id])
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", state.join("run"))
        .stdin(slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("grant-send under pty");
    let child = ChildGuard::new(child);
    master.write_all(b"n\n").expect("decline grant on pty");
    let declined = child.wait_with_output().expect("grant-send decline output");
    assert!(
        !declined.status.success(),
        "grant-send must not mint without y: {declined:?}"
    );
    assert!(!state.join("imsgd-send-grant.json").exists());
    assert!(daemon.mock_sends().is_empty());

    let outbox = state.join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();
    std::fs::set_permissions(&outbox, std::fs::Permissions::from_mode(0o700)).unwrap();
    let attach = outbox.join("preview.bin");
    std::fs::write(&attach, b"abcdef").unwrap();
    let attach_draft = rpc_call(
        &daemon.socket_path,
        "prepare_send",
        json!({
            "action": "send_attachment",
            "to": ["bob@example.com", "tel:+15550199"],
            "file_ref": "preview.bin",
            "caption": "full-attachment-caption"
        }),
    )
    .unwrap();
    let attach_id = attach_draft["draft_id"].as_str().unwrap().to_string();
    rpc_call(
        &daemon.socket_path,
        "request_approval",
        json!({"draft_id": attach_id}),
    )
    .unwrap();
    let (mut master, slave) = open_pty_pair();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
        .args(["grant-send", &attach_id])
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", state.join("run"))
        .stdin(slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("attachment grant-send under pty");
    let child = ChildGuard::new(child);
    master
        .write_all(b"n\n")
        .expect("decline attachment grant on pty");
    let attach_declined = child
        .wait_with_output()
        .expect("attachment grant-send decline output");
    let attach_stderr = String::from_utf8_lossy(&attach_declined.stderr);
    assert!(!attach_declined.status.success(), "{attach_declined:?}");
    assert!(
        attach_stderr.contains("bob@example.com")
            || attach_stderr.contains("mailto:bob@example.com"),
        "{attach_stderr}"
    );
    assert!(attach_stderr.contains("tel:+15550199"), "{attach_stderr}");
    assert!(
        attach_stderr.contains("full-attachment-caption"),
        "{attach_stderr}"
    );
    assert!(attach_stderr.contains("preview.bin"), "{attach_stderr}");
    assert!(attach_stderr.contains("6 bytes"), "{attach_stderr}");
    assert!(
        attach_stderr.contains("file_sha256") || attach_stderr.contains("payload"),
        "{attach_stderr}"
    );
    let attach_hash = attach_draft["draft_hash"].as_str().unwrap_or("");
    let _ = attach_hash;
    if let Some(sha) = attach_draft
        .pointer("/preview/payload/file_sha256")
        .and_then(|v| v.as_str())
        .or_else(|| {
            attach_draft
                .pointer("/preview/file_sha256")
                .and_then(|v| v.as_str())
        })
    {
        assert!(attach_stderr.contains(sha), "{attach_stderr}");
    }
    assert!(!state.join("imsgd-send-grant.json").exists());
    assert!(daemon.mock_sends().is_empty());

    let (mut master, slave) = open_pty_pair();
    assert!(slave.is_terminal());
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
        .args(["grant-send", &draft_id])
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", state.join("run"))
        .stdin(slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("grant-send under pty");
    let child = ChildGuard::new(child);
    master.write_all(b"y\n").expect("confirm grant on pty");
    let granted = child.wait_with_output().expect("grant-send pty output");
    let stderr = String::from_utf8_lossy(&granted.stderr);
    assert!(
        granted.status.success(),
        "grant-send must succeed on a pty: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&granted.stdout),
    );
    assert!(
        stderr.contains("tel:+15550100")
            || stderr.contains("mailto:")
            || stderr.contains("+15550100"),
        "{stderr}"
    );
    assert!(
        stderr.contains("alice@example.com") || stderr.contains("mailto:alice@example.com"),
        "{stderr}"
    );
    assert!(stderr.contains("grant-body-line-one"), "{stderr}");
    assert!(stderr.contains("grant-body-line-two"), "{stderr}");
    assert!(stderr.contains("grant-subject-line"), "{stderr}");
    assert!(stderr.contains("[y/N]"), "{stderr}");
    assert!(
        !stderr.to_ascii_lowercase().contains("password"),
        "{stderr}"
    );
    let out = String::from_utf8_lossy(&granted.stdout);
    assert!(out.contains("approval_id"), "{out}");
    assert!(daemon.mock_sends().is_empty());
}

#[test]
fn attachment_draft_hash_covers_file_bytes() {
    let state = temp_state();
    seed_registered(&state);
    let outbox = state.join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();
    std::fs::set_permissions(&outbox, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = outbox.join("note.txt");
    std::fs::write(&file, b"first-bytes").unwrap();
    let daemon = start_mock(&state);
    let draft = call(
        &daemon,
        "prepare_send",
        json!({
            "action": "send_attachment",
            "to": ["alice@example.com"],
            "file_ref": "note.txt",
            "caption": "n"
        }),
    )
    .unwrap();
    let draft_id = draft["draft_id"].as_str().unwrap().to_string();
    call(&daemon, "request_approval", json!({"draft_id": draft_id})).unwrap();
    write_send_grant_fixture(&state, &draft);
    let granted = call(
        &daemon,
        "operator.grant_send",
        json!({"draft_id": draft_id}),
    )
    .unwrap();
    let approval_id = granted["approval_id"].as_str().unwrap().to_string();
    std::fs::write(&file, b"changed-bytes").unwrap();
    let err = call(
        &daemon,
        "send_attachment",
        json!({
            "to": ["alice@example.com"],
            "file_ref": "note.txt",
            "caption": "n",
            "approval_id": approval_id
        }),
    )
    .unwrap_err();
    assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
}

#[test]
fn unimplemented_mutations_return_offline_without_consuming_approval() {
    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);

    for (action, method, params) in [
        (
            "react",
            "react",
            json!({"guid": "g1", "reaction": "love", "handle": "alice@example.com"}),
        ),
        (
            "edit_message",
            "edit_message",
            json!({"guid": "g1", "text": "edited"}),
        ),
        ("unsend_message", "unsend_message", json!({"guid": "g1"})),
        (
            "group_rename",
            "group_rename",
            json!({"chat_id": "c1", "name": "n"}),
        ),
        (
            "group_participants",
            "group_participants",
            json!({"chat_id": "c1", "add": ["alice@example.com"]}),
        ),
        (
            "group_photo",
            "group_photo",
            json!({"chat_id": "c1", "file_ref": "p.png"}),
        ),
        (
            "send_receipt",
            "send_receipt",
            json!({"kind": "read", "guid": "g1", "handle": "alice@example.com"}),
        ),
    ] {
        let mut prepare = params.clone();
        prepare
            .as_object_mut()
            .unwrap()
            .insert("action".into(), json!(action));
        let draft = call(&daemon, "prepare_send", prepare).unwrap();
        let draft_id = draft["draft_id"].as_str().unwrap().to_string();
        call(&daemon, "request_approval", json!({"draft_id": draft_id})).unwrap();
        write_send_grant_fixture(&state, &draft);
        let granted = call(
            &daemon,
            "operator.grant_send",
            json!({"draft_id": draft_id}),
        )
        .unwrap();
        let approval_id = granted["approval_id"].as_str().unwrap().to_string();
        let grant_path = state.join("imsgd-send-grant.json");
        assert!(
            !grant_path.exists(),
            "grant file should be consumed only by grant-send"
        );

        let mut invoke = params.clone();
        invoke
            .as_object_mut()
            .unwrap()
            .insert("approval_id".into(), json!(approval_id));
        let err = call(&daemon, method, invoke.clone()).unwrap_err();
        assert_eq!(err.body.code, "IMSG_COURIER_OFFLINE", "{method}");
        let again = call(&daemon, method, invoke).unwrap_err();
        assert_eq!(
            again.body.code, "IMSG_COURIER_OFFLINE",
            "{method} must leave the approval unused"
        );
        assert_ne!(again.body.code, "IMSG_APPROVAL_INVALID");
    }

    let typing = call(
        &daemon,
        "typing",
        json!({"handle": "alice@example.com", "active": true}),
    )
    .unwrap_err();
    assert_eq!(typing.body.code, "IMSG_COURIER_OFFLINE");
}

#[test]
fn grant_send_prints_preview_before_the_yn_prompt() {
    use std::io::{Read, Write};
    use std::process::Stdio;

    let state = temp_state();
    seed_registered(&state);
    let daemon = start_mock(&state);
    let body = "preview-before-prompt-body";
    let draft = rpc_call(
        &daemon.socket_path,
        "prepare_send",
        json!({
            "to": ["tel:+15550100"],
            "text": body,
            "subject": "preview-before-prompt-subject"
        }),
    )
    .unwrap();
    let draft_id = draft["draft_id"].as_str().unwrap().to_string();
    rpc_call(
        &daemon.socket_path,
        "request_approval",
        json!({"draft_id": draft_id}),
    )
    .unwrap();

    let (mut master, slave) = open_pty_pair();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_imsgd"))
        .args(["grant-send", &draft_id])
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", state.join("run"))
        .stdin(slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("grant-send under pty");
    let mut child = ChildGuard::new(child);
    let mut stderr = child.take_stderr();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stderr.read(&mut byte) {
            Ok(0) => panic!(
                "grant-send exited before the y/N prompt: {}",
                String::from_utf8_lossy(&seen)
            ),
            Ok(_) => {
                seen.push(byte[0]);
                let text = String::from_utf8_lossy(&seen);
                if text.contains("Grant this send? [y/N]") {
                    break;
                }
            }
            Err(err) => panic!("read grant-send stderr: {err}"),
        }
    }
    let before_answer = String::from_utf8_lossy(&seen);
    let preview_at = before_answer
        .find(body)
        .unwrap_or_else(|| panic!("preview body missing before prompt: {before_answer:?}"));
    let prompt_at = before_answer
        .find("Grant this send? [y/N]")
        .expect("prompt");
    assert!(
        preview_at < prompt_at,
        "preview must be printed before the y/N prompt: {before_answer:?}"
    );
    assert!(
        before_answer.contains("preview-before-prompt-subject"),
        "preview subject missing before prompt: {before_answer:?}"
    );
    let recipient_at = before_answer
        .find("tel:+15550100")
        .or_else(|| before_answer.find("+15550100"))
        .unwrap_or_else(|| panic!("preview recipient missing before prompt: {before_answer:?}"));
    assert!(
        recipient_at < prompt_at,
        "preview recipient must appear before the y/N prompt: {before_answer:?}"
    );
    master.write_all(b"n\n").expect("decline grant on pty");
    let declined = child.wait_with_output().expect("grant-send decline output");
    assert!(
        !declined.status.success(),
        "grant-send must not mint without y: {declined:?}"
    );
    assert!(!state.join("imsgd-send-grant.json").exists());
    assert!(daemon.mock_sends().is_empty());
}
