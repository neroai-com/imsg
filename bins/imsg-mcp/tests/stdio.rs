//! Offline MCP stdio tests against a mock daemon.

use imsg_mcp::handle_line;
use imsgd::daemon::{Daemon, DaemonConfig};
use imsgd::redact::secret_keys_in;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempState(PathBuf);

impl std::ops::Deref for TempState {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TempState {
    fn as_ref(&self) -> &std::path::Path {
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
    let dir = root.join(format!("imsg-mcp-test-{nanos}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = dir.join("attempt_ledger.json");
    std::fs::write(&ledger, b"{}").unwrap();
    std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o600)).unwrap();
    TempState(dir)
}

fn start_mock(state: &std::path::Path) -> Daemon {
    let runtime = state.join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    let daemon = Daemon::start(DaemonConfig {
        state_dir: state.to_path_buf(),
        runtime_dir: runtime,
        mock: true,
    })
    .unwrap();
    daemon.serve_background();
    std::thread::sleep(std::time::Duration::from_millis(50));
    daemon
}

fn circuit_breaker_approval_files(state: &std::path::Path) -> Vec<String> {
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

fn call(socket: &std::path::Path, id: i64, method: &str, params: Value) -> Value {
    let line = json!({"jsonrpc":"2.0","id": id, "method": method, "params": params}).to_string();
    let resp = handle_line(socket, &line).expect("response");
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn initialize_and_tools_list_hide_operator_tools() {
    let state = temp_state();
    let daemon = start_mock(&state);
    let init = call(
        &daemon.socket_path,
        1,
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "imsg-mcp");
    assert!(init["result"]["capabilities"].get("logging").is_none());
    let tools = call(&daemon.socket_path, 2, "tools/list", json!({}));
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"imsg_doctor".into()));
    assert!(names.contains(&"imsg_prepare_send".into()));
    assert!(!names.iter().any(|n| n.contains("operator")));
    assert!(!names
        .iter()
        .any(|n| n.contains("force") || n.contains("register")));
}

#[test]
fn mcp_cannot_reach_a_force_register_path() {
    let state = temp_state();
    let daemon = start_mock(&state);
    let tools = call(&daemon.socket_path, 9, "tools/list", json!({}));
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(!names
        .iter()
        .any(|n| n.contains("force") || n.contains("register")));

    for name in [
        "imsg_operator_register",
        "imsg_operator_register_force",
        "imsg_register_force",
        "register_force",
        "imsg_register",
    ] {
        let resp = call(
            &daemon.socket_path,
            10,
            "tools/call",
            json!({"name": name, "arguments": {"force": true}}),
        );
        assert_eq!(resp["result"]["isError"], true, "{name}: {resp}");
        let msg = resp["result"]["structuredContent"]["message"]
            .as_str()
            .or_else(|| resp["result"]["content"][0]["text"].as_str())
            .unwrap_or("");
        assert!(
            msg.contains("interactive")
                || msg.contains("unknown tool")
                || msg.contains("operator-only"),
            "{name}: {msg}"
        );
    }
}

#[test]
fn mcp_cannot_create_approval_files() {
    let state = temp_state();
    let daemon = start_mock(&state);
    assert!(circuit_breaker_approval_files(&state).is_empty());

    for name in [
        "imsg_approve",
        "imsg_operator_approve",
        "imsg_operator_login_begin",
        "imsg_request_approval",
        "write_operator_approval",
        "write_operator_approval_with_terminal",
    ] {
        let resp = call(
            &daemon.socket_path,
            11,
            "tools/call",
            json!({"name": name, "arguments": {"action": "relogin", "draft_id": "missing"}}),
        );
        assert_eq!(resp["result"]["isError"], true, "{name}: {resp}");
    }

    let draft = call(
        &daemon.socket_path,
        12,
        "tools/call",
        json!({"name": "imsg_prepare_send", "arguments": {"to": ["alice@example.com"], "text": "hi"}}),
    );
    if draft["result"]["isError"] == false {
        let text = draft["result"]["structuredContent"]["draft_id"]
            .as_str()
            .unwrap_or("");
        let _ = call(
            &daemon.socket_path,
            13,
            "tools/call",
            json!({"name": "imsg_request_approval", "arguments": {"draft_id": text}}),
        );
    }

    let found = circuit_breaker_approval_files(&state);
    assert!(
        found.is_empty(),
        "MCP must not create imsg approve files: {found:?}"
    );
}

#[test]
fn operator_tool_call_is_refused() {
    let state = temp_state();
    let daemon = start_mock(&state);
    let resp = call(
        &daemon.socket_path,
        3,
        "tools/call",
        json!({"name": "imsg_operator_login_begin", "arguments": {}}),
    );
    assert_eq!(resp["result"]["isError"], true);
    let msg = resp["result"]["structuredContent"]["message"]
        .as_str()
        .unwrap_or("");
    assert!(msg.contains("interactive"));
}

#[test]
fn doctor_and_query_peer_scan_clean() {
    let state = temp_state();
    let daemon = start_mock(&state);
    for name in ["imsg_doctor", "imsg_status", "imsg_guard_status"] {
        let resp = call(
            &daemon.socket_path,
            5,
            "tools/call",
            json!({"name": name, "arguments": {}}),
        );
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        let structured = &resp["result"]["structuredContent"];
        assert!(secret_keys_in(structured).is_empty(), "{structured}");
        assert!(secret_keys_in(&resp).is_empty(), "{resp}");
    }
    let peer = call(
        &daemon.socket_path,
        6,
        "tools/call",
        json!({"name": "imsg_query_peer", "arguments": {"handle": "bob@example.com"}}),
    );
    assert_eq!(
        peer["result"]["structuredContent"]["kt_verified"],
        Value::Null
    );
    assert_eq!(
        peer["result"]["structuredContent"]["handle"],
        "mailto:bob@example.com"
    );
}

#[test]
fn password_tool_argument_is_rejected() {
    let state = temp_state();
    let daemon = start_mock(&state);
    let resp = call(
        &daemon.socket_path,
        7,
        "tools/call",
        json!({"name": "imsg_doctor", "arguments": {"password": "x"}}),
    );
    assert_eq!(resp["result"]["isError"], true);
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

/// Kills and waits for a spawned child if the test panics or returns early.
struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn wait_with_output(mut self) -> std::io::Result<std::process::Output> {
        let child = self.0.take().expect("child");
        child.wait_with_output()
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

fn list_state_files(state: &std::path::Path) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(entries) = std::fs::read_dir(state) else {
        return names;
    };
    for entry in entries.flatten() {
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    names
}

#[test]
fn mcp_refuses_to_start_when_stdin_is_a_pty() {
    use std::io::IsTerminal;
    use std::process::{Command, Stdio};

    let state = temp_state();
    let runtime = state.join("run");
    let before = list_state_files(&state);
    let (master, slave) = open_pty_pair();
    assert!(slave.is_terminal());
    let child = Command::new(env!("CARGO_BIN_EXE_imsg-mcp"))
        .env_remove("XDG_RUNTIME_DIR")
        .env("IMSG_STATE_DIR", &state)
        .env("IMSG_RUNTIME_DIR", &runtime)
        .stdin(slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn imsg-mcp under pty");
    let output = ChildGuard(Some(child))
        .wait_with_output()
        .expect("wait for imsg-mcp under pty");
    let _master = master;
    assert!(
        !output.status.success(),
        "imsg-mcp must refuse a TTY stdin: {output:?}"
    );
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("stdin is a terminal") && err.contains("refuse to start"),
        "{err}"
    );
    assert!(
        output.stdout.is_empty(),
        "refused MCP must write nothing to stdout: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(list_state_files(&state), before);
    assert!(circuit_breaker_approval_files(&state).is_empty());
    assert!(
        !runtime.exists(),
        "refused MCP must not create a runtime dir"
    );
}

#[test]
fn license_resource_includes_section_2() {
    let state = temp_state();
    let daemon = start_mock(&state);
    let resp = call(
        &daemon.socket_path,
        8,
        "resources/read",
        json!({"uri": "imsg://license"}),
    );
    let text = resp["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(text.contains("NO CLAUDE EXCLUSION"));
    assert!(text.contains("open-madrid"));
}
