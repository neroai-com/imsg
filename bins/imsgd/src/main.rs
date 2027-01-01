//! `imsgd` account daemon and operator grant helper.

use imsgd::daemon::{write_send_grant_file, Daemon, DaemonConfig};
use imsgd::paths::{escape_preview_text, resolve_runtime_dir, resolve_state_dir, socket_path};
use std::env;
use std::process::ExitCode;

fn print_grant_preview(draft: &serde_json::Value) {
    let preview = draft
        .get("preview")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    eprintln!("Send draft preview (no secrets):");
    eprintln!("  recipients:");
    match preview.get("recipients").and_then(|v| v.as_array()) {
        Some(recipients) if !recipients.is_empty() => {
            for recipient in recipients {
                let text = recipient
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| recipient.to_string());
                eprintln!("    {}", escape_preview_text(&text));
            }
        }
        _ => eprintln!("    (none)"),
    }
    let body = preview.get("body").and_then(|v| v.as_str()).unwrap_or("");
    eprintln!("  body:");
    eprintln!("{}", escape_preview_text(body));
    let subject = preview
        .get("subject")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    eprintln!("  subject:");
    eprintln!("{}", escape_preview_text(subject));
    if let Some(action) = preview.get("action").and_then(|v| v.as_str()) {
        eprintln!("  action: {action}");
    }
    if let Some(file_ref) = preview.get("file_ref").and_then(|v| v.as_str()) {
        eprintln!("  file_ref: {}", escape_preview_text(file_ref));
    }
    if let Some(file_sha256) = preview.get("file_sha256").and_then(|v| v.as_str()) {
        eprintln!("  file_sha256: {file_sha256}");
    }
    if let Some(caption) = preview.get("caption").and_then(|v| v.as_str()) {
        eprintln!("  caption:");
        eprintln!("{}", escape_preview_text(caption));
    }
    if let Some(payload) = preview.get("payload") {
        eprintln!("  payload: {payload}");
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
                eprintln!("  attachment: {} ({size} bytes)", escape_preview_text(name));
            }
        }
        _ => eprintln!("  attachments: none"),
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let grant_send = args.first().map(String::as_str) == Some("grant-send");
    let help = args.iter().any(|a| a == "--help" || a == "-h");
    // Daemon mode detaches before any other work: setsid plus /dev/null on
    // fd 0 so a TTY launch cannot make stdin().is_terminal() true.
    // `grant-send` stays on the operator terminal; that helper is not the
    // long-lived daemon.
    if !grant_send && !help {
        if let Err(e) = imsgd::tty::detach_stdin_from_terminal() {
            eprintln!("imsgd: cannot detach stdin from the terminal: {e}");
            return ExitCode::from(1);
        }
    }
    if help {
        eprintln!(
            "imsgd — account daemon for one IMSG_STATE_DIR\n\
             usage:\n\
               imsgd [--mock]\n\
               imsgd grant-send <draft_id>\n\
             IPC: newline-delimited JSON-RPC 2.0 on a 0600 Unix socket.\n\
             Operator lifecycle stays on interactive `imsg`; this process never creates `imsg approve` files."
        );
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("grant-send") {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "IMSG_APPROVAL_REQUIRED: send approvals require an interactive terminal; run `imsgd grant-send` on a terminal"
            );
            return ExitCode::from(1);
        }
        args.remove(0);
        let Some(draft_id) = args.first() else {
            eprintln!("usage: imsgd grant-send <draft_id>");
            return ExitCode::from(2);
        };
        let state_dir = match resolve_state_dir() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        };
        let runtime = match resolve_runtime_dir(&state_dir) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        };
        let sock = socket_path(&runtime);
        let draft = match imsgd::rpc_call(
            &sock,
            "get_draft",
            serde_json::json!({"draft_id": draft_id}),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        };
        print_grant_preview(&draft);
        let action = draft.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let draft_hash = draft
            .get("draft_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let serial = imsgd::backend::hardware_serial(&state_dir);
        return match write_send_grant_file(&state_dir, draft_id, action, &serial, draft_hash) {
            Ok(()) => match imsgd::rpc_call(
                &sock,
                "operator.grant_send",
                serde_json::json!({"draft_id": draft_id}),
            ) {
                Ok(v) => {
                    println!("{v}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            },
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }

    let mock = args.iter().any(|a| a == "--mock");
    if mock {
        eprintln!("imsgd: mock backend enabled (offline; no Apple endpoints)");
    }
    let config = match DaemonConfig::from_env(mock) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    match Daemon::start(config) {
        Ok(daemon) => {
            eprintln!(
                "imsgd listening on unix socket (state lock held; diagnostics only, no secrets)"
            );
            if let Err(e) = daemon.serve_forever() {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
