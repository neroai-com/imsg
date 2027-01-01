//! `imsgd` account daemon and operator grant helper.

use imsgd::daemon::{write_send_grant_file, Daemon, DaemonConfig};
use imsgd::paths::{resolve_runtime_dir, resolve_state_dir, socket_path};
use std::env;
use std::process::ExitCode;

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
        return match write_send_grant_file(&state_dir, draft_id) {
            Ok(()) => {
                let runtime = resolve_runtime_dir(&state_dir);
                let sock = socket_path(&runtime);
                match imsgd::rpc_call(&sock, "operator.grant_send", serde_json::json!({"draft_id": draft_id})) {
                    Ok(v) => {
                        println!("{v}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(1)
                    }
                }
            }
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
            if e.body.code == "IMSG_STATE_LOCKED" {
                ExitCode::from(1)
            } else {
                ExitCode::from(1)
            }
        }
    }
}
