//! stdio MCP server. Diagnostics go to stderr.

use std::process::ExitCode;

fn main() -> ExitCode {
    // stdio MCP needs stdin for JSON-RPC, so it cannot dup /dev/null onto
    // fd 0. Refuse a TTY so is_terminal() cannot become true in this process.
    if imsg_mcp::stdin_is_terminal() {
        eprintln!(
            "imsg-mcp: stdin is a terminal; refuse to start. Connect a pipe from the MCP host."
        );
        return ExitCode::from(1);
    }
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "imsg-mcp — stdio MCP front end for imsgd\n\
             Connects to the local Unix socket; does not embed a second daemon.\n\
             stdout is MCP JSON-RPC only."
        );
        return ExitCode::SUCCESS;
    }
    match imsg_mcp::run_stdio() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("imsg-mcp: {e}");
            ExitCode::from(1)
        }
    }
}
