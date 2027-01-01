//! stdio MCP server. Diagnostics go to stderr.

use std::process::ExitCode;

fn main() -> ExitCode {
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
