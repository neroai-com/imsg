//! Detach daemon stdin from any controlling terminal.
//!
//! The CLI approval writer stays public for `imsg approve` and only checks
//! `stdin().is_terminal()`. A daemon launched from an interactive shell
//! would pass that check unless fd 0 is no longer a TTY.

use std::io::IsTerminal;

/// Point fd 0 at `/dev/null` so `stdin().is_terminal()` is false.
pub fn detach_stdin_from_terminal() -> std::io::Result<()> {
    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null).map_err(std::io::Error::from)?;
    if std::io::stdin().is_terminal() {
        return Err(std::io::Error::other(
            "stdin is still a terminal after detaching to /dev/null",
        ));
    }
    Ok(())
}

/// True when this process stdin is a terminal.
pub fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}
