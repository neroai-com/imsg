//! Detach daemon stdin from any controlling terminal.
//!
//! The CLI approval writer stays public for `imsg approve` and only checks
//! `stdin().is_terminal()`. A daemon launched from an interactive shell
//! would pass that check unless the process leaves the terminal session
//! and fd 0 is no longer a TTY.

use std::io::IsTerminal;

/// Start a new session and point fd 0 at `/dev/null`.
///
/// `setsid()` fails with `EPERM` when this process is already a session or
/// process-group leader, which is normal under launchd and systemd. That
/// case is treated as success. Other `setsid` errors are returned. Stdin is
/// always redirected to `/dev/null` afterwards so `stdin().is_terminal()` is false.
pub fn detach_stdin_from_terminal() -> std::io::Result<()> {
    start_new_session()?;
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

fn start_new_session() -> std::io::Result<()> {
    match rustix::process::setsid() {
        Ok(_) => Ok(()),
        Err(err) if err == rustix::io::Errno::PERM => Ok(()),
        Err(err) => Err(std::io::Error::from(err)),
    }
}

/// True when this process stdin is a terminal.
pub fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}
