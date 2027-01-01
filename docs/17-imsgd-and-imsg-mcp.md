# Chapter 17: Running `imsgd` and `imsg-mcp` locally

`imsgd` is the long-lived account daemon. It is the only supported owner of one `IMSG_STATE_DIR`. `imsg-mcp` is a thin stdio MCP front end that talks to that daemon over a local Unix socket. Streamable HTTP is a later change.

This software is licensed under **MITNC-1.0**. Section 2 excludes Anthropic, PBC and systems it owns, operates, or controls, including Claude, Claude Code, and ClaudeBot. Do not use those systems to build, run, or extend `imsg`, `imsgd`, `imsg-mcp`, or any derivative. See `LICENSE` and `NOTICE`. The MCP resource `imsg://license` returns the same texts.

## Guardrails

- One daemon per state directory. `imsgd` holds the existing `StateDirLock` (`<state_dir>/.imsg.lock`) for its lifetime. A second `imsgd` exits with `IMSG_STATE_LOCKED`.
- Stop `imsg listen` / `imsg send` before starting `imsgd` on the same state directory. The CLI already takes the same lock for mutating commands.
- The daemon and MCP server never create `imsg approve` files. Only interactive `imsg approve` on a terminal writes those circuit-breaker approvals. Neither crate's `src/` or `build.rs` may name the CLI approval writers or force-register entry points; a golden-rule test scans those sources.
- Apple ID passwords, 2FA codes, tokens, certificates, and BAA material are never tool arguments and never appear in tool output. Key Transparency is reported as `kt_verified: null`.
- Login and `register --force` stay on the interactive CLI. MCP operator tools are not listed and are refused with a pointer to `imsg`.
- `imsgd` and `imsg-mcp` hold no force-register method. The daemon registrar trait exposes `renew` only. Forced registration exists only on interactive `imsg register --force` after a terminal check and a single-use approval file.
- Sends require a draft from `imsg_prepare_send` and a single-use approval bound to that draft hash. The agent cannot grant the approval.
- On daemon start, `imsgd` calls `setsid()` and points stdin at `/dev/null` so `stdin().is_terminal()` is false even when launched from a shell. `EPERM` from `setsid` means the process is already a session leader and is treated as success. `imsgd grant-send` stays on the operator terminal.
- `IMSG_RUNTIME_DIR` is refused when it is world-writable or under `/tmp`, `/var/tmp`, or `/dev/shm` after canonicalization. If `XDG_RUNTIME_DIR` or `$XDG_RUNTIME_DIR/imsg` is under those roots or world-writable, the daemon falls back to `<state_dir>/run`. That fallback is refused when the state directory is not owned by the daemon user, sits under those roots, or has a world-writable parent.
- **E.8 Grant directory.** The grant directory is mode `0700`, owned by the daemon UID, and never under `/tmp` or a world-writable parent. The daemon refuses to start if it isn't. The same rule covers `/private/tmp`, `/var/tmp`, `/private/var/tmp`, and `/dev/shm` after canonicalization. Every ancestor must be owned by root or the daemon UID and must not be world-writable unless the sticky bit is set. Canonicalize errors other than a missing path fail closed.
- **E.12 OS-purged temp.** State, grant, and runtime directories must not sit in the OS-purged temp area (`$TMPDIR`, `/var/folders`). OS purging forces a new login and registration, which burns Anisette and IDS registrations. The check `path_is_os_purged_temp` is separate from the `/tmp` check. It covers canonical `/var/folders/**` and `/private/var/folders/**` on macOS, plus canonical `std::env::temp_dir()` on every OS. An empty, relative, or `/` temp root is skipped, including its canonical form. `TMPDIR=/` is ignored and does not refuse every state directory. `/var/folders` and `/private/var/folders` stay unconditional. A missing directory is refused when the nearest existing ancestor canonicalizes into that area, so `imsgd` does not create it first. Refusal is `IMSG_INVALID_ARGUMENT`, non-retryable. The state message is `state directory must not be in the OS-purged temp area ($TMPDIR, /var/folders)`; runtime and grant directories use the same sentence with `runtime directory` or `grant directory`. Canonicalize errors other than `NotFound` are refused. There is no release override. `TMPDIR=$HOME` makes every state dir under `$HOME` refused.
- `imsgd grant-send` checks for an interactive terminal before it fetches the draft. It then prints every field that feeds the draft hash, including recipients, the full body, `subject`, and each attachment name, size, and SHA-256, then mints only after an explicit `y`.
- Daemon start takes `StateDirLock` before purging grants. Unexpired grants survive restart. A corrupt grant is renamed aside and does not block startup. Purge logs only a count.
- `imsg-mcp` needs stdin for JSON-RPC, so it refuses to start when stdin is a terminal. MCP hosts must connect a pipe. A PTY launch exits non-zero and writes nothing.

## Build

Requires Rust 1.89+ and `protoc`.

```bash
cargo build --locked -p imsgd -p imsg-mcp
```

New crates ship byte-identical copies of the repository `LICENSE` and `NOTICE`.

## Start the daemon

Complete interactive setup first (`imsg setup`, then `imsg doctor`). Then:

```bash
export IMSG_STATE_DIR="$HOME/.local/share/imsg"
# optional: export IMSG_RUNTIME_DIR="$XDG_RUNTIME_DIR/imsg"
./target/debug/imsgd
```

Do not use `$TMPDIR` as the state directory or the grant directory. macOS periodically purges `$TMPDIR`. State, grant, and runtime directories in `$TMPDIR` or `/var/folders` are refused. `TMPDIR=/` is ignored.

On start the daemon:

1. Refuses to run if the state directory is inside a Git work tree.
2. Takes `StateDirLock`.
3. Refuses group/other-readable secret files.
4. Rejects a configured BAA signer URL that uses `http://` to a non-loopback host (`IMSG_BAA_SIGNER_INSECURE_URL`). Loopback checks parse the URL and compare `IpAddr::is_loopback()` or the exact host `localhost`.
5. Binds a Unix domain socket at `$IMSG_RUNTIME_DIR/imsgd.sock`, else `$XDG_RUNTIME_DIR/imsg/imsgd.sock` when that path is safe, else `<state_dir>/run/imsgd.sock`. An `XDG_RUNTIME_DIR` under `/tmp` or world-writable falls back to `<state_dir>/run`. The runtime directory is `0700` and the socket is `0600`. There is no localhost TCP or HTTP listener.

IPC is newline-delimited JSON-RPC 2.0. On accept, the daemon reads peer credentials (`SO_PEERCRED` on Linux via `rustix`, `getpeereid` on macOS) and requires the peer uid to equal the daemon uid.

Logs and the redacted event log live under the `0700` state directory (`imsgd-events.jsonl`), never `/tmp`.

`--mock` is an offline test backend. It never contacts Apple.

## Start the MCP front end

`imsg-mcp` does not embed a second daemon. Start `imsgd` first.

Example MCP client config:

```json
{
  "mcpServers": {
    "imsg": {
      "command": "/absolute/path/to/imsg-mcp",
      "env": {
        "IMSG_STATE_DIR": "/absolute/path/to/state"
      }
    }
  }
}
```

stdout carries only MCP JSON-RPC. Diagnostics go to stderr and are redacted.

Read-only tools (`imsg_doctor`, `imsg_status`, `imsg_handles`, `imsg_query_peer`, `imsg_list_chats`, `imsg_history`, `imsg_get_message`, `imsg_guard_status`) need no approval. Handles are normalized to `mailto:` or `tel:`.

## Human approval for a send

1. The agent calls `imsg_prepare_send`. The daemon returns `{ draft_id, preview, expires_at, draft_hash }` and does not send.
2. The agent calls `imsg_request_approval` with that `draft_id`. The result is `pending`. The agent cannot grant it.
3. The account owner, on a terminal, runs:

```bash
imsgd grant-send <draft_id>
```

`grant-send` refuses unless stdin is a terminal. It prints the recipient, body, and attachment names and sizes, then asks for `y/N` confirmation. Only a yes writes a single-use `0600` grant file bound to the draft action, hardware serial, and draft hash. The grant directory must be `0700`, owned by the daemon user, not under `/tmp`, and not in the OS-purged temp area (`$TMPDIR`, `/var/folders`). The daemon checks those fields before consuming the file. That file is not an `imsg approve` circuit-breaker approval.

Mutation tools with no courier backend (`react`, `edit_message`, `unsend_message`, group changes, receipts, and typing) return `IMSG_COURIER_OFFLINE` and do not consume the approval.
4. The agent calls `imsg_request_approval` again and receives `approval_id`.
5. The agent calls `imsg_send_message` with that `approval_id`. The approval is single-use and bound to the draft hash. Sends always take the library path equivalent to `--retry-5032` (one re-query on status 5032).

## Operator lifecycle

Provision, login, 2FA, auth-cert, push import, register, renew, and `register --force` stay on the interactive `imsg` CLI. The daemon reuses the PR #2 `AttemptLedger` and refuses login/register loops and redundant registration. The daemon and MCP server have no force-register method and no path to `cmd_register(..., force=true)`. Passwords are never accepted over IPC.

## Resources

| URI | Content |
| --- | --- |
| `imsg://account/status` | Same as `imsg_status` |
| `imsg://account/doctor` | Same as `imsg_doctor` |
| `imsg://chats` | Chat list |
| `imsg://chats/{chat_id}` | Recent messages |
| `imsg://messages/{guid}` | One stored message |
| `imsg://events?after={seq}` | Redacted event log page |
| `imsg://docs/cookbook/{01..14}` | Cookbook chapter text |
| `imsg://license` | `LICENSE` and `NOTICE` |

No resource returns state-file contents, keys, certificates, tokens, push tokens, or BAA material.
