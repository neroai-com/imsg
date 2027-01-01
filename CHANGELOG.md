# Changelog

All notable changes to `imsg` are documented in this file.

## [Unreleased]

### Security

- Gate 2 hardening carried onto the v0.2.0 workspace: loopback-only `http://` BAA signer URLs, BAA tokens kept off argv, `0600` writes for `sync_token` / `push_token.bin`, `open_private_append` refusing group/other-readable files, `StateDirLock`, persisted `attempt_ledger.json` login/register circuit breakers, and `permissions: contents: read` on CI.
- `clearadi-server` binds `127.0.0.1` by default, including the Docker image (`CLEARADI_BIND=127.0.0.1:6969`). Non-loopback binds refuse to start without a Bearer token from `CLEARADI_TOKEN` or a `0600` token file. `--token` on argv is rejected. Token comparison is constant-time.
- `imsg icloud keychain --tlk-hex` is rejected; the CKKS TLK is accepted only from `IMSG_CKKS_TLK_HEX` or a `0600` `--tlk-file`.
- `imsg kt inspect` redacts `push_token_hex` and reports `"kt_verified": null`. Docs and `imsg status` state that Key Transparency is library-only and is not enforced on peer keys.
- `deploy/com.ehmo.imsg.plist` writes logs to `~/Library/Logs/imsg/` (`0700`) instead of `/tmp`.
- `worker/` requires `API_TOKEN` (fail closed when unset), compares Bearer tokens in constant time, and leaves only `/healthz` unauthenticated with a body of `{"ok":true}`. Non-loopback plain-HTTP requests are refused; production worker traffic must be HTTPS.
- BAA signer URLs are parsed once with the WHATWG `url` crate and the same parsed URL is used for the HTTP request. Backslash authorities and non-loopback lookalikes are rejected. Loopback checks use `IpAddr::is_loopback()` or an exact `localhost` match.
- Login and registration circuit breakers cover `imsg twofa`, fail closed when `attempt_ledger.json` is missing or corrupt after `client.json` or `ids_cert.der` exists, and replace reusable environment overrides with single-use `0600` approval files created by interactive `imsg approve`. Leftover override environment variables are refused. `listen --auto-renew` uses a dedicated non-force renewal path that cannot register a fresh identity. `imsgd`, MCP, xrust, and SaaS workers must never create approval files.

### Added

- `imsgd` account daemon (`bins/imsgd`): one process per state directory, `StateDirLock`, Unix-socket JSON-RPC, peer-uid authentication, redacted event log, and reuse of the PR #2 attempt ledger. `imsg-mcp` (`bins/imsg-mcp`) is a stdio MCP front end with read-only tools, approval-gated sends, resources, and structured error codes. See `docs/17-imsgd-and-imsg-mcp.md`.
- `imsgd` and `imsg-mcp` expose no force-register method. The daemon registrar trait has `renew` only. Forced registration stays on the interactive operator CLI.
- `imsgd` and `imsg-mcp` never call, wrap, or re-export `imsg` approval-writing functions and never create `imsg approve` files. A golden-rule source scan fails if either crate's `src/` or `build.rs` mentions the CLI approval writers or force-register entry points. Send-grant files are consumed with the same nofollow, mode, owner, expiry-cap, and rename-then-unlink checks as operator approvals.
- Daemon start calls `setsid()` and redirects stdin to `/dev/null` so `is_terminal()` is false. `imsg-mcp` refuses to start when stdin is a terminal, because stdio MCP must keep the JSON-RPC pipe.
- Send-grant files are bound to action, serial, and draft hash. Unimplemented mutation tools return `IMSG_COURIER_OFFLINE` before consuming an approval. `Daemon::call` is crate-private so a linking crate cannot set the operator channel.
- `imsgd grant-send` shows a secret-free draft preview and requires TTY confirmation. Grant directories must be `0700`, owned by the daemon user, and outside `/tmp`. Daemon start purges expired grants and leftover consumed grant files.
- An unsafe `XDG_RUNTIME_DIR` (under `/tmp` or world-writable) falls back to `<state_dir>/run` rather than placing the socket there. The fallback is refused when the state directory is unowned, under `/tmp`, or under a world-writable parent.
- `imsgd grant-send` prints every recipient, the full body, `subject`, and each attachment name and size, and mints only after `y`. Stale-grant purge runs after the state lock, keeps unexpired grants, renames a corrupt grant aside, and logs only a count.
- `send_message`, `send_attachment`, and loopback verify return `IMSG_COURIER_OFFLINE` before consuming an approval when the courier is unavailable. Grant field checks use constant-time comparison. Runtime and grant directories under `/var/tmp` or `/dev/shm` are refused.

## [0.2.0] - 2026-12-28

### Added

- **Modular Cargo workspace (`crates/apple-adi`, `crates/apple-nac`, `bins/clearadi-server`):**
  - Extracted `apple-adi` (Apache-2.0): standalone pure-Rust and WebAssembly (`--features wasm`) ClearADI provisioning and OTP crate with zero Apple binaries.
  - Extracted `apple-nac` (Apache-2.0): standalone pure-Rust NAC/Absinthe v5 (517 B) and v7 (597 B) crate with self-contained RFC 8017 OAEP-SHA1.
  - Preserved 100% backwards-compatible module re-exports at the root `imsg` crate (`imsg::adi_*`, `imsg::nac_*`, `imsg::wasm_api`, `imsg::nacclean`).
- **Standalone `clearadi-server` binary & Docker image (`bins/clearadi-server/`):**
  - Drop-in pure-Rust Anisette v1 (`GET /`, `GET /anisette`) and Anisette v3 (`GET`/`POST /v3/get_headers`) HTTP server with zero `.so` files, zero APK downloads, atomic `0600` state persistence, optional constant-time Bearer token auth, `/healthz` health check, and multi-stage `Dockerfile`.
- **WebAssembly JS worker harness (`worker/`):**
  - Added `worker/src/adi.js`, `worker/src/index.js`, `worker/wrangler.toml`, and `worker/README.md` wired to `crates/apple-adi` (`--features wasm`), supporting `/healthz`, `/`, `/anisette`, `/v3/get_headers`, and optional Bearer auth.
- **Expanded `imsg` CLI exposing hidden protocol subsystems:**
  - `imsg anisette [--v3]`: emit fresh local ClearADI Anisette headers JSON without network calls.
  - `imsg icloud services [--json]`: enumerate all enabled iCloud dataclasses and account policy (`iCDPEnabled`, `pcsDeleted`, `escrow_proxy_url`).
  - `imsg icloud zones [--container NAME] [--bundle ID]`: inspect CloudKit zones across `messages`, `photos`, `keychain`, `notes`, `reminders`, `drive`, `safari`, `backup`, or any custom container ID.
  - `imsg icloud keychain [--zone ZONE] [--tlk-hex HEX] [--pcs-only] [--json]`: query CKKS Keychain records, unwrap the CKKS key hierarchy, and list decrypted item metadata or PCS service keys.
  - `imsg icloud recovery-key <generate | normalize KEY>`: offline 28-character Apple Account Recovery Key generation and validation.
  - `imsg kt <inspect <handle> | verify-vrf ... | gossip-decode <blob>>`: Key Transparency peer inspection, offline RFC 9381 Ed25519 ECVRF (`ELL2`/`TAI`) verification, and `KtGossipData` decoding.
  - `imsg focus <encode | decode>`: offline StatusKit Focus availability AEAD sealing and decryption.
- **Headless deployment bundle, examples, Homebrew formulae, and 4-platform releases:**
  - Added `deploy/` (`Dockerfile`, hardened `systemd` unit `imsg-listen.service`, macOS `launchd` plist `com.ehmo.imsg.plist`, `deploy/README.md`).
  - Added runnable Rust examples: `examples/anisette_only.rs`, `examples/icloud_crypto_demo.rs`, and `examples/listen_bot.rs`.
  - Added `Formula/clearadi-server.rb` and updated `Formula/imsg.rb` to install both `imsg` and `clearadi-server`.
  - Expanded `.github/workflows/release.yml` to build `macos-arm64`, `macos-x86_64`, `linux-x86_64`, and `linux-arm64` archives for both `imsg` and `clearadi-server`.
  - Added `tests/protocol_coverage.rs` expanding offline integration coverage across APNs/RSA/Albert, IDS CSR/register, CloudKit/PCS protobuf wire tags, KT ECVRF/Merkle/Gossip, SenderKey, StatusKit, and Octagon Cuttlefish.
  - Added cookbook chapters [15](docs/15-workspace-crates-and-clearadi-server.md) and [16](docs/16-icloud-keychain-kt-and-daemon-deployment.md).

### Changed

- Surfaced GrandSlam `au=` (auth challenge) and `ed=` (extended description) fields in `grandslam::format_gsa_status_detail` for clearer diagnostic errors.
- Removed stray empty directory `a/b` from the repository root.

## [0.1.1] - 2026-12-23

### Security

- Fixed path traversal (CWE-22, `GHSA-phgv-wj85-p9cv`) in `imsg listen --download-attachments` by sanitizing remote-controlled `msg.id`, hardening `sanitize_filename` against `/` and `\` separators and dot-only names, and enforcing single-component target paths inside the attachments directory. Reported by `@hobodave`.

## [0.1.0] - 2026-12-22

### Added

- Pure-Rust ClearADI Anisette provisioning and OTP generation (`adi_provision`, `adi_provision_direct`, `adi_otp_direct`, plus `adi-wasm` WebAssembly target).
- Pure-Rust NAC/Absinthe v5 (517 B) and v7 (597 B) validation-data generation (`nac`, `nac_direct`, `nac_sign_direct`, `nac_v7`).
- GrandSlam RFC 5054 2048-bit SRP-6a authentication, trusted-device 2FA, `spd`/`et` decryption, and `apptokens` (`srp`, `grandslam`).
- MobileMe delegate login (`com.apple.private.ids`, `com.apple.mobileme`) and account settings (`mme`).
- IDS server bag verification, RSA-2048 CSR + `authenticateDS`, Secure Enclave BAA headers (`baa-*` and `x-apple-baa-*`), `id-register`, `id-query`, and SMS registration state machine (`csr`, `ids`, `sms_reg`).
- Albert APNs enrollment, RSA-1024 mTLS client auth, `apns-pack-v1` packed courier framing, auto-reconnect, keepalives, and pub-sub channels (`apns`).
- Legacy Pair (`0x81`/`0x82` DER identity), NGM-EC (`pair-ec`), and PQ3/Tetra (`pair-tetra`: ML-KEM-1024 session start + ML-KEM-768 ratchet + AES-256-CTR + ECDSA-P256-SHA256 with `com.apple.madrid` AAD) end-to-end encryption and `kt-loggable-data` peer discovery (`ngm`, `ngm_ec`, `tetra`, `tetra_session`).
- Madrid wire commands (`c=96`..`c=255`), rich text styles, iOS 18 text animations, `amk`/`msi` tapbacks, custom emoji reactions, edits, unsends, typing indicators, receipts, group management (`c=190`), link previews, balloons, Send Later, spam reporting, nicknames, and cross-device sync (`messages`, `message_ops`, `balloons`, `nsarchive`).
- MMCS 5.0 V1 and V2 encrypted manifest attachment upload (`c=150`), download (`c=151`), BlastDoor `<FILE/>` XML (`file-size`, 66-hex `decryption-key`), and image dimension parsing (`mmcs_upload`, `mmcs`).
- CloudKit Messages in iCloud and Photos protobuf client, 3-level PCS unwrap, CKKS, Octagon, and Escrow SRP recovery (`cloudkit`, `pcs*`, `ckks`, `escrow*`, `photos`).
- Key Transparency RFC 9381 ECVRF + RFC 6962 Merkle + Sparse Map verification, SenderKey, StatusKit, and atomic `0600` `LocalStore` (`kt`, `sender_key`, `statuskit`, `store`).
- Beginner-friendly CLI (`imsg setup`, `imsg doctor`, `imsg verify`, `imsg enroll-push`, fail-closed post-registration reachability check, automatic handle normalization, persistent `config.json`), universal macOS/iOS SEP BAA signer (`scripts/baa-signer/`), Homebrew formula, and 14-part protocol cookbook (`docs/`).
