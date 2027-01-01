# imsg

[![CI](https://github.com/ehmo/imsg/actions/workflows/ci.yml/badge.svg)](https://github.com/ehmo/imsg/actions/workflows/ci.yml)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange?style=flat-square)](https://www.rust-lang.org/)
[![License: MITNC-1.0 / Apache-2.0](https://img.shields.io/badge/license-MITNC--1.0%20%2F%20Apache--2.0-blue?style=flat-square)](LICENSE)
[![Platform: macOS | Linux | WASM](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20WASM-lightgrey?style=flat-square)](#installation)
[![Cookbook: 16 Chapters](https://img.shields.io/badge/cookbook-16%20chapters-10b981?style=flat-square)](docs/README.md)

Pure-Rust Apple services toolkit, iMessage client & daemon, standalone ClearADI Anisette v1/v3 server, iCloud/CKKS/Key Transparency CLI, reusable Rust/WASM crates, and 16-chapter protocol cookbook by [@synopsi](https://x.com/synopsi).

[What's Included](#whats-included) · [Installation](#installation) · [iMessage CLI](#1-imessage-cli--headless-daemon-imsg) · [Anisette Server](#2-standalone-anisette-v1v3-server-clearadi-server--wasm) · [iCloud / KT / Focus](#3-icloud-keychain-key-transparency--statuskit-cli) · [Rust & WASM Crates](#4-standalone-rust--wasm-crates) · [Hardware Requirement](#hardware-trust-requirement) · [Cookbook](#protocol-cookbook-docs) · [FAQ](#faq)

`imsg` reimplements Apple's authentication, messaging, push, and cloud-encryption protocols in pure Rust with **no Apple binaries, no `.so` extraction, and no CPU emulators**. What started as an iMessage protocol reimplementation is now packaged as a modular Cargo workspace serving five distinct use cases:

![imsg Protocol Stack](media/architecture.svg)

## What's Included

| Component | What It Does | Apple Hardware Needed? |
| --- | --- | --- |
| **`imsg` CLI & Daemon** ([`src/bin/imsg.rs`](src/bin/imsg.rs), [`deploy/`](deploy/)) | Full iMessage client (`PQ3/Tetra`, `NGM-EC`, `MMCS` attachments, groups, tapbacks, edits, unsends, `Messages in iCloud`) + 24/7 Docker/`systemd`/`launchd` daemon | One-time SEP BAA sign on `id-register` (~every 90 days) |
| **`clearadi-server`** ([`bins/clearadi-server/`](bins/clearadi-server/)) | **2.3 MB** drop-in Anisette v1 (`GET /`) & v3 (`POST /v3/get_headers`) HTTP server + Docker image for SideStore, AltServer, `FindMy.py`, and Apple tooling — zero `.so` files, zero APK downloads | **None** (100% pure software) |
| **`imsg icloud` / `kt` / `focus` / `anisette`** ([Chapter 16](docs/16-icloud-keychain-kt-and-daemon-deployment.md)) | Enumerate iCloud dataclasses, inspect any CloudKit container, unwrap CKKS Keychain & PCS keys, generate/validate 28-char Recovery Keys, verify RFC 9381 Key Transparency ECVRF proofs, and seal/decrypt StatusKit Focus updates | **None** for ClearADI, GrandSlam/MME, CloudKit, CKKS/PCS, offline KT/Focus (`kt inspect` uses IDS) |
| **`apple-adi` & `apple-nac` Crates + `worker/`** ([`crates/`](crates/), [`worker/`](worker/)) | Standalone **Apache-2.0** Rust crates for ClearADI (with `wasm32` target + JS Worker bundle) and NAC/Absinthe v5/v7 — zero `protoc`, zero TLS stack | **None** (100% pure software / WASM) |
| **16-Chapter Protocol Cookbook** ([`docs/`](docs/README.md)) | End-to-end wire specifications, crypto formulas, and binary symbol references covering ClearADI through PQ3, CloudKit PCS, Key Transparency, and `tel:` registration | — |

## Installation

### Prebuilt Binaries (macOS & Linux, x86_64 & arm64)

Prebuilt archives for both `imsg` (`imsg-v*.tar.gz`) and `clearadi-server` (`clearadi-server-v*.tar.gz`), plus `SHA256SUMS.txt`, are published on [GitHub Releases](https://github.com/ehmo/imsg/releases) for `macos-arm64`, `macos-x86_64`, `linux-x86_64`, and `linux-arm64` (including Raspberry Pi).

### Install with Cargo

Requires Rust (`1.89+`) and `protoc` (`brew install protobuf` on macOS or `sudo apt install protobuf-compiler` on Debian/Ubuntu):

```bash
# Flagship iMessage / iCloud / KT CLI
cargo install --git https://github.com/ehmo/imsg --locked

# Standalone ClearADI Anisette v1/v3 HTTP server
cargo install --git https://github.com/ehmo/imsg clearadi-server --locked
```

### Install with Homebrew

Homebrew installs `rust` and `protobuf` automatically. Clone the repo and install either formula:

```bash
git clone https://github.com/ehmo/imsg.git
brew install --HEAD ./imsg/Formula/imsg.rb              # installs both `imsg` and `clearadi-server`
brew install --HEAD ./imsg/Formula/clearadi-server.rb   # installs `clearadi-server` only
```

Or run `./scripts/install.sh` after cloning.

---

## 1. iMessage CLI & Headless Daemon (`imsg`)

Run the guided setup wizard to provision ClearADI, sign in with 2FA, mint certificates, enroll APNs, and register your device:

```bash
imsg setup
imsg doctor
imsg verify --loopback
```

Send, receive, and manage conversations:

```bash
imsg query friend@example.com
imsg send friend@example.com "Hello from imsg" --retry-5032 --wait 5
imsg send friend@example.com --bold --text-effect explode "Rich text works" --wait 5
imsg send-file friend@example.com photo.png --caption "Attachment test" --wait 5
imsg listen --download-attachments ./downloads --auto-renew
```

State files (`0600`) live in `$IMSG_STATE_DIR` when set, otherwise an existing `~/.imsg-state`, otherwise `$XDG_DATA_HOME/imsg` (default `~/.local/share/imsg`). The grant directory must be mode `0700`, owned by the daemon user, and never under `/tmp` or a world-writable parent. `imsgd` enforces E.12 and refuses state, grant, and runtime directories in the OS-purged temp area (`$TMPDIR`, `/var/folders`); the plain `imsg` CLI does not.

### Example Session

```text
$ imsg doctor
imsg doctor — state dir: ~/.local/share/imsg
  [OK] ADI / Anisette       provisioned
  [OK] GrandSlam / MME      signed in (dsid=10000000001)
  [OK] IDS auth cert        valid for 89d
  [OK] APNs push identity   valid for 1094d, token=32B
  [OK] IDS Madrid cert      valid for 44d (PQ3/Tetra enabled)
  [OK] Default handle       mailto:alice@example.com
All checks passed.

$ imsg send bob@example.com "Hello over PQ3" --retry-5032 --wait 5
sent guid=11111111-2222-4333-8444-555555555555 group_id=AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE
[confirm] uuid=Some("11111111-2222-4333-8444-555555555555") status=0
[delivered] uuid=Some("11111111-2222-4333-8444-555555555555") from=Some("mailto:bob@example.com")

$ imsg send-file bob@example.com photo.png --caption "MMCS test" --verify-download --wait 5
sent attachment guid=22222222-3333-4444-8555-666666666666 file=photo.png (7850 bytes)
[mmcs-verify] c=151 + MMCS download round-trip OK: 7850 bytes, sha256=e3b0c442...
[confirm] uuid=Some("22222222-3333-4444-8555-666666666666") status=0
[delivered] uuid=Some("22222222-3333-4444-8555-666666666666") from=Some("mailto:bob@example.com")
```

### Headless 24/7 Daemon Deployment (`deploy/`)

Production deployment bundles live in [`deploy/`](deploy/README.md):
- **Docker:** [`deploy/Dockerfile`](deploy/Dockerfile) (Debian-slim image containing both `imsg` and `clearadi-server`)
- **Linux `systemd` (`x86_64` & Raspberry Pi `arm64`):** [`deploy/imsg-listen.service`](deploy/imsg-listen.service) (`ProtectSystem=strict`, `NoNewPrivileges=true`, `UMask=0077`)
- **macOS `launchd`:** [`deploy/com.ehmo.imsg.plist`](deploy/com.ehmo.imsg.plist)

---

## 2. Standalone Anisette v1/v3 Server (`clearadi-server` & WASM)

Need fresh Apple Anisette headers for **SideStore**, **AltServer**, **`FindMy.py`**, or your own Apple client—without downloading Android APKs or running `libCoreADI.so` under emulation?

```bash
# Auto-provision on first startup and listen on 127.0.0.1:6969
clearadi-server serve

# Non-loopback binds refuse to start without a Bearer token
# (CLEARADI_TOKEN or a 0600 CLEARADI_TOKEN_FILE / --token-file; never --token)
CLEARADI_TOKEN="$(openssl rand -hex 24)" \
  clearadi-server serve --bind 0.0.0.0:6969

# One-shot local header dump without running an HTTP server
clearadi-server provision
clearadi-server headers
```

Supported HTTP endpoints:
- `GET /healthz` — unauthenticated JSON health check (`{"ok":true,"provisioned":true,"version":"0.2.0"}`)
- `GET /` and `GET /anisette` — Anisette v1 flat JSON headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id`, `X-MMe-Client-Info`, `X-Apple-I-Client-Time`, `X-Apple-I-TimeZone`, `X-Apple-Locale`)
- `GET` / `POST /v3/get_headers` — Anisette v3 protocol response (`{"result":"Headers", ...}`)
- `POST /v3/provision` — rotate identity (disabled by default; opt in via `--allow-remote-provision`)

Docker & WebAssembly:
- Dedicated Docker image: [`bins/clearadi-server/Dockerfile`](bins/clearadi-server/Dockerfile) & [`bins/clearadi-server/README.md`](bins/clearadi-server/README.md)
- WebAssembly JS worker (Node, Bun, Cloudflare Workers): [`worker/README.md`](worker/README.md)

---

## 3. iCloud, Keychain, Key Transparency & StatusKit CLI

The same pure-Rust authentication and crypto layers inside `imsg` also unlock non-messaging Apple services directly from the CLI (full guide in [Chapter 16](docs/16-icloud-keychain-kt-and-daemon-deployment.md)):

```bash
# Mint fresh local ClearADI Anisette headers offline (after `imsg provision`)
imsg anisette --v3

# Enumerate all enabled iCloud dataclasses and account iCDP/PCS policy
imsg icloud services --json

# List CloudKit zones across Messages, Photos, Keychain, Notes, Reminders, Drive, or custom containers
imsg icloud zones --container keychain
imsg icloud zones --container notes

# Inspect encrypted CKKS Keychain records, or unwrap & list decrypted metadata / PCS service keys
imsg icloud keychain --zone ProtectedCloudStorage
IMSG_CKKS_TLK_HEX="<64-hex>" imsg icloud keychain --zone ProtectedCloudStorage --pcs-only

# Generate or validate a 28-character Apple Account Recovery Key (100% offline)
imsg icloud recovery-key generate
imsg icloud recovery-key normalize "ABCD-EFGH-2345-6789-JKLM-NPQR-STUV"

# Key Transparency: live peer inspection (KT unverified; library-only), offline RFC 9381 ECVRF verify, and KtGossipData decode
imsg kt inspect friend@example.com
imsg kt verify-vrf --pubkey "<64-hex>" --alpha "mailto:friend@example.com" --proof "<160-hex>" --suite ell2
imsg kt gossip-decode "<hex-or-base64>"

# StatusKit Focus availability: offline AES-256-GCM sealing and decryption
imsg focus encode --dnd --mode com.apple.donotdisturb.mode.default --channel CH-FOCUS-1
imsg focus decode --channel CH-FOCUS-1 --key-hex "<64-hex>" "<encrypted_b64>"
```

---

## 4. Standalone Rust & WASM Crates

Use the full `imsg` library, or pull only the lightweight **Apache-2.0** `apple-adi` / `apple-nac` crates with zero `protoc` or TLS dependencies:

```toml
[dependencies]
# Full stack (GSA, MME, IDS, APNs, PQ3/Tetra, MMCS, CloudKit, PCS/CKKS/Escrow/Octagon, KT, StatusKit)
imsg = { git = "https://github.com/ehmo/imsg" }

# Or depend only on the standalone Apache-2.0 primitives:
apple-adi = { git = "https://github.com/ehmo/imsg" }                     # ClearADI (+ features = ["wasm"])
apple-nac = { git = "https://github.com/ehmo/imsg" }                     # NAC/Absinthe v5 + v7
```

Try the included runnable examples (two work 100% offline without credentials):

```bash
cargo run --example anisette_only          # Offline ClearADI header generation demo
cargo run --example icloud_crypto_demo     # Offline PCS AES-SIV + Octagon + KT ECVRF/Merkle + StatusKit demo
cargo run --example send_message           # Send one PQ3/Tetra iMessage from Rust
cargo run --example listen_bot             # Headless PQ3/Tetra auto-reply bot over APNs
```

See [Chapter 15](docs/15-workspace-crates-and-clearadi-server.md) and [AGENTS.md](AGENTS.md) for library integration details.

---

## Hardware Trust Requirement

> [!IMPORTANT]
> **Only one operation in the entire repository requires Apple hardware:** one-time Secure Enclave BAA signing during iMessage `id-register` (roughly once every 90 days).
>
> Everything else—**`clearadi-server`**, **`apple-adi`**, **`apple-nac`**, **`worker/` WASM**, **`imsg anisette`**, **GrandSlam/MME login**, **CloudKit/PCS/CKKS**, **offline Key Transparency & StatusKit**, and all daily iMessage sending/receiving/MMCS after `ids_cert.der` is issued—runs 100% in pure Rust on Linux, macOS, BSD, or WebAssembly with **zero Apple hardware**.

- **Supported Apple hardware for `id-register`:** A spare jailbroken iPhone/iPad dongle (`scripts/baa-signer/build-ios.sh`, recommended so every Mac stays 100% stock SIP-enabled), a dedicated Apple Silicon/T2 Mac mini with SIP/AMFI disabled (`scripts/baa-signer/build-macos.sh`), or a 5-minute temporary SIP toggle once every ~90 days. Stock macOS with SIP + AMFI always enabled blocks `DeviceIdentity.framework` (`Code=-25`); do not disable SIP permanently on an everyday Mac.
- **No dedicated or unregistered Mac needed:** `imsg` registers as a separate independent device on your Apple ID and never touches `Messages.app` or macOS `identityservicesd`.
- **Fail-closed verification:** `imsg register` checks live `id-query` immediately after registration and fails if Apple did not publish your exact push token. Run `imsg verify --loopback` at any time to test registration, delivery, and renewal independently.
- **Account safety and recovery:** Activate new Apple IDs on a real Apple device first, and use a spare account for testing. If Apple blocks an account (`6005`/`6009`) and genuine devices fail iMessage activation, stop retrying and request manual reinstatement at [apple.co/IMFT-mac](https://apple.co/IMFT-mac).

Read [docs/13-setup-and-baa-helper-guide.md](docs/13-setup-and-baa-helper-guide.md) and [scripts/baa-signer/README.md](scripts/baa-signer/README.md) for full instructions.

## Protocol Cookbook (`docs/`)

Each section documents one Apple service with binary locations, symbols, annotated disassembly, wire formats, and crypto formulas. Follow them in order to reimplement the full stack.

| Section | Topic |
| --- | --- |
| [01-architecture-overview.md](docs/01-architecture-overview.md) | End-to-end trust chain, local daemons, Apple Root CA pinning |
| [02-adi-and-anisette.md](docs/02-adi-and-anisette.md) | ClearADI machine provisioning (`spim`/`cpim`/`ptm`/`tk`) and OTP |
| [03-nac-absinthe.md](docs/03-nac-absinthe.md) | NAC / Absinthe v5 (517 B) and v7 (597 B) validation data |
| [04-grandslam-srp-and-2fa.md](docs/04-grandslam-srp-and-2fa.md) | GrandSlam RFC 5054 SRP-6a (`s2k`/`s2k_fo`), `spd`, 2FA, `apptokens` |
| [05-mme-delegates-and-tokens.md](docs/05-mme-delegates-and-tokens.md) | MobileMe delegate tokens (`com.apple.private.ids`, `com.apple.mobileme`) |
| [06-ids-registration-and-baa.md](docs/06-ids-registration-and-baa.md) | IDS server bag, RSA-2048 CSR, `authenticateDS`, BAA headers, `id-register` |
| [07-apns-courier-transport.md](docs/07-apns-courier-transport.md) | Albert activation, RSA-1024 mTLS, `apns-pack-v1` packet framing |
| [08-message-crypto-ngm-and-pq3.md](docs/08-message-crypto-ngm-and-pq3.md) | Legacy Pair, NGM-EC, and PQ3 / Tetra (ML-KEM-1024 + ML-KEM-768) |
| [09-imessage-wire-and-features.md](docs/09-imessage-wire-and-features.md) | Madrid commands (`c=96`..`c=255`), rich text, tapbacks, edits, groups, balloons |
| [10-mmcs-attachments.md](docs/10-mmcs-attachments.md) | MMCS V1/V2 encrypted attachment upload (`c=150`) and download (`c=151`) |
| [11-cloudkit-messages-and-pcs.md](docs/11-cloudkit-messages-and-pcs.md) | CloudKit protobufs, 3-level PCS unwrap, CKKS, Escrow SRP, Photos |
| [12-key-transparency-sender-key-and-ecosystem.md](docs/12-key-transparency-sender-key-and-ecosystem.md) | Key Transparency ECVRF/Merkle, SenderKey, StatusKit, `LocalStore` |
| [13-setup-and-baa-helper-guide.md](docs/13-setup-and-baa-helper-guide.md) | Beginner install, Mac/iOS BAA signer, `imsg setup`, `imsg verify` |
| [14-phone-number-registration.md](docs/14-phone-number-registration.md) | Phone number (`tel:`) silent-SMS `REG-REQ`/`REG-RESP`, `id-authenticate-P`, re-auth |
| [15-workspace-crates-and-clearadi-server.md](docs/15-workspace-crates-and-clearadi-server.md) | Modular Cargo workspace (`apple-adi`, `apple-nac`), `clearadi-server`, WASM `worker/` |
| [16-icloud-keychain-kt-and-daemon-deployment.md](docs/16-icloud-keychain-kt-and-daemon-deployment.md) | `imsg anisette`, `imsg icloud`, `imsg kt`, `imsg focus`, Docker / `systemd` / `launchd` |

## Repository Structure

| Directory | Contents |
| --- | --- |
| `crates/apple-adi/` | Standalone Apache-2.0 ClearADI Anisette provisioning & OTP crate (+ `wasm` feature) |
| `crates/apple-nac/` | Standalone Apache-2.0 NAC / Absinthe v5 (517 B) & v7 (597 B) crate |
| `bins/clearadi-server/` | Standalone pure-Rust Anisette v1/v3 HTTP server binary + Dockerfile |
| `worker/` | WebAssembly JavaScript harness for Node, Bun, and Cloudflare Workers |
| `deploy/` | Headless 24/7 daemon templates (`Dockerfile`, `systemd`, macOS `launchd`) |
| `src/` | Root `imsg` library (re-exports workspace crates) and `imsg` CLI binary |
| `docs/` | Step-by-step protocol cookbook (`01` through `16`) |
| `proto/` | CloudKit and MMCS protobuf definitions |
| `examples/` | Runnable Rust examples (`send_message`, `anisette_only`, `icloud_crypto_demo`, `listen_bot`) |
| `tests/` | Offline unit and integration test suites (`cleanroom_integration`, `protocol_coverage`) |
| `scripts/` | Install helper and universal macOS/iOS SEP BAA signer (`scripts/baa-signer/`) |
| `Formula/` | Homebrew formulae (`imsg.rb`, `clearadi-server.rb`) |
| `media/` | Protocol architecture SVGs and GitHub social preview banner (`social-preview.png`) |

## CLI Command Reference

| Command | Purpose |
| --- | --- |
| `imsg setup` | Run the guided 6-step setup wizard |
| `imsg doctor` | Verify local certificates, keys, tokens, and default handle |
| `imsg verify [--baa-only] [--loopback]` | Live-verify BAA signer, IDS reachability, and loopback delivery |
| `imsg provision` | Run one-time ClearADI machine provisioning |
| `imsg login` / `imsg twofa <code>` | Authenticate Apple ID via GrandSlam SRP + 2FA |
| `imsg auth-cert` | Mint RSA-2048 IDS auth certificate (`authenticateDS`) |
| `imsg import-push <cert> <key> --connect` | Import an Apple Push Services cert/key and fetch 32-byte push token |
| `imsg enroll-push` | Enroll APNs push cert via Albert (requires FairPlay activation env vars) |
| `imsg register` | Register handle and PQ3/NGM keys with IDS (`id-register`) |
| `imsg handles` | List confirmed and candidate handles on the account |
| `imsg query <handle>` | Resolve peer devices, tokens, and PQ3/feature capabilities |
| `imsg send <handle> [opts] <text>` | Send plain text, rich text, effects, replies, or link previews |
| `imsg send-file <handle> <path>` | Encrypt and upload attachment via MMCS and send over PQ3 |
| `imsg react` / `receipt` / `edit` / `unsend` / `typing` | Tapbacks, receipts, edits, retractions, and typing indicators |
| `imsg group-rename` / `group-participants` / `group-photo` | Manage group chats (`c=190`) |
| `imsg listen` | Run persistent APNs courier daemon and update `LocalStore` |
| `imsg chats` / `history <chat_id>` | Inspect local conversations and messages |
| `imsg zones` / `read` / `poll` / `attachment` / `photos` | Read Messages in iCloud and iCloud Photos via CloudKit + PCS |
| `imsg anisette [--v3]` | Print fresh local ClearADI Anisette headers JSON (offline after `provision`) |
| `imsg icloud <services\|zones\|keychain\|recovery-key\|photos>` | Inspect iCloud dataclasses, arbitrary CloudKit zones, CKKS Keychain/PCS keys, or 28-char Recovery Keys |
| `imsg kt <inspect\|verify-vrf\|gossip-decode>` | Inspect peer KT metadata (`kt_verified: null`; KT is library-only and not enforced on peer keys), verify RFC 9381 ECVRF proofs, or decode `KtGossipData` |
| `imsg focus <encode\|decode>` | Seal or decrypt StatusKit Focus availability (`SKStatusPayload`) updates |
| `clearadi-server <serve\|provision\|headers>` | Standalone Anisette v1/v3 HTTP server and one-shot CLI (`bins/clearadi-server/`) |

## Building and Testing

```bash
cargo test --workspace --locked
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --locked
RUSTFLAGS="-D warnings" cargo check -p apple-adi --features wasm --locked
RUSTFLAGS="-D warnings" cargo check -p imsg --lib --no-default-features --features adi-wasm --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
```

## Automation Integration

See [AGENTS.md](AGENTS.md) for instructions on integrating `imsg` and `clearadi-server` into automated pipelines and downstream toolchains.

## Protocol Scope and Capabilities

`imsg` implements Apple's authentication, messaging, and cloud-encryption stack in pure Rust from macOS system frameworks and Apple wire protocols (`proto/apple_cloudkit.proto`, `proto/apple_mmcs.proto`, and Apple Escrow Service Root CA certificates extracted from macOS). See [NOTICE](NOTICE) for details on the embedded certificates, workspace crate licensing, and offline ADI/NAC constant tables (`crates/apple-adi/assets/*.bin`, `crates/apple-nac/assets/*.bin`).

| Layer | Implemented in `imsg` |
| --- | --- |
| **Form Factor** | Cargo workspace (`apple-adi`, `apple-nac`, `imsg`), standalone `imsg` CLI, standalone `clearadi-server` HTTP server + Docker, `worker/` WASM bundle, `deploy/` daemon bundle, and 16-chapter cookbook |
| **Anisette / ClearADI & NAC** | Standalone Apache-2.0 `apple-adi` (Rust + WASM) & `apple-nac` (NAC v5 517 B and strict NAC v7 597 B, `crates/apple-nac/src/v7.rs`), plus `clearadi-server` |
| **APNs & IDS Registration** | Packed `apns-pack-v1` courier, 2026 SEP BAA/UCRT signing (`baa-*` + `x-apple-baa-*`), universal Mac/iOS `baa_signer`, fail-closed `id-query` verification |
| **E2E Encryption** | Legacy Pair (`pair`), NGM-EC (`pair-ec`), and PQ3 / Tetra (`pair-tetra`: ML-KEM-1024 AKE + ML-KEM-768 ratchet) |
| **Key Transparency (CKV)** | RFC 9381 `ECVRF-ED25519-SHA512-Elligator2` (suite `0x04`) & `TAI` (suite `0x03`), RFC 6962 proofs, 256-bit sparse map, PQ3 gossip, `imsg kt` CLI |
| **CloudKit, PCS, CKKS & Escrow** | Multi-container CloudKit sync, 3-level PCS unwrap, `PCSKeyEnvelopeDecrypt`, `CkcodeRecordTransport`, CKKS, Escrow SRP, Octagon, Messages in iCloud, iCloud Photos, and `imsg icloud` CLI |
| **Group `SenderKey` & `StatusKit`** | Standalone `IDSGroupEncryptionKeyMaterial` ratchet, `SKStatusPayload` AES-256-GCM codecs, and `imsg focus` CLI |
| **iMessage Features** | Text, replies, edits, unsends, tapbacks, sticker tapbacks (`2007`/`3007`), iOS 18 `TextEffect` (`1..=12`), group management (`c=190`), balloons, and MMCS V2 attachments |
| **Phone Number (`tel:`) Reg** | `REG-REQ`/`REG-RESP` v3 codec, `SmsGateway` trait, and `id-authenticate-P` protocol spec |
| **Protocol Documentation** | 16-chapter cookbook (`docs/`) covering wire schemas, disassembly references, workspace crates, and headless daemon deployment |

## Acknowledgments

`imsg` uses or builds on the following third-party work:

- **[open-madrid](https://github.com/fenleon/open-madrid)** (Apache-2.0): De-obfuscated ClearADI provisioning/OTP algorithms, direct NAC v5 signing logic, and precomputed constant lookup tables (`crates/apple-adi/`, `crates/apple-nac/`).
- **[MITNC-1.0](https://github.com/the-shop/mitnc)**: License text used in [LICENSE](LICENSE).
- **Rust crate dependencies:** [RustCrypto](https://github.com/RustCrypto) (`ml-kem`, `aes`, `aes-gcm`, `aes-siv`, `cbc`, `sha2`, `sha1`, `hmac`, `pbkdf2`, `zeroize`), [`ring`](https://github.com/briansmith/ring), [`rustls`](https://github.com/rustls/rustls), [`ureq`](https://github.com/algesten/ureq), [`prost`](https://github.com/tokio-rs/prost), [`plist`](https://github.com/ebarnard/rust-plist), [`serde`](https://github.com/serde-rs/serde), [`flate2`](https://github.com/rust-lang/flate2-rs), [`num-bigint`](https://github.com/rust-num/num-bigint), and [`wasm-bindgen`](https://github.com/rustwasm/wasm-bindgen).

See [NOTICE](NOTICE) for file-level attribution and certificate provenance.

## FAQ

**Can I use `clearadi-server` or `apple-adi` without iMessage or Apple hardware?**
Yes. `clearadi-server`, `apple-adi`, `apple-nac`, and `worker/` run 100% in pure software (or WebAssembly) with zero Apple hardware, zero `.so` libraries, and zero Android APK downloads.

**Can `imsg` run on Linux without a Mac?**
Yes. Only one step needs Apple hardware: signing the iMessage `id-register` request with an Apple Secure Enclave roughly once every 90 days. After Apple issues `ids_cert.der`, all sending, receiving, MMCS transfers, and CloudKit sync run in pure Rust on Linux (`x86_64` / `arm64`), macOS, or BSD.

**Does `imsg` touch or break `Messages.app`?**
No. `imsg` registers as an independent device on your Apple ID and never reads or modifies `Messages.app` or macOS `identityservicesd`.

**Can `imsg` inspect iCloud services beyond iMessage?**
Yes. `imsg icloud services`, `imsg icloud zones --container <name>`, `imsg icloud keychain`, and `imsg photos` use the same GrandSlam → MME → CloudKit/CKKS/PCS chain to inspect any iCloud container on the account.

**Does `imsg` support phone numbers (`tel:`) or RCS?**
`imsg` sends to and receives from both `mailto:` and `tel:` iMessage handles. Registering a SIM phone number directly requires carrier silent-SMS (`REG-REQ`/`REG-RESP`, documented in [Chapter 14](docs/14-phone-number-registration.md)). Carrier SMS/RCS fallback is out of scope.

**Can Apple block a test account during setup?**
Yes. Activate new Apple IDs on a real Apple device first, register over a residential IP, and test on a spare account. If Apple blocks activation (`6005`/`6009`), stop retrying and request reinstatement at [apple.co/IMFT-mac](https://apple.co/IMFT-mac).

**Why are pull requests closed and why MITNC-1.0?**
See [CONTRIBUTING.md](CONTRIBUTING.md) for the issue-only workflow, [LICENSE](LICENSE) for MITNC-1.0 terms on `imsg`/`clearadi-server`, and [NOTICE](NOTICE) for Apache-2.0 terms on `crates/apple-adi` and `crates/apple-nac`.

## Contributing

Pull requests are not accepted and will be closed. Open an issue for ideas, bug reports, or comments. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

`imsg` is an independent protocol research project and is not affiliated with, endorsed by, or sponsored by Apple Inc. Apple, iMessage, APNs, iCloud, Mac, iPhone, and iPad are trademarks of Apple Inc. Use `imsg` only with Apple accounts and devices you own or are authorized to test.

## License

Root `imsg` and `bins/clearadi-server` are licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** ([LICENSE](LICENSE)). Standalone crates `crates/apple-adi` and `crates/apple-nac` are licensed under **Apache-2.0**. See [NOTICE](NOTICE) for full terms and third-party attribution.
