# iMessage Protocol Cookbook

Step-by-step protocol specification and reverse-engineering reference for every Apple service in the iMessage stack. Each chapter documents the service role, Apple binary symbols, annotated disassembly, wire schemas, cryptographic equations, and pure-Rust reference modules.

> [!NOTE]
> Follow chapters `01` through `12` in order to reimplement the full stack in any language. Jump straight to [Chapter 13](13-setup-and-baa-helper-guide.md) to install and run `imsg`.

## Reimplementation Order

| Step | Chapter | Apple Services and Daemons | Rust Reference |
| :---: | --- | --- | --- |
| `01` | [Architecture Overview](01-architecture-overview.md) | Trust chain, TLS roots, daemon map | `src/lib.rs`, `src/tls.rs`, `src/client.rs` |
| `02` | [CoreADI and Anisette](02-adi-and-anisette.md) | `libCoreADI`, `akd`, `gsa.apple.com` | `crates/apple-adi/`, `src/adi_provision.rs`, `src/anisette.rs` |
| `03` | [NAC and Absinthe](03-nac-absinthe.md) | `IMDAppleServices`, `identity.ess.apple.com` | `crates/apple-nac/`, `src/nac.rs` |
| `04` | [GrandSlam SRP-6a and 2FA](04-grandslam-srp-and-2fa.md) | `akd`, `AppleIDAuthSupport`, `gsa.apple.com` | `src/srp.rs`, `src/grandslam.rs` |
| `05` | [MME Delegates and Tokens](05-mme-delegates-and-tokens.md) | `AppleAccount`, `setup.icloud.com` | `src/mme.rs` |
| `06` | [IDS Registration and BAA](06-ids-registration-and-baa.md) | `identityservicesd`, `IDSBAASigner`, `FTServices` | `src/csr.rs`, `src/ids.rs`, `src/sms_reg.rs` |
| `07` | [APNs Courier Transport](07-apns-courier-transport.md) | `apsd`, `albert.apple.com`, `courier.push.apple.com:5223` | `src/apns.rs` |
| `08` | [Message Crypto: Pair, NGM, PQ3](08-message-crypto-ngm-and-pq3.md) | `MessageProtection` (Pair, NGM-EC, Tetra) | `src/ngm.rs`, `src/ngm_ec.rs`, `src/tetra.rs`, `src/tetra_session.rs` |
| `09` | [iMessage Wire and Features](09-imessage-wire-and-features.md) | `imagent`, `IMDaemonCore`, Madrid commands | `src/messages.rs`, `src/message_ops.rs`, `src/balloons.rs`, `src/nsarchive.rs` |
| `10` | [MMCS Attachments](10-mmcs-attachments.md) | `IMTransferAgent`, `MMCS`, `IDSFoundation` | `src/mmcs_upload.rs`, `src/mmcs.rs`, `proto/apple_mmcs.proto` |
| `11` | [CloudKit Messages and PCS](11-cloudkit-messages-and-pcs.md) | `MessagesCloudSync`, `ProtectedCloudStorage`, CKKS | `src/cloudkit.rs`, `src/pcs*.rs`, `src/ckks.rs`, `src/escrow*.rs` |
| `12` | [KT, SenderKey, and Ecosystem](12-key-transparency-sender-key-and-ecosystem.md) | `transparencyd`, StatusKit, `LocalStore` | `src/kt.rs`, `src/sender_key.rs`, `src/statuskit.rs`, `src/store.rs` |
| `13` | [Setup, Mac/iOS BAA, and Verification](13-setup-and-baa-helper-guide.md) | Mac mini / iOS BAA signer, `imsg setup`, `imsg verify` | `src/bin/imsg.rs`, `scripts/baa-signer/` |
| `14` | [Phone Number (`tel:`) Registration](14-phone-number-registration.md) | `IDSSMSRegistrationCenter`, `REG-REQ`/`REG-RESP`, `id-authenticate-P`, periodic re-check | `src/sms_reg.rs`, `src/ids.rs` |
| `15` | [Workspace Crates, `clearadi-server`, and WASM](15-workspace-crates-and-clearadi-server.md) | Standalone `apple-adi` / `apple-nac`, Anisette v1/v3 HTTP server, `worker/` | `crates/apple-adi/`, `crates/apple-nac/`, `bins/clearadi-server/`, `worker/` |
| `16` | [iCloud Keychain, KT, Focus CLI, and Daemons](16-icloud-keychain-kt-and-daemon-deployment.md) | `imsg anisette`, `imsg icloud`, `imsg kt`, `imsg focus`, Docker / `systemd` / `launchd` | `src/bin/imsg.rs`, `deploy/` |
| `17` | [Running `imsgd` and `imsg-mcp` locally](17-imsgd-and-imsg-mcp.md) | Account daemon, stdio MCP front end, human send approvals, MITNC-1.0 Excluded-Party guardrail | `bins/imsgd/`, `bins/imsg-mcp/` |

## Reading Conventions

| Notation | Meaning |
| --- | --- |
| `a \|\| b` | Byte concatenation of `a` followed by `b` |
| `u32be(x)` / `u32le(x)` | Unsigned 32-bit big-endian / little-endian integer |
| `u64be(x)` / `f64le(x)` | Unsigned 64-bit big-endian / IEEE-754 little-endian double |
| `0x01 0x08` | Raw hexadecimal byte sequence |
| `arm64e` / `x86-64` | Virtual addresses from Apple dyld shared cache or standalone Mach-O binaries |

> [!TIP]
> Each chapter ends with a verification checklist. Pass every item before moving to the next service.
