# Chapter 16: iCloud Keychain, Key Transparency, StatusKit CLI, and Headless Daemon Deployment

Beyond iMessage courier transport, `imsg` includes full pure-Rust implementations of Apple's **CloudKit/PCS/CKKS**, **Key Transparency (CKV)**, **StatusKit Focus**, and **ClearADI** stacks. This chapter documents the CLI commands that expose those subsystems and the production templates for running `imsg` headlessly 24/7.

## 1. Local ClearADI Headers (`imsg anisette`)

After running `imsg provision` once, you can mint fresh Anisette headers locally without touching Apple's servers:

```bash
imsg anisette        # Anisette v1 flat JSON
imsg anisette --v3   # Anisette v3 envelope ({"result":"Headers", ...})
```

## 2. iCloud Services, Arbitrary Containers, CKKS Keychain & Recovery Keys (`imsg icloud`)

The same GrandSlam → MME → CloudKit unlock chain reaches every Apple CloudKit container on the account:

### Enumerate Account Dataclasses & Policy

```bash
imsg icloud services
imsg icloud services --json
```

Displays `iCDPEnabled`, `pcsDeleted`, `escrow_proxy_url`, and every enabled `com.apple.mobileme` dataclass.

### List Zones in Any CloudKit Container

```bash
imsg icloud zones --container messages
imsg icloud zones --container keychain
imsg icloud zones --container photos
imsg icloud zones --container notes
imsg icloud zones --container reminders
imsg icloud zones --container drive
imsg icloud zones --container com.apple.CustomContainer --bundle com.apple.cloudd
```

### Inspect & Decrypt CKKS Keychain Zones

Query encrypted `synckey` and `item` counts in `com.apple.security.keychain`:

```bash
imsg icloud keychain --zone ProtectedCloudStorage
```

To unwrap the CKKS key hierarchy and list decrypted item metadata (or extract PCS service keys) using a 32-byte or 64-byte Top-Level Key (TLK):

```bash
IMSG_CKKS_TLK_HEX="<64-hex>" imsg icloud keychain --zone ProtectedCloudStorage --json
IMSG_CKKS_TLK_HEX="<64-hex>" imsg icloud keychain --zone ProtectedCloudStorage --pcs-only
```

Secret values (`v_data`) are redacted by default; only item UUIDs, labels, services, access groups, and byte lengths are displayed.

### Offline 28-Character Apple Account Recovery Keys

```bash
imsg icloud recovery-key generate
imsg icloud recovery-key normalize "ABCD-EFGH-2345-6789-JKLM-NPQR-STUV"
```

## 3. Key Transparency / Contact Key Verification (`imsg kt`)

### Live Peer Device KT Inspection

```bash
imsg kt inspect friend@example.com
```

Resolves peer devices via `id-query` and prints each device's redacted `push_token_hex` (short prefix plus `<redacted>`), `has_ngm`, `has_tetra_pq3`, `tetra_version`, `kt_version`, and `linked_uris`. Output always includes `"kt_verified": null`. Key Transparency verification is library-only (`src/kt.rs` ECVRF/Merkle helpers) and is **not** enforced on peer keys used for messaging. `imsg kt inspect` does not label any device as verified.

### Offline RFC 9381 Ed25519 ECVRF Verification

Verify proofs produced by macOS `/usr/libexec/transparencyd` (`ell2`, suite `0x04`, default) or RFC 9381 `tai` (suite `0x03`):

```bash
imsg kt verify-vrf \
  --pubkey "<64-hex-ed25519-pubkey>" \
  --alpha "mailto:friend@example.com" \
  --proof "<160-hex-vrf-proof>" \
  --suite ell2
```

### Offline `KtGossipData` Wire Decoder

```bash
imsg kt gossip-decode "<hex-or-base64-gossip-blob>"
```

## 4. StatusKit Focus Availability (`imsg focus`)

Seal and decrypt Apple `com.apple.availability` Focus payloads (`SKStatusPayload`) offline using AES-256-GCM:

```bash
# Seal a Do-Not-Disturb status update (generates a fresh 32-byte channel key if omitted)
imsg focus encode --dnd --mode com.apple.donotdisturb.mode.default --channel CH-FOCUS-1

# Decrypt and verify the sealed blob
imsg focus decode --channel CH-FOCUS-1 --key-hex "<64-hex>" "<encrypted_b64>"
```

## 5. Headless 24/7 Daemon Deployment (`deploy/`)

Production deployment templates live in [`deploy/`](../deploy/):

- **Linux (`x86_64` & `arm64` / Raspberry Pi):** [`deploy/imsg-listen.service`](../deploy/imsg-listen.service) runs `imsg listen` as an unprivileged `imsg` user with `ProtectSystem=strict`, `NoNewPrivileges=true`, and `UMask=0077`.
- **macOS:** [`deploy/com.ehmo.imsg.plist`](../deploy/com.ehmo.imsg.plist) runs `imsg listen` as a `launchd` UserAgent with restart throttling. Logs are written to `~/Library/Logs/imsg/` (mode `0700`), not `/tmp`. Replace `YOUR_USERNAME` in the plist because `launchd` does not expand `~`.
- **Docker:** [`deploy/Dockerfile`](../deploy/Dockerfile) builds a Debian-slim image containing both `imsg` and `clearadi-server`.

See [`deploy/README.md`](../deploy/README.md) for copy-paste install commands.

## 6. Verification Checklist

- [ ] `imsg icloud recovery-key generate` outputs a 34-character hyphenated key normalizing to 28 characters.
- [ ] `imsg focus encode --dnd ...` round-trips cleanly through `imsg focus decode ...`.
- [ ] `cargo run --example icloud_crypto_demo` passes all 4 offline crypto checks.
- [ ] `plutil -lint deploy/com.ehmo.imsg.plist` reports `OK`.
