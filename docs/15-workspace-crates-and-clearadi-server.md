# Chapter 15: Modular Workspace Crates, `clearadi-server`, and WebAssembly (`worker/`)

Starting with `v0.2.0`, `imsg` is organized as a Cargo workspace so downstream projects can consume Apple's low-level authentication primitives independently without pulling the entire iMessage client stack.

## 1. Workspace Architecture

```text
imsg/ (Cargo workspace root + flagship `imsg` crate & CLI)
├── crates/
│   ├── apple-adi/          # Pure-Rust + WASM ClearADI provisioning & OTP (Apache-2.0)
│   └── apple-nac/          # Pure-Rust NAC / Absinthe v5 (517 B) & v7 (597 B) (Apache-2.0)
├── bins/
│   └── clearadi-server/    # Standalone Anisette v1/v3 HTTP server binary + Dockerfile
├── worker/                 # JavaScript + WASM ClearADI harness (Node, Bun, Workers)
└── src/                    # Root `imsg` library (re-exports apple-adi & apple-nac) + `imsg` CLI
```

### Licensing Separation
- `crates/apple-adi` and `crates/apple-nac` contain the clean-room ClearADI and direct NAC algorithms ported from `open-madrid` and are cleanly licensed under **Apache-2.0**.
- Root `imsg` and `bins/clearadi-server` are licensed under **MITNC-1.0** (`LICENSE`).
- Backwards compatibility is preserved: `imsg::adi_provision_direct`, `imsg::adi_otp_direct`, `imsg::nac_direct`, `imsg::nac_sign_direct`, `imsg::nac_v7`, `imsg::nacclean`, and `imsg::wasm_api` remain re-exported at their exact paths.

## 2. Using `apple-adi` and `apple-nac` Directly

Add only the crate you need in `Cargo.toml`:

```toml
[dependencies]
apple-adi = { git = "https://github.com/ehmo/imsg" }
apple-nac = { git = "https://github.com/ehmo/imsg" }
```

- **`apple-adi`** depends only on `sha2`, `rand`, `thiserror`, and `zeroize` (plus optional `wasm-bindgen` under `--features wasm`). It never invokes `protoc`, `rustls`, or `ureq`.
- **`apple-nac`** embeds its own RFC 8017 OAEP-SHA1 encoder (`oaep_sha1_encode`), Apple Root CA certificate verification, v5 517-byte signing (`sign::mint`), and strict v7 container parsing (`v7::parse_validation_v7`).

See [`examples/anisette_only.rs`](../examples/anisette_only.rs) for a runnable offline example.

## 3. Standalone `clearadi-server`

`clearadi-server` is a drop-in pure-Rust Anisette v1 & v3 HTTP server with **zero Apple binaries, zero `.so` files, and zero Android APK downloads**.

### Build and Run

```bash
cargo build --release --locked -p clearadi-server --bin clearadi-server

# Auto-provision on first startup and listen on 127.0.0.1:6969
./target/release/clearadi-server serve

# Non-loopback binds refuse to start without a Bearer token
# Token: CLEARADI_TOKEN or 0600 CLEARADI_TOKEN_FILE / --token-file (never --token)
CLEARADI_TOKEN="$(openssl rand -hex 24)" \
  ./target/release/clearadi-server serve --bind 0.0.0.0:6969
```

### Supported Endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/healthz` | `GET` | Unauthenticated JSON health check (`{"ok":true,"provisioned":true,"version":"..."}`) |
| `/` or `/anisette` | `GET` | Anisette v1 flat JSON headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id`, `X-MMe-Client-Info`, `X-Apple-I-Client-Time`, `X-Apple-I-TimeZone`, `X-Apple-Locale`) |
| `/v3/get_headers` | `GET` or `POST` | Anisette v3 protocol response (`{"result":"Headers", ...}`) |
| `/v3/provision` | `POST` | Rotates provisioned identity (disabled unless `--allow-remote-provision` is passed) |

### Docker Deployment

```bash
docker build -f bins/clearadi-server/Dockerfile -t clearadi-server:latest .
# Image default bind is 127.0.0.1:6969. Use --network host for host access,
# or publish a port only with an explicit non-loopback bind plus a token.
docker run -d --name clearadi-server \
  --network host \
  -v clearadi-state:/var/lib/clearadi/state \
  clearadi-server:latest
```

## 4. WebAssembly Worker (`worker/`)

Build the WebAssembly package directly from `crates/apple-adi`:

```bash
rustup target add wasm32-unknown-unknown
wasm-pack build crates/apple-adi --target web --features wasm --out-dir ../../worker/pkg
```

See [`worker/README.md`](../worker/README.md) for Node.js (`NODE_EXTRA_CA_CERTS=src/adi_apple_root.pem`) and Cloudflare Workers TLS notes. `API_TOKEN` is mandatory. The worker refuses plain-HTTP requests whose host is not loopback; production traffic must be HTTPS (Cloudflare terminates TLS at the edge).

## 5. Verification Checklist

- [ ] `RUSTFLAGS="-D warnings" cargo check --workspace --all-targets` exits `0`.
- [ ] `RUSTFLAGS="-D warnings" cargo check -p apple-adi --features wasm` exits `0`.
- [ ] `cargo test -p apple-adi -p apple-nac -p clearadi-server` passes 100% offline.
- [ ] `clearadi-server serve` returns `200 OK` on `/healthz`, `/`, and `/v3/get_headers`.
