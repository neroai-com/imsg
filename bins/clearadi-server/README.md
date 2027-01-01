# `clearadi-server`

Standalone, pure-Rust **Anisette v1 & v3 HTTP server** powered by [`apple-adi`](../../crates/apple-adi/).

- **Zero Apple binaries:** No `libCoreADI.so`, no Android Apple Music APK downloads, no QEMU/Unicorn emulators.
- **Drop-in compatible:** Serves both Anisette v1 (`GET /`, `GET /anisette`) and Anisette v3 (`GET`/`POST /v3/get_headers`) JSON headers for SideStore, AltServer, `FindMy.py`, and `imsg`.
- **Small & hardened:** Atomic `0600` state files, in-memory thread-safe OTP generation, loopback bind by default, Bearer token required for any non-loopback bind, and `/healthz` health check.

## Install & Run

```bash
# Build from the workspace root
cargo build --release --locked -p clearadi-server --bin clearadi-server

# Start listening on 127.0.0.1:6969 (auto-provisions on first start)
./target/release/clearadi-server serve

# Or provision once and inspect one header set without running a server
./target/release/clearadi-server provision
./target/release/clearadi-server headers
```

### With Bearer Token Auth (Required for Non-Loopback Binds)

The server binds `127.0.0.1:6969` by default. Any other bind address refuses to start unless a Bearer token is configured. Pass the token through `CLEARADI_TOKEN` or a `0600` file (`CLEARADI_TOKEN_FILE` / `--token-file`). `--token` on argv is rejected.

```bash
CLEARADI_TOKEN="$(openssl rand -hex 24)" \
  clearadi-server serve --bind 0.0.0.0:6969
```

### Docker

Build from the repository root:

```bash
docker build -f bins/clearadi-server/Dockerfile -t clearadi-server:latest .
# Default bind is 127.0.0.1 inside the container. Host access needs --network host,
# or an explicit non-loopback bind plus a token:
docker run -d --name clearadi-server \
  --network host \
  -v clearadi-state:/var/lib/clearadi/state \
  clearadi-server:latest

# Published ports require a non-loopback bind and a token; the server refuses to start otherwise:
docker run -d --name clearadi-server \
  -p 127.0.0.1:6969:6969 \
  -e CLEARADI_BIND=0.0.0.0:6969 \
  -e CLEARADI_TOKEN="$(openssl rand -hex 24)" \
  -v clearadi-state:/var/lib/clearadi/state \
  clearadi-server:latest
```

## HTTP Endpoints

| Method & Path | Auth | Response |
| --- | --- | --- |
| `GET /healthz` | None | `{"ok":true,"provisioned":true,"version":"0.2.0"}` |
| `GET /` or `GET /anisette` | Required when a token is configured; mandatory on non-loopback binds | Flat Anisette v1 headers JSON (`X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id`, `X-MMe-Client-Info`, `X-Apple-I-Client-Time`, `X-Apple-I-TimeZone`, `X-Apple-Locale`) |
| `GET\|POST /v3/get_headers` | Required when a token is configured; mandatory on non-loopback binds | Anisette v3 envelope (`{"result":"Headers", ...}`) |
| `POST /v3/provision` | Required Bearer + `--allow-remote-provision` | Rotates the provisioned device identity |

## Using with `imsg`

```bash
IMSG_ANISETTE_URL=http://127.0.0.1:6969 imsg login

# If `clearadi-server` was started with `CLEARADI_TOKEN` / `--token-file`:
IMSG_ANISETTE_URL=http://127.0.0.1:6969 IMSG_ANISETTE_TOKEN="$CLEARADI_TOKEN" imsg login
```
