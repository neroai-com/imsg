# ClearADI WebAssembly Worker (`worker/`)

JavaScript / WebAssembly wrapper around [`crates/apple-adi`](../crates/apple-adi/) providing Anisette v1 (`/`, `/anisette`) and v3 (`/v3/get_headers`) headers with zero native binaries.

## Build the WASM Package

Install `wasm-pack` and the `wasm32-unknown-unknown` target, then build `apple-adi` into `worker/pkg/`:

```bash
rustup target add wasm32-unknown-unknown
wasm-pack build crates/apple-adi --target web --features wasm --out-dir ../../worker/pkg
```

You can also verify the WASM build directly with Cargo:

```bash
cargo check -p apple-adi --features wasm
```

## Running in Node.js

Apple's `gsa.apple.com` chains to Apple's private Root CA (`src/adi_apple_root.pem`), which is not in Node's default CA bundle. Pass `NODE_EXTRA_CA_CERTS`:

```bash
NODE_EXTRA_CA_CERTS=src/adi_apple_root.pem node -e '
  import fs from "node:fs";
  import { AdiClient } from "./worker/src/adi.js";
  const wasmModule = fs.readFileSync("./worker/pkg/apple_adi_bg.wasm");
  const client = new AdiClient({ wasmModule });
  console.log(await client.anisette());
'
```

## Cloudflare Workers Note

`API_TOKEN` is mandatory. The worker fails closed when the secret is unset: every route except `GET|HEAD /healthz` returns `401`. `/healthz` returns only `{"ok":true}` and does not report provisioning state. Set the secret with `wrangler secret put API_TOKEN` before exposing any edge endpoint. Token comparison is constant-time.

The worker plane must run behind TLS. Cloudflare Workers terminate TLS at the edge, so the isolate cannot bind a listen socket; the handler still refuses plain-HTTP requests whose host is not loopback (`127.0.0.1`, `::1`, `localhost`). Local `wrangler dev` on loopback HTTP is allowed. Custom domains and `workers.dev` must be served over HTTPS.

> **TLS Root CA Requirement:** `gsa.apple.com` uses Apple's private Root CA (`src/adi_apple_root.pem`). Standard Cloudflare Workers outbound `fetch()` uses the public WebPKI trust store and may reject Apple's private root unless proxied or routed over a custom TLS socket. For a turnkey self-hosted HTTP server that pins Apple's Root CA natively out of the box, use [`bins/clearadi-server`](../bins/clearadi-server/).
