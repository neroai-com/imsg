# `apple-adi`

Pure-Rust and WebAssembly **ClearADI** implementation of Apple's Anisette machine provisioning (`spim` → `cpim`, `ptm`/`tk` → `ProvisionedData`) and offline OTP generation (`X-Apple-I-MD`, `X-Apple-I-MD-M`).

- **Zero Apple binaries:** No `libCoreADI.so`, no Android Apple Music APK downloads, no Unicorn/QEMU emulators.
- **Tiny dependency surface:** `sha2`, `rand`, `thiserror`, `zeroize` (plus optional `wasm-bindgen` under `--features wasm`).
- **License:** Apache-2.0 (ported from [`open-madrid`](https://github.com/fenleon/open-madrid)).

## Usage

```rust,no_run
use apple_adi::{
    anisette_otp, build_cpim, decrypt_ptm, encrypt, init_session, parse_ptm, parse_spim,
    CpimRandom, ProvisionedData,
};

let random = CpimRandom::random();

// 1. After receiving `spim` from Apple's `startMachineProvisioning`:
let spim_parts = parse_spim(&spim_bytes).expect("valid spim");
let ctx = init_session(spim_parts.payload);
let cpim = build_cpim(
    &ctx,
    spim_parts.payload,
    spim_parts.trailing,
    -2,
    unix_secs,
    &random,
)?;

// 2. After receiving `ptm` and 16-byte `tk` from `finishMachineProvisioning`:
let ptm_parts = parse_ptm(&ptm_bytes).expect("valid ptm");
let key = encrypt(&ctx, None, &tk16);
let key16: [u8; 16] = key.try_into().expect("16-byte key");
let decrypted = decrypt_ptm(&key16, ptm_parts.payload, ptm_parts.seed)?;
let provisioned = ProvisionedData::from_decrypt(
    &decrypted,
    &random.draw1,
    &random.draw2,
    &random.draw3,
)
.expect("PTM gate validation");

// 3. Offline per-request OTP generation:
let otp = anisette_otp(1, &provisioned.metadata, &provisioned.client_secret, unix_secs);
// X-Apple-I-MD-M = base64(provisioned.mid)
// X-Apple-I-MD   = base64(otp)
```

## WebAssembly (`wasm`)

```bash
wasm-pack build crates/apple-adi --target web --features wasm --out-dir ../../worker/pkg
```
