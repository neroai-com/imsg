# `apple-nac`

Pure-Rust implementation of Apple's **NAC ("Absinthe")** validation-data protocol:

- **`direct`**: Parses and verifies Apple's 2-cert RSA-2048 validation chain against Apple's Root CA, builds the 338-byte `NACInit` session-info request, and performs `NACKeyEstablishment`.
- **`sign`**: Assembles the 517-byte v5 `NACSign` validation-data stamp (`X-Mme-Nas-Qualify` / `id-register` `validation-data`).
- **`v7`**: Strict parser and builder for 597-byte version-7 NAC containers.
- **`device`**: `DeviceProperties` hardware-field container.

Zero Apple binaries or CPU emulators at runtime. Licensed under **Apache-2.0** (ported from [`open-madrid`](https://github.com/fenleon/open-madrid)).
