# Headless Daemon Deployment (`deploy/`)

Production deployment templates for running `imsg listen` and `clearadi-server` 24/7 on Linux (`x86_64` / `arm64`), macOS, or Docker.

## Files

- `Dockerfile`: Multi-stage Debian-slim image bundling both `/usr/local/bin/imsg` and `/usr/local/bin/clearadi-server`, running as unprivileged user `imsg` with `IMSG_STATE_DIR=/var/lib/imsg/state`.
- `imsg-listen.service`: Hardened `systemd` unit (`ProtectSystem=strict`, `NoNewPrivileges=true`, `UMask=0077`) for Linux servers and Raspberry Pis.
- `com.ehmo.imsg.plist`: macOS `launchd` UserAgent with automatic restart throttling.

## Docker Quick Start

First complete `imsg setup` on a workstation (or interactively inside a one-shot container), verify `imsg doctor` exits `0`, then mount that `0700` state directory into the daemon container:

```bash
# Build from the repository root
docker build -f deploy/Dockerfile -t imsg:latest .

# Check local state health
docker run --rm -v ~/.local/share/imsg:/var/lib/imsg/state imsg:latest doctor

# Run the persistent APNs courier listener
docker run -d --name imsg-listen --restart unless-stopped \
  -v ~/.local/share/imsg:/var/lib/imsg/state \
  imsg:latest listen --interval 10
```

## Standalone `clearadi-server` Container

See [`bins/clearadi-server/Dockerfile`](../bins/clearadi-server/Dockerfile) and [`bins/clearadi-server/README.md`](../bins/clearadi-server/README.md) for a dedicated Anisette v1/v3 server container with `/healthz` healthchecks.
