# Headless Daemon Deployment (`deploy/`)

Production deployment templates for running `imsg listen` and `clearadi-server` 24/7 on Linux (`x86_64` / `arm64`), macOS, or Docker.

## Files

- `Dockerfile`: Multi-stage Debian-slim image bundling both `/usr/local/bin/imsg` and `/usr/local/bin/clearadi-server`, running as unprivileged user `imsg` with `IMSG_STATE_DIR=/var/lib/imsg/state`.
- `imsg-listen.service`: Hardened `systemd` unit (`ProtectSystem=strict`, `NoNewPrivileges=true`, `UMask=0077`) for Linux servers and Raspberry Pis.
- `com.ehmo.imsg.plist`: macOS `launchd` UserAgent with automatic restart throttling. Logs go to the per-user directory `~/Library/Logs/imsg/` (create it with mode `0700`). `launchd` does not expand `~`, so replace `YOUR_USERNAME` in the plist with the account name. Do not write daemon logs under `/tmp`.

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

See [`bins/clearadi-server/Dockerfile`](../bins/clearadi-server/Dockerfile) and [`bins/clearadi-server/README.md`](../bins/clearadi-server/README.md) for a dedicated Anisette v1/v3 server container with `/healthz` healthchecks. The image defaults to `CLEARADI_BIND=127.0.0.1:6969`. A non-loopback bind refuses to start unless `CLEARADI_TOKEN` or a `0600` `CLEARADI_TOKEN_FILE` is set.

## macOS launchd logs

```bash
mkdir -p ~/Library/LaunchAgents ~/Library/Logs/imsg
chmod 0700 ~/Library/Logs/imsg
# launchd does not expand ~. The checked-in plist still contains the
# /Users/YOUR_USERNAME placeholder and must not be loaded until that path
# is replaced with this account's home directory:
sed "s|/Users/YOUR_USERNAME|$HOME|g" deploy/com.ehmo.imsg.plist \
  > ~/Library/LaunchAgents/com.ehmo.imsg.plist
```
