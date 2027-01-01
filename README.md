<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustpanosmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustpanosmcp/releases"><img alt="rustpanosmcp version" src="https://img.shields.io/github/v/release/mechubsec/rustpanosmcp?label=rustpanosmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustpanosmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustpanosmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

An MCP server for Palo Alto Networks PAN-OS firewalls, with read-only visibility into Panorama. It reads facts, configuration, rules and logs, and changes candidate configuration only through a plan that a second person approves. It is beta: run it in a lab, not on production firewalls.

## How to install

### Manual

You need x86_64 Linux with systemd and glibc 2.38 or newer (the package targets Debian 13), `curl`, [`cosign`](https://github.com/sigstore/cosign), root access, and a PAN-OS API key for a [read-only admin role](docs/PANOS_ADMIN_ROLES.md). Download the release, verify it and run the installer:

```bash
base=https://github.com/mechubsec/rustpanosmcp/releases/download/v0.19.3
name=rust-panosmcp-v0.19.3-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO "$base/$name" && curl -fsSLO "$base/$name.sha256" && curl -fsSLO "$base/$name.cosign.bundle"
sha256sum -c "$name.sha256" && cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustpanosmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref refs/tags/v0.19.3 \
  --bundle "$name.cosign.bundle" "$name" &&
  tar xzf "$name" && sudo ./rust-panosmcp-v0.19.3/packaging/lxc/install.sh
```

The installer creates the service user, unit, empty token store and audit key, and leaves the service stopped. It never replaces an existing `/etc/rust-panosmcp/audit-hmac.key` (made with `head -c 32 /dev/urandom | base64`).

Write a `devices.json` for your firewall. The API key goes in its own file, because the service has no environment file:

```json
{
  "version": 1,
  "policy": { "mode": "allowlist", "allow": ["show system info", "show interface all"] },
  "devices": [
    {
      "name": "lab-fw-01",
      "endpoint": "https://192.0.2.10",
      "vsys": "vsys1",
      "api_key": { "type": "file", "path": "/etc/rust-panosmcp/lab-fw-01.key" }
    }
  ]
}
```

The firewall's certificate must be trusted: by the system roots, or through the `tls` setting shown in [config/devices.example.json](config/devices.example.json). Put your key in a file named `lab-fw-01.key`, then install both files, mint a read-only token and start:

```bash
sudo install -m 0600 -o rust-panosmcp -g rust-panosmcp devices.json lab-fw-01.key /etc/rust-panosmcp/
sudo runuser -u rust-panosmcp -- rust-panosmcp -f /etc/rust-panosmcp/devices.json token add \
  --tokens-file /var/lib/rust-panosmcp/tokens.json \
  --name my-client --devices lab-fw-01 --tools '*'
sudo systemctl enable --now rust-panosmcp
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:30031/mcp \
  -H 'content-type: application/json' -d '{}'
```

The token prints once. `401` from the last command means the server is up and refusing callers without a token. For other setups see [Docker](docs/HOW-TO-SETUP-DOCKER.md), [a Proxmox LXC](docs/HOW-TO-SETUP-LXC.md) or [building from source](CONTRIBUTING.md#build-and-test).

### With an AI agent

Paste this into your AI coding agent:

```text
Install rustpanosmcp from https://github.com/mechubsec/rustpanosmcp on a lab
machine by following guides/agent-install.md in its latest release tag. It is
beta, so never point it at production firewalls.
It needs Linux, curl and cosign; the service package needs x86_64, systemd,
glibc 2.38 or newer (Debian 13) and root. Ask before you install anything.
Verify the release with "sha256sum -c" and "cosign verify-blob", then run
packaging/lxc/install.sh from the tarball.
Ask me where to run it and which lab firewalls it may reach. I write devices.json
and the API key files myself. Never ask me to paste a password, key or token, and
never turn off TLS or host-key checks.
Mint a read-only token with "rust-panosmcp token add --tools '*'" into a mode 0600
file that you don't read. Show every command first, and stop for my approval
before you start the service, connect to a firewall or change anything.
Prove it works: an unauthenticated POST to http://127.0.0.1:30031/mcp returns 401.
```

## How to use

Point your MCP client at the service, keeping the token in an environment variable. For Claude Code, in `.mcp.json`:

```json
{
  "mcpServers": {
    "panos": {
      "type": "http",
      "url": "http://127.0.0.1:30031/mcp",
      "headers": { "Authorization": "Bearer ${PANOSMCP_TOKEN}" }
    }
  }
}
```

A client on the same machine can instead start the server over stdio with `rust-panosmcp -f /absolute/path/devices.json`. Stdio has no tokens, so the caller gets every device and tool, and it can't approve changes.

| Flag | What it does |
|------|--------------|
| `-f`, `--device-mapping <file>` | The device inventory. Default `devices.json` |
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `-H`, `--host` and `-p`, `--port` | Where to listen. Default `127.0.0.1` and `30031` |
| `--tokens-file <file>` | Bearer tokens that may connect over HTTP |
| `--tls-cert` and `--tls-key` | Serve over HTTPS |
| `--allowed-host` and `--allowed-origin` | Host names and web origins to accept on a network |
| `--lab-mode` | Waive the second approver. Labs only |

`--tools '*'` grants the read tools except `query_panos_logs`, `check_panos_software` and the four upgrade tools. Name those, and every change tool, explicitly. Manage tokens with `rust-panosmcp token list`, `rotate`, `revoke` and `set-scopes`.

A change goes through `create_panos_change_set`, `approve_panos_change_set` and `apply_panos_change_set`, then validate and commit or discard. The approver must be a different token, minted with `--actor-type human`.

A software upgrade is planned with `plan_panos_upgrade`, read with `get_panos_upgrade_plan` and approved with `approve_panos_upgrade`, under the same approver rule. `apply_panos_upgrade` then downloads and installs the image, reboots the firewall on the call after it reports `installed`, and reports `upgraded` once the auto-commit job succeeds. Call it again until then. The reboot is only sent within 4 hours of approval. A plan stuck `applying` or `indeterminate` is closed with the offline [`state resolve-upgrade`](docs/OPERATIONS.md#stuck-upgrade-plans) command. A token granted `apply_panos_upgrade` can reboot the firewall.

The [reference](docs/reference.md) lists all 34 tools and covers configuration, command policy, audit logging, security, all flags and the other documents.

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Palo Alto Networks. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
