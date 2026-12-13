# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rust-panosmcp from
https://github.com/mechubsec/rustpanosmcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against firewalls the user names. Never run commits, config writes
  or `--lab-mode` against production.

## Project facts

| | |
|---|---|
| Repository | `mechubsec/rustpanosmcp` |
| Release tag format | `vX.Y.Z` |
| Tarball asset | `rust-panosmcp-v<version>-x86_64-unknown-linux-gnu.tar.gz` plus `.sha256` and `.cosign.bundle` (unpacks to `rust-panosmcp-v<version>/`) |
| Image | `ghcr.io/mechubsec/rustpanosmcp:<version>` (also `docker.io/mechub/rustpanosmcp`), `linux/amd64` and `linux/arm64` |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (image) | `mechubsec/mecmcp/.github/workflows/reusable-release-image.yml`, trigger `push` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | `http://127.0.0.1:30031/mcp` (HTTP) or stdio |
| LXC layout | user `rust-panosmcp`; config `/etc/rust-panosmcp/` (`devices.json`, `audit-hmac.key`); state `/var/lib/rust-panosmcp/` (`tokens.json`, `mutation-state.json`, `audit.jsonl`); unit `rust-panosmcp.service` |
| Platform | Linux. The LXC package targets Debian 13 |
| Firewall credentials | A PAN-OS API key per device, referenced from `devices.json` by environment variable or file, never inline |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustpanosmcp --json tagName --jq .tagName)
# without gh (the latest published release, not just the highest tag):
# tag=$(curl -fsSL https://api.github.com/repos/mechubsec/rustpanosmcp/releases/latest \
#   | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir panosmcp-install && cd panosmcp-install
base="https://github.com/mechubsec/rustpanosmcp/releases/download/$tag"
tarball="rust-panosmcp-v${version}-x86_64-unknown-linux-gnu.tar.gz"
for f in "$tarball" "$tarball.sha256" "$tarball.cosign.bundle"; do curl -fsSLO "$base/$f"; done

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustpanosmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`).

For Docker, pull that version, resolve its digest, verify the digest and run it
by digest. The digest is the bytes you verified; the tag can move.

```sh
repo=ghcr.io/mechubsec/rustpanosmcp
docker pull "$repo:$version"
image=$(docker image inspect "$repo:$version" --format '{{index .RepoDigests 0}}')
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustpanosmcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  "$image"
```

If `cosign` or `docker` reports `DENIED` for a public image, a stale registry
login is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG`
at an empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected (verify
  against what you read; report any difference):
  - system user and group `rust-panosmcp`, created through `systemd-sysusers`,
    and the directories from `packaging/systemd/rust-panosmcp.tmpfiles`;
  - `/usr/local/bin/rust-panosmcp`, `/etc/systemd/system/rust-panosmcp.service`,
    `/etc/rust-panosmcp/` (mode 0750, root-owned, with `devices.json.example`
    and a generated `audit-hmac.key`) and `/var/lib/rust-panosmcp/` (mode 0700,
    with an empty `tokens.json`); it never overwrites an existing
    `tokens.json`, `audit-hmac.key` or `mutation-state.json`;
  - `apt-get install` of `curl` and `ca-certificates` only when `curl` is
    missing (`PANOSMCP_INSTALL_SKIP_RUNTIME_DEPS=1` skips it);
  - a probe of whether systemd's egress filter (`IPAddressDeny`) is enforced,
    reported as informational (it is not enforced in many unprivileged LXCs);
  - no listening port of its own, and it does not start the service. The unit
    binds `127.0.0.1:30031`.
  - It makes no network calls other than `apt-get`.
- `packaging/systemd/rust-panosmcp.service`: the hardening flags, the bind
  address, and that it does not pass `--lab-mode` or `--allow-direct-commit`.
- The README, [`THREAT_MODEL.md`](../THREAT_MODEL.md) and
  [`docs/PANOS_ADMIN_ROLES.md`](../docs/PANOS_ADMIN_ROLES.md). Summarize them.
- The token scope you intend to mint (see step 4).
- That the binary is the one the release built: `BUILD-INFO` carries
  `binary_sha256`; compare it with `sha256sum bin/rust-panosmcp`.

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user: no token, no listening port, runs as the user.
     Stdio carries no caller context, so token scopes do not apply to it. The
     launcher can use every device in the inventory and every tool, so limit
     the inventory and use a read-only PAN-OS API role.
   - *HTTP service in Docker* (`--transport streamable-http`).
   - *HTTP service in a Debian 13 LXC* (the package).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
3. **Which PAN-OS firewalls or Panorama to add** and where their API keys come
   from. The user writes `devices.json` (start from
   [`config/devices.example.json`](../config/devices.example.json)) and the
   API-key files themselves. Prefer `{"type":"file","path":"..."}` (mode 0600)
   or `{"type":"env","name":"..."}` over anything inline. State each device's
   `endpoint` and TLS trust (system roots, custom CA or leaf pin) back to the
   user.
4. **PAN-OS-side role.** Recommend a dedicated read-only PAN-OS administrator
   role for the API key (see [`docs/PANOS_ADMIN_ROLES.md`](../docs/PANOS_ADMIN_ROLES.md)),
   never a superuser. The user creates the admin and the key on the firewall.
5. **Access.** Start with a read-only token: `--tools '*'` grants the read-only
   tools only. Name write tools explicitly only if the user asks, and bound
   them with `--mutation-root`. Never enable `--lab-mode` against production
   firewalls.

Safety defaults you must keep and state to the user:

- Two-person change control is the default: the token that creates a change
  set cannot approve it. Do not pass `--lab-mode`; it waives approval.
- `--allow-direct-commit` is off. Do not add it.
- Never commit, push or change firewall configuration as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<api-key>`), and wait for the user's approval. Then check the
modes of the files the user wrote (`stat -c '%a %n'`); `devices.json`, any
API-key file and `tokens.json` must be `600`.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the service user and unit and leaves the service stopped:

```sh
dir="rust-panosmcp-v${version}"
pct push <vmid> "$tarball" /tmp/pkg.tar.gz
pct exec <vmid> -- bash -lc "cd /tmp && tar xzf pkg.tar.gz && cd $dir && ./packaging/lxc/install.sh"
```

Then follow [`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md) to place
`devices.json` (and any API-key files) under `/etc/rust-panosmcp`, owned by
`rust-panosmcp` with mode `600`. The unit has no environment file, so use
`file` API keys or a systemd drop-in rather than inline values.

**Docker.** Use the user's `devices.json` and a state directory exactly as in
[`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md), with `$image`
from step 2 (by digest). The image ENTRYPOINT already supplies
`--device-mapping`, `--tokens-file`, `--state-file`, `--audit-hmac-key-file` and
`--audit-redact`; do not repeat them. Use the two-person command, with no
`--lab-mode`. Put `tokens.json` inside the state directory. The server creates
`audit-hmac.key` there on first run, so the state volume must persist.

**Stdio.** Copy `bin/rust-panosmcp` from the verified tarball to a user-owned
path with mode 0755. The tarball binary is Linux x86_64 and needs a recent glibc: check `uname -sm` and `ldd --version` first, and if the host is macOS, Windows, ARM or an older Linux, do not offer this path; use Docker (stdio in a container) or a source build the user approves instead. Check the flags with `rust-panosmcp --help` before
registering. The client launches it as
`rust-panosmcp --device-mapping <absolute path to devices.json>` and the
referenced API-key variables must be in the client's environment. Do not write
their values into the MCP config.

**Mint the read-only token (HTTP).** Redirect stdout to a `0600` file
(`umask 077`) so the secret never enters your context, do not read that file,
and tell the user its path. The user copies the secret into their client's
secret store or an environment variable. LXC, as the service user so the file
it touches stays readable by the service:

```sh
pct exec <vmid> -- bash -lc "umask 077; runuser -u rust-panosmcp -- rust-panosmcp token add \
  --tokens-file /var/lib/rust-panosmcp/tokens.json -f /etc/rust-panosmcp/devices.json \
  --name my-client --devices '*' --tools '*' > /root/my-client.token"
```

On Docker or a host install, run the same `token add` with `--tokens-file` at
the state directory's `tokens.json` and redirect to a `0600` file. Reload the
server so it sees the token, then start it:

```sh
pct exec <vmid> -- systemctl kill -s HUP rust-panosmcp.service   # LXC, if running
pct exec <vmid> -- systemctl enable --now rust-panosmcp            # LXC, first start
docker kill -s HUP <container>                                     # Docker, if running
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `PANOSMCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30031/mcp"` and
  `"headers": {"Authorization": "Bearer ${PANOSMCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.panos]`, with
  `url = "http://127.0.0.1:30031/mcp"` and `bearer_token_env_var = "PANOSMCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.
- Stdio clients: a `command` of the binary path with the `--device-mapping`
  argument above.

Restart or reload the client. The server is on a loopback address; for remote
clients use TLS (`--tls-cert`, `--tls-key`, `--allowed-host`,
`--allowed-origin`, see `docs/PHASE2_OPERATIONS.md`) or an SSH tunnel.

## 7. Verify and report

- Call `list_devices`, then call one read-only tool, such as
  `gather_device_facts`, against **one** firewall the user named.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  http://127.0.0.1:30031/mcp -H 'content-type: application/json' -d '{}'` on the
  Docker host, or inside the guest for LXC (`pct exec <vmid> -- curl ...`). It
  should print `401` (up, rejecting unauthenticated callers). `000` means
  nothing is listening and `421` means the allowed-host list is wrong.
- Re-check that `devices.json`, any API-key file and `tokens.json` are mode
  `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rust-panosmcp token list --tokens-file ...` shows
  names and scopes, never secrets), the safety mode, and how to uninstall: stop
  and disable `rust-panosmcp`, remove `/usr/local/bin/rust-panosmcp`, the unit,
  `/etc/rust-panosmcp` and `/var/lib/rust-panosmcp`, and the `rust-panosmcp`
  user (LXC); remove the container and its state directory (Docker); or delete
  the client config entry and the binary (stdio).

Never use production firewalls, real customer configs or real credentials to
test the install.
