# rustpanosmcp reference

[Back to the README](../README.md)

rustpanosmcp is beta: run it in a lab, not against production firewalls.

## Status

Beta, pre-1.0. The status of every mechub server is listed in
[servers built on mecmcp](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).
Authentication and auditing come from the shared
[`mecmcp`](https://github.com/mechubsec/mecmcp) crates. All 34 tools are
registered on both transports. The phase-by-phase history is in
[STATUS_HISTORY.md](STATUS_HISTORY.md); release notes are in
[CHANGELOG.md](../CHANGELOG.md).

## Other documents

- [Docker setup](HOW-TO-SETUP-DOCKER.md) and [LXC setup](HOW-TO-SETUP-LXC.md)
- [Operator runbook](OPERATIONS.md): deployment, rotation, backup, upgrades
- [PAN-OS administrator roles](PANOS_ADMIN_ROLES.md) for the API key, and the [MCP role workflow](MCP_ROLE_WORKFLOW.md)
- [Compatibility](COMPATIBILITY.md) and [benchmarks](BENCHMARKS.md)
- [Architecture and delivery plan](../PLAN.md), [threat model](../THREAT_MODEL.md), [security policy](../SECURITY.md)
- Acceptance evidence: phases [1](PHASE1_ACCEPTANCE.md), [2](PHASE2_ACCEPTANCE.md), [3](PHASE3_ACCEPTANCE.md) (with [operator requirements](PHASE3_OPERATIONS.md)) and [4](PHASE4_ACCEPTANCE.md)
- [Contributing](../CONTRIBUTING.md): workspace layout, build and test

## Container image

Prebuilt images are published to `ghcr.io/mechubsec/rustpanosmcp` by
[release-image.yml](../.github/workflows/release-image.yml). The default `CMD`
binds `127.0.0.1:30031` inside the container, so a bare `docker run` is not
reachable from outside it. Use [the Docker guide](HOW-TO-SETUP-DOCKER.md)
for a working HTTP invocation.

## Run with Docker (stdio)

For MCP clients that launch a server over stdin/stdout, prepare an inventory
with the same shape as `config/devices.example.json`:

```json
{
  "version": 1,
  "policy": {
    "mode": "allowlist",
    "allow": ["show system info", "show interface all"]
  },
  "devices": [
    {
      "name": "panos-demo",
      "endpoint": "https://panos-demo.example.net",
      "vsys": "vsys1",
      "api_key": { "type": "env", "name": "PANOS_DEMO_API_KEY" },
      "tags": ["lab", "read-only"]
    }
  ]
}
```

Export the API-key variable before launching the container. This passthrough
form keeps the key out of the command line, but Docker daemon access can still
expose environment values through inspection. For stricter handling, use the
file-based API-key form (`{"type":"file","path":"/protected/path"}`)
documented under [Configuration](#configuration) and mount that file read-only
with mode 0600.

```bash
export PANOS_DEMO_API_KEY=replace-with-runtime-secret
```

Make the mounted inventory and state files readable and writable only by the
container user (`uid:gid 65532:65532`); secret-bearing files must have mode
`0600`. Stdio is unauthenticated at the process boundary: the launcher can
use every device in the mounted inventory and every tool, so scope access by
limiting that inventory and using a read-only PAN-OS API role. The state
directory must be writable because the server creates its audit state there.

```bash
mkdir -p state
chmod 0600 devices.json
sudo chown 65532:65532 devices.json state

docker run --rm -i \
  --user 65532:65532 \
  -e PANOS_DEMO_API_KEY \
  -v "$PWD/devices.json:/etc/rust-panosmcp/devices.json:ro" \
  -v "$PWD/state:/var/lib/rust-panosmcp" \
  ghcr.io/mechubsec/rustpanosmcp:0.19.3 \
  --transport stdio
```

The image ENTRYPOINT already supplies the config, token, state, and audit-key
paths, so do not repeat those flags after the image name. The token path is
only used by HTTP. This invocation leaves HTTP and listener TLS off: supplying
`--transport stdio` replaces the image CMD, including its HTTP bind and port
flags. Connections to the firewall still use HTTPS according to the
inventory's TLS trust settings.

## Streamable HTTP with native TLS

From a source checkout, mint a least-privilege token, then start the TLS
transport (with an installed binary, replace `cargo run --locked --release --`
with `rust-panosmcp`):

```bash
cargo run --locked --release -- \
  --device-mapping /etc/rust-panosmcp/devices.json \
  token add \
  --tokens-file /etc/rust-panosmcp/tokens.json \
  --name read-only-client \
  --devices fw-example \
  --tools list_devices,gather_device_facts,execute_panos_op,get_panos_config

cargo run --locked --release -- \
  --device-mapping /etc/rust-panosmcp/devices.json \
  --transport streamable-http \
  --host 0.0.0.0 --port 30031 \
  --tokens-file /etc/rust-panosmcp/tokens.json \
  --tls-cert /etc/rust-panosmcp/server.crt \
  --tls-key /etc/rust-panosmcp/server.key \
  --allowed-host mcp.example.net \
  --allowed-origin https://client.example.net
```

Capture the first command's stdout securely: that is the only display of the
new bearer secret. See [docs/OPERATIONS.md](OPERATIONS.md) for token
rotation and production deployment. Inventory and firewall TLS details are in
[docs/PHASE1_OPERATIONS.md](PHASE1_OPERATIONS.md); listener refusal rules
and reverse-proxy deployment are in
[docs/PHASE2_OPERATIONS.md](PHASE2_OPERATIONS.md), whose "read-only" scope
note describes that phase only. See also the
[reader, writer and reviewer role workflow](MCP_ROLE_WORKFLOW.md).

## MCP tools

The server exposes 31 MCP tools, grouped by operation type:

### Read-only tools

- **`list_devices`** — List authorized PAN-OS devices and safe metadata; never returns API keys.
- **`gather_device_facts`** — Gather hostname, model, serial, version, management IP, and uptime from an authorized device.
- **`execute_panos_op`** — Execute a read-only PAN-OS XML command rooted at `<show>` on an authorized device, with output caps.
- **`get_panos_config`** — Read running or candidate PAN-OS configuration at a validated `/config` XPath on an authorized device.
- **`list_panos_entries`** — Page through a rule or object list container's `<entry>` children as structured JSON, truncation-marked rather than erroring on a large rulebase.
- **`get_panos_entry_digest`** — Fetch and hash exactly one PAN-OS config entry by XPath, for single-rule drift detection.
- **`list_panorama_device_groups`** — List Panorama device groups and the serial numbers of their member firewalls.
- **`list_panorama_templates`** — List Panorama templates and the names of their declared variables.
- **`get_panorama_push_status`** — Read a Panorama commit-all/push job's overall and per-target-firewall status by job id.
- **`list_panos_rulebase_entries`** — List security rules, NAT rules, address objects, or service objects for a vsys as structured JSON, paginated and truncation-marked.
- **`get_panos_ha_state`** — Read PAN-OS high-availability state (enabled, mode, local and peer state) on an authorized device.
- **`get_panos_license_info`** — Read PAN-OS license status (feature, serial, issued, expires, expired) on an authorized device.
- **`get_panos_content_status`** — Read PAN-OS content version status (version, released, downloaded, current) on an authorized device.
- **`get_panos_feed_status`** — Read the status of mecfeedmcp EDL feeds subscribed on an authorized device (per feed: name, kind, url, valid, auth_valid, next_update, total_valid, total_ignored, total_invalid, content_etag, last_event). See [Subscribing to a mecfeedmcp feed](OPERATIONS.md#subscribing-to-a-mecfeedmcp-feed).
- **`get_panos_software_status`** — Read PAN-OS software version status (version, released, downloaded, current, latest) on an authorized device.
- **`get_panos_disk_space`** — Read `show system disk-space`: size, used, free, use percentage and mount point per filesystem, in `df -h` units. PAN-OS keeps software images under `/opt/panrepo`.
- **`check_panos_software`** — Run `request system software check`, so the device fetches the current version list from the update server, and return that list. It downloads and installs nothing, but it makes the device contact the update server and rewrites its stored list, so a token must name it explicitly; `*` does not include it. It is bounded by the device's request timeout.
- **`plan_panos_upgrade`** — Plan a software upgrade of a standalone firewall (`device`, `target_version`). It first reads HA state, pending candidate changes and `show jobs all`, then runs `request system software check` and reads system info and disk space. It returns a `plan_id`, the serial, current and target version, whether the image is downloaded, disk space, HA state, pending changes, running jobs, a `plan_digest`, the approval state and expiry, and a backup warning. It is refused if HA is enabled or unknown, the candidate has uncommitted changes, any job is unfinished, the target is not in the refreshed list, the device already runs it, the target is older than the running version, or either version cannot be parsed. The plan is stored with the change sets; the digest covers the planner, device name, serial, current version and target version. A principal may hold one pending change set or upgrade plan per device, so a pending upgrade plan blocks a second plan and that principal's `create_panos_change_set` on the device until it expires (`--approval-timeout-secs`, 15 minutes by default); there is no tool to cancel it. With `--lab-mode` the plan is approved on creation and records `approval_waiver: lab-mode`. Planning downloads, installs and reboots nothing; `apply_panos_upgrade` does that. It is the upgrade's own tool scope: a token must name it explicitly, and no commit or change-set scope includes it.
- **`get_panos_upgrade_plan`** — Read a stored plan (`device`, `plan_id`): owner, serial, current and target version, digest, state, approver or waiver, and expiry. Read it before approving. Explicit-only, like the other upgrade tools.
- **`approve_panos_upgrade`** — Approve the exact digest of an unexpired plan (`device`, `plan_id`, `expected_digest`). The rules are those of `approve_panos_change_set`: a second principal with a `human` token; self-approval and a wrong digest are refused. Explicit-only; the change-set tools cannot approve or apply an upgrade plan.
- **`apply_panos_upgrade`** — Apply an approved plan (`device`, `plan_id`, `expected_digest`): download the image, install it, reboot and verify. One approval covers all of them. **A token granted `apply_panos_upgrade` installs software and reboots the firewall**, so review grants before upgrading the server. Only the principal that made the plan may call it. Before the first request it repeats the plan's checks (HA off, no uncommitted changes, no unfinished job, target listed and newer) and refuses if the serial or running version differs from the plan; a refusal leaves the plan approved. It then marks the plan `applying`, sends `request system software download` once (not at all if the image is already on the device), saves the job ID and follows it for up to 60 seconds. After a verified download it repeats the checks, sends `request system software install` once, and saves and follows that job the same way. A refusal at this second check sends nothing and leaves the plan `applying`; fix the cause and call again (a device that no longer matches the plan marks it `failed`). `status` is `downloading` or `installing` (call again), `installed` (reboot pending), `rebooting`, `verifying` (the device runs the target, auto-commit not finished), `upgraded` (the plan becomes `applied`) or `indeterminate` (the state could not be established; call again). The call after the one that first reports `installed` reboots: it repeats the checks, saves that a reboot was asked for and sends `request restart system` once. A refused check sends nothing. It is not sent more than 4 hours after the approval or lab-mode waiver, or on a waiver once `--lab-mode` is off; the status stays `installed`, so reboot by hand and call again to verify. Losing the connection is expected: `rebooting` covers a device that does not answer. A reboot request that got no answer, or a device that answers with the old version after one, is `indeterminate`. A repeat call, including after a client disconnect or server restart, never downloads, installs or reboots again. A failed job, a request PAN-OS refuses, or a download with no job ID that left no image and no running job marks the plan `failed`; do not reboot after a failed install, and make a new plan to retry. An install whose request got no answer, or whose job cannot be read, stays `indeterminate` until the job is read as successful or the device is seen running the target; the server does not reboot on an unknown install. `upgraded` needs the running version and a successful `AutoCom` job newer than the install job; a failed auto-commit or a refused reboot marks the plan `failed`. While a plan is `applying` it counts as that principal's pending change set on the device, and it does not expire or cancel: if the upgrade never completes, that principal cannot plan this device again until an operator runs the offline [`state resolve-upgrade`](OPERATIONS.md#stuck-upgrade-plans) command. Each recheck, submission and result is audited with the version, job ID and approver. Explicit-only.
- **`test_panos_security_policy_match`** — Test which PAN-OS security rule, if any, a simulated packet would match on an authorized device.
- **`query_panos_logs`** — Fetch a bounded window of PAN-OS logs (traffic, threat, system, or config) on an authorized device; always capped, never unbounded.

### Candidate lifecycle tools (mutation)

- **`get_candidate_fingerprint`** — Return a SHA-256 fingerprint over all operator-authorized candidate subtrees.
- **`stage_panos_config`** — Stage one policy-bounded PAN-OS candidate set/delete using an expected fingerprint.
- **`diff_panos_candidate`** — Return a bounded PAN-OS change summary for the exact staged candidate fingerprint.
- **`validate_panos_candidate`** — Validate a staged candidate and make only the same fingerprint eligible for commit.
- **`commit_panos_candidate`** — Commit only a successfully validated operation using an exact candidate fingerprint.
- **`discard_panos_candidate`** — Discard a staged operation through an admin-scoped partial candidate revert.
- **`get_panos_operation`** — Return safe status for an owned PAN-OS candidate lifecycle operation.

### Change-set tools (v0.2+)

- **`create_panos_change_set`** — Plan and persist 1-64 ordered PAN-OS candidate actions under inventory and token XPath/action scopes.
- **`approve_panos_change_set`** — Approve an unexpired exact change-set digest; self-approval is refused.
- **`get_panos_change_set`** — Return the exact actions, digest, approval, expiry, and operation state for review or recovery.
- **`apply_panos_change_set`** — Apply an independently approved exact change set under one endpoint/config lock, reverting partial failure.

A wildcard `*` tool scope reaches 17 tools. The candidate lifecycle and change-set
tools, `check_panos_software`, `plan_panos_upgrade`, `get_panos_upgrade_plan`,
`approve_panos_upgrade`, `apply_panos_upgrade` and `query_panos_logs`, must be named explicitly. Panorama support is
read-only visibility: no tool starts a push (commit-all).

## Configuration

Three example files in [config/](../config/) demonstrate the configuration surface:

- **[`devices.example.json`](../config/devices.example.json)** — Device inventory with authentication, TLS validation modes (system roots, custom CA, or exact leaf pin), per-device concurrency limits, and optional admin override for candidate operations.
- **[`tokens.example.json`](../config/tokens.example.json)** — Bearer-token store shape: digest-only storage, per-token device and tool allowlists, optional mutation grants (XPath roots, allowed actions), and expiry timestamps.
- **[`devices.mutation.example.json`](../config/devices.mutation.example.json)** — Inventory variant demonstrating mutation-root configuration and admin-scoped candidate workflow fields.

Inventory files never hold inline credentials: each device's `api_key` is a reference — `{"type": "env", "name": "VAR_NAME"}` for an environment variable or `{"type": "file", "path": "/protected/path"}` for a mode-restricted secret file.

### Command policy (`execute_panos_op`, `test_panos_security_policy_match`)

A top-level `policy` key in the inventory file governs which operational
commands `execute_panos_op` will run, and the same gate applies to the
server-built `<test><security-policy-match>` command issued by
`test_panos_security_policy_match`:

- **`mode: "allowlist"`** (fail-closed, the default) — a command is refused
  unless it matches an entry in `allow` (or, for piped output, `allowed_pipes`).
  This is what a freshly generated inventory, or one with no `policy` section
  at all, resolves to. [`config/devices.example.json`](../config/devices.example.json)
  ships a starter read-only set:

  ```json
  "policy": {
    "mode": "allowlist",
    "allow": [
      "show system info",
      "show interface all",
      "show routing route",
      "show running security-policy",
      "show session info",
      "test security-policy-match"
    ]
  }
  ```

  Allowlist entries are matched as exact element-tag paths taken from the
  command's own XML structure, not CLI text — there is no abbreviation
  expansion, so a shortened form such as `sh sys info` is refused just like
  any other command that isn't in `allow`. The `test security-policy-match`
  entry is required for `test_panos_security_policy_match` to run at all in
  allowlist mode — without it, every call is refused regardless of any other
  configuration.

- **`mode: "blocklist"`** (fail-open, legacy) — every command is allowed
  except one matching a deny rule under a device's `blocklist.commands`. An
  inventory that has deny rules but no explicit `policy.mode` key loads in
  this mode for backward compatibility, and the server logs one startup WARN
  because fail-open blocklist mode has no allowlist to fall back on if a rule
  is missing a case. New deployments should set `mode: "allowlist"` instead.

Each device may extend the shared `policy.allow` / `policy.allowed_pipes`
lists with device-specific entries via that device's own `blocklist.allow` /
`blocklist.allowed_pipes` arrays, merged the same way `blocklist.commands`
deny rules are merged today.

Every refusal — either mode — is written to the audit log with the reason
code from the underlying policy library.

## Security

See [THREAT_MODEL.md](../THREAT_MODEL.md) and [SECURITY.md](../SECURITY.md) for complete coverage. Key points:

- **Authentication required for HTTP** — bearer tokens with SHA-256 digest-only storage; no plaintext secrets persist.
- **Loopback-only defaults** — off-loopback HTTP requires TLS or explicit `--allow-insecure-bind`; off-loopback TLS requires `--allowed-host`.
- **TLS verification always on** — system roots, custom CA bundle, or exact leaf pin; no trust-on-first-use or disabled verification.
- **Bounded I/O** — output caps (512 KiB default, 5 MiB max), request body limits (1 MiB default), timeouts on all PAN-OS calls.
- **Two-person change control** — plan, approval by a second principal (self-approval is refused), apply; apply reverts if an action fails. The candidate is then validated and committed, or discarded. `--lab-mode` waives the second approver and is for labs only.
- **stdio cannot approve** — it carries no caller identity; use authenticated HTTP for anything that writes.
- **Audited mutations** — candidate operations serialize per device, record principal and fingerprint, require explicit commit after validation, and persist lock/job state for recovery.

## Audit logging

Structured audit logging uses the shared [`mecmcp-audit`](https://github.com/mechubsec/mecmcp) crate. One event is emitted per tool call with caller attribution, target devices, outcome, and execution duration.

Change-set lifecycle auditing provides independent evidence of approval: the `approve_panos_change_set` event carries both the change-set id and the fingerprint digest, proving that a second principal reviewed the exact digest later applied via `apply_panos_change_set`.

### Audit configuration flags

- **`--audit-format {text|json}`** — Choose `text` (default, human-readable) or `json` (machine-parseable).
- **`--audit-log-file <PATH>`** — Write audit events to a file path.
- **`--audit-journald`** — Emit audit events to the systemd journal.
- **`--audit-redact <POLICY>`** — Takes a per-field policy such as `devices=hmac,host=drop`, so the log can be shipped to a SIEM without leaking operational identifiers.
- **`--audit-hmac-key-file <PATH>`** — Path to the HMAC key for redaction; required when the redaction policy uses `hmac`.

The file and journald targets are optional and can be combined. Without either, audit events still go to stderr with the rest of the server log.

### Forwarding to the event store

The audit trail does not stay on this host. This server follows the family
standard — [AUDIT-FORWARDING-STANDARD.md](https://github.com/mechubsec/mecmcp/blob/main/docs/AUDIT-FORWARDING-STANDARD.md).

An audit record that only exists on the machine that produced it is not an audit
trail: it is a log file on a box whose operator is the party the record is about.

### Emission (in effect now)

```
--audit-format json \
--audit-log-file /var/lib/rust-panosmcp/audit.jsonl
```

JSON is mandatory. The `text` format is for reading in a terminal and is not a
parse target. The file is the operator-facing artifact and must be rotated — the
server never truncates it.

### Evidence sink

`--ssdf-audit-endpoint` enables an SSDF evidence pipeline that sends hash-chained
records to ClickHouse, so that deleting or editing a row is detectable. It needs
`--ssdf-audit-server-id` and the other `--ssdf-audit-*` settings; see
`rust-panosmcp --help` and
[`ssdf-audit.conf.example`](../packaging/systemd/ssdf-audit.conf.example).

### Reading the result

`token_verified_fields` names the provenance fields the **token** vouched for.
The rest of that group — `client_name`, `model_id`, `session_id` — is
client-asserted and authenticated by nothing. Do not read them as equivalent.

`request_id` correlates the transport event, the handler event, and (on Junos)
the device commit comment.

### `--lab-mode`

`--lab-mode` waives the second principal, for a single-operator lab where two-person control is theatre rather than a control. **It is off by default and should stay off anywhere the estate matters.**

What it does and does not change:

- The waiver is applied automatically when the change set is created. There is no waive tool, and the flow stays create → apply, identical to production.
- Planning, the plan digest, drift detection, and apply-time revalidation all still run. Lab mode removes the second reviewer, not the change record.
- **No approver is ever fabricated.** A waived change set records `approver: null` alongside `approval_waiver: "lab-mode"`, and carries a waiver digest over `(change_set_id, plan_digest, owner, approved_at)`. It is cryptographically distinguishable from a genuine two-person approval and cannot be relabelled afterwards — which matters if anyone later has to prove which changes had real separation of duties.
- The server warns loudly at startup whenever it is enabled.

If you want solo write-testing without waiving the control, mint two tokens with different names and use one to create and the other to approve: the principal is the token name, and self-approval is refused. That gives one person the complete lifecycle with the control intact, and is the better choice wherever the ceremony has any value.

#### Enabling it

Add the flag to the service unit. On a package install, use a drop-in rather than editing the shipped unit, so an upgrade does not silently drop it:

```console
sudo systemctl edit rust-panosmcp
```

Replacing `ExecStart` means restating it in full, so **copy the shipped command and append the flag** rather than writing a shorter one. Dropping other arguments would silently change the state file location or transport settings as a side effect of enabling lab mode:

```ini
[Service]
# Clear the shipped ExecStart before replacing it; systemd appends otherwise.
ExecStart=
ExecStart=/usr/local/bin/rust-panosmcp \
    --device-mapping /etc/rust-panosmcp/devices.json \
    --transport streamable-http \
    --host 127.0.0.1 \
    --port 30031 \
    --tokens-file /var/lib/rust-panosmcp/tokens.json \
    --state-file /var/lib/rust-panosmcp/mutation-state.json \
    --audit-format json \
    --audit-log-file /var/lib/rust-panosmcp/audit.jsonl \
    --audit-journald \
    --audit-redact devices=hmac \
    --audit-hmac-key-file /etc/rust-panosmcp/audit-hmac.key \
    --lab-mode
```

Check it against `packaging/systemd/rust-panosmcp.service` before applying it — the shipped arguments are the authority, and this snippet is a copy that can age.

```console
sudo systemctl daemon-reload && sudo systemctl restart rust-panosmcp
```

Confirm it took effect. The startup warning uses `lab mode` in the prose and `approval_waiver=lab-mode` in the outcome description:

```console
sudo journalctl -u rust-panosmcp --since='5 minutes ago' | grep -i lab
```

Expected output:

```text
Aug 15 12:34:56 host rust-panosmcp[1234]: lab mode enabled: change sets are approved on creation with no second principal. Records carry approval_waiver=lab-mode. Do not run this against production devices.
```

### Approver tokens must be `human`

`approve_panos_change_set` and `approve_panos_upgrade` only accept a second principal whose token is marked `actor_type: human`. Tokens issued without `--actor-type` are `unknown`, and they are refused as approvers, as are `agent` tokens. Issue approver tokens with `rust-panosmcp token add ... --actor-type human`. stdio sessions carry no caller identity and **cannot approve**; approvals go over authenticated HTTP.

### `--allow-direct-commit`

`commit_panos_candidate` on an operation created by `stage_config` directly — not via `create_panos_change_set` / `approve_panos_change_set` / `apply_panos_change_set` — stages, validates, and commits in one lifecycle, with no independent second-principal review at all: there is no change set to point one at. **Off by default**: without this flag, that commit is refused before the firewall is ever touched, identically over stdio and HTTP (stdio carries no caller context at all, so it cannot be treated any more leniently than an authenticated session).

**Residual risk.** `--allow-direct-commit` is an escape hatch, not a fix. An operator who sets it has decided that running this specific path with no independent review is an acceptable risk for this deployment. That decision is:

- **Logged loudly at startup**, same as `--lab-mode` above.
- **Audited on every call.** A `commit_panos_candidate` call that ran under the flag carries `direct_commit_allowed=true` in its audit record; a refusal is audited too, as `authorization=denied` with `reason=direct_commit_disabled`.

It does not add a second-principal review; it only makes running without one visible. Prefer the change-set flow (`create_panos_change_set` → `approve_panos_change_set` → `apply_panos_change_set`) wherever your workflow can use it, and reserve this flag for operations that genuinely cannot fit that shape.

Enable it the same way as `--lab-mode`: append `--allow-direct-commit` to the service unit's `ExecStart` via a systemd drop-in, copying the shipped command in full. Confirm it took effect — unlike the lab-mode banner, this one is deliberately **not** grouped with the audit stream's per-call schema, so grep the plain startup message:

```console
sudo journalctl -u rust-panosmcp --since='5 minutes ago' | grep -i "allow-direct-commit is enabled"
```

## CLI reference

From `rust-panosmcp -h` (v0.19.3), plus the subcommands:

```text
Secure, async MCP server for PAN-OS firewalls

Usage: rust-panosmcp [OPTIONS] [COMMAND]

Commands:
  token  Manage the digest-only bearer-token store
  state  Perform offline recovery on the private mutation-state file
  help   Print this message or the help of the given subcommand(s)

Options:
  -f, --device-mapping <DEVICE_MAPPING>
          Validated JSON device inventory [default: devices.json]
  -t, --transport <TRANSPORT>
          MCP transport [default: stdio] [possible values: stdio, streamable-http]
  -H, --host <HOST>
          Numeric bind address for Streamable HTTP [default: 127.0.0.1]
  -p, --port <PORT>
          TCP port for Streamable HTTP [default: 30031]
      --tokens-file <TOKENS_FILE>
          Absolute digest-only bearer-token file path
      --state-file <STATE_FILE>
          Absolute private JSON file for persistent change-set and operation state
      --lab-mode
          Run without two-person control: change sets are approved on creation
      --approval-timeout-secs <APPROVAL_TIMEOUT_SECS>
          Seconds a change-set approval stays valid before it expires [default: 900]
      --allow-plane-owned-writes
          Allow destructive operations on devices owned by a management plane
      --allow-direct-commit
          Allow committing an operation with no change-set approval at all
      --tls-cert <TLS_CERT>
          Absolute PEM certificate path; requires `--tls-key`
      --tls-key <TLS_KEY>
          Absolute PEM private-key path; requires `--tls-cert`
      --allow-no-auth
          Disable bearer auth for a loopback-only development listener
      --allow-insecure-bind
          Permit a non-loopback plaintext listener behind a trusted TLS proxy
      --allowed-host <ALLOWED_HOST>
          Additional accepted HTTP Host authority. Repeat for multiple values
      --allowed-origin <ALLOWED_ORIGIN>
          Accepted browser Origin URL. Repeat for multiple values
      --ip-rate-per-minute <IP_RATE_PER_MINUTE>
          Per-source-IP requests allowed per rolling minute window [default: 120]
      --token-rate-per-minute <TOKEN_RATE_PER_MINUTE>
          Per-authenticated-token requests allowed per rolling minute window [default: 240]
      --request-body-limit <REQUEST_BODY_LIMIT>
          Maximum Streamable HTTP request body in bytes [default: 1048576]
      --max-inflight-requests <MAX_INFLIGHT_REQUESTS>
          Max concurrent in-flight requests across all callers. 0 = unlimited [default: 64]
      --max-inflight-requests-per-token <MAX_INFLIGHT_REQUESTS_PER_TOKEN>
          Max concurrent in-flight requests per bearer token. 0 = unlimited [default: 16]
      --max-inflight-requests-per-target <MAX_INFLIGHT_REQUESTS_PER_TARGET>
          Max concurrent in-flight requests per target device. 0 = unlimited [default: 4]
      --max-sessions <MAX_SESSIONS>
          Max concurrent MCP sessions. 0 = unlimited [default: 128]
      --max-sessions-per-token <MAX_SESSIONS_PER_TOKEN>
          Max concurrent MCP sessions per bearer token. 0 = unlimited [default: 16]
      --enable-metrics
          Expose unauthenticated Prometheus metrics at /metrics (streamable-http only)
      --audit-format <AUDIT_FORMAT>
          Audit log format: `text` or `json` [default: text]
      --audit-log-file <AUDIT_LOG_FILE>
          Optional dedicated JSON audit log file path
      --audit-journald
          Enable journald audit sink for `target="audit"` events
      --audit-redact <AUDIT_REDACT>
          Optional per-field redaction policy (e.g., `devices=hmac,host=drop`)
      --audit-hmac-key-file <AUDIT_HMAC_KEY_FILE>
          HMAC key file for audit redaction (required if audit-redact requests hmac)
      --ssdf-audit-endpoint <SSDF_AUDIT_ENDPOINT>
          ClickHouse endpoint for the SSDF evidence sink. Enables the pipeline
      --ssdf-audit-server-id <SSDF_AUDIT_SERVER_ID>
          This writer's chain identity. Required whenever the endpoint is set
      --ssdf-audit-database <SSDF_AUDIT_DATABASE>
          ClickHouse database holding the audit table [default: ssdf]
      --ssdf-audit-user <SSDF_AUDIT_USER>
          INSERT-only write identity [default: ssdf_audit]
      --ssdf-audit-password-file <SSDF_AUDIT_PASSWORD_FILE>
          File holding the write identity's password. Must be 0600
      --ssdf-audit-verify-user <SSDF_AUDIT_VERIFY_USER>
          SELECT-only read identity, used for the high-water and tail reads [default: ssdf_audit_verify]
      --ssdf-audit-verify-password-file <SSDF_AUDIT_VERIFY_PASSWORD_FILE>
          File holding the read identity's password. Must be 0600
      --ssdf-audit-ca-file <SSDF_AUDIT_CA_FILE>
          PEM trust anchor for the ClickHouse certificate. Required for `https://`
      --ssdf-audit-outbox <SSDF_AUDIT_OUTBOX>
          Durable outbox for closed segments. Required when the endpoint is set
      --ssdf-audit-ledger <SSDF_AUDIT_LEDGER>
          Delivery ledger. Required when the endpoint is set
      --ssdf-audit-interval-secs <SSDF_AUDIT_INTERVAL_SECS>
          Seconds between delivery attempts. Must be positive [default: 30]
      --ssdf-audit-records-per-segment <SSDF_AUDIT_RECORDS_PER_SEGMENT>
          Records per segment before one is closed and spooled [default: 64]
      --ssdf-audit-signing-key <SSDF_AUDIT_SIGNING_KEY>
          Ed25519 signing key for evidence segments. Must be 0600
      --audit-forward-endpoint <AUDIT_FORWARD_ENDPOINT>
          HTTPS (or loopback HTTP) endpoint for a second, best-effort audit destination beyond SSDF -- a SIEM, a log collector, an object-lock bucket's HTTP front end. Enables the forward sink
      --audit-forward-token-file <AUDIT_FORWARD_TOKEN_FILE>
          File holding a bearer token for the forward endpoint's `Authorization` header. Optional: some collectors authenticate at the network layer instead. Must be 0600, like every other credential file here
      --audit-forward-ca-file <AUDIT_FORWARD_CA_FILE>
          PEM trust anchor for the forward endpoint's certificate, if it is not signed by a publicly trusted CA
      --audit-forward-outbox <AUDIT_FORWARD_OUTBOX>
          Durable outbox for the forward sink. Required when `--audit-forward-endpoint` is set. Undefaulted for the same `ProtectSystem=strict` reason as `--ssdf-audit-outbox`
      --audit-forward-ledger <AUDIT_FORWARD_LEDGER>
          Delivery ledger for the forward sink. Required when `--audit-forward-endpoint` is set
  -h, --help
          Print help (see more with '--help')
  -V, --version
          Print version

Token subcommands:
  add         Mint a token, store only its digest, and print the secret once
  list        List token names and scopes without secrets or digests
  revoke      Revoke a named token
  rotate      Replace a token secret while preserving its scopes
  set-scopes  Replace a token's scopes or mutation grant, keeping its secret

State subcommands:
  resolve          Mark an indeterminate operation terminal after manual PAN-OS reconciliation
  resolve-upgrade  Close an upgrade plan stuck `applying` or `indeterminate` as failed
```
