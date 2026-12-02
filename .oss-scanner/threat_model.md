# Threat model

Derived from the repository's own `THREAT_MODEL.md`, `SECURITY.md` and code. Where this file and `THREAT_MODEL.md` differ, treat `THREAT_MODEL.md` as the more detailed statement of intent.

## What this project does and where untrusted input enters
`rust-panosmcp` is an MCP (Model Context Protocol) server, written in Rust, that lets AI agents read and (optionally) change Palo Alto Networks PAN-OS firewalls and Panorama through the PAN-OS XML API. It runs over stdio or bearer-protected Streamable HTTP (optionally native TLS). The workspace has three crates: `rust-panosmcp` (binary, transport, CLI), `rust-panosmcp-auth` (bearer-token and secret handling) and `rust-panosmcp-core` (inventory, PAN-OS client, validation, tools, change-set lifecycle).

Untrusted input enters at these points:
- **MCP HTTP transport.** Anything from a network peer: headers (`Authorization`, `Host`, `Origin`), request bodies, rates and sizes. A remote attacker with no token is the baseline adversary.
- **Bearer tokens.** Each token carries exact tool and device scopes. A holder of a valid but narrowly scoped token is an adversary who tries to escape those scopes.
- **Tool arguments** from an MCP client (itself possibly steered by prompt injection). These become PAN-OS XML API requests: XPaths for config reads and writes, operational commands, staged configuration XML (`set` elements, `delete` with a confirmation string), log queries, change-set identifiers and candidate fingerprints, and device names.
- **Responses from the firewall or Panorama.** XML parsed back into results. A compromised or impersonated device is treated as hostile (entity expansion, deep nesting, huge or never-ending bodies, text crafted to leak secrets or mislead the model).
- **Local files** owned by the operator: device inventory, API-key files or environment variables, token store, private CA and TLS key files. These are trusted in content, but their permissions, symlink handling and parsing are in scope.
- **Persistent state:** change-set (mutation) state and the audit log.

## Components that matter most / least
Most important:
- Authentication and token scoping: bearer parsing, digest-only token store, constant-time comparison, per-tool and per-device authorization applied before any network I/O, HTTP 401/403 behaviour, Host/Origin allowlists, rate limits and body caps.
- Change-set lifecycle and approval: stage, diff, validate, approve, apply and commit, discard. Includes the rule that only the staging principal can progress an operation, the separate approval step, candidate-fingerprint checks, per-device serialisation, config-lock handling, and the rule that an unknown commit outcome is never reported as success.
- Construction and escaping of XPaths, op commands and XML sent to the firewall: the bounded XPath subset, allowed write roots (`/config` is never a write root), the single-`<show>`-root operational command rule, DTD-free structurally valid candidate XML, and delete disabled by default.
- Parsing of XML from the device: byte, depth and time caps, rejection of DTDs and external entities.
- TLS verification of device connections: rustls verification by default, private CA or exact leaf pin, no redirects or env proxies, HTTPS-only inventory endpoints.
- Secret redaction: PAN-OS API keys (sent only in the `X-PAN-KEY` header on POST) and bearer values must not appear in URLs, logs, errors, tool results, `Debug` output or audit records.

Less important, but still in scope: packaging, systemd unit, container assets, release scripts and documentation.

Out of scope: the `mecmcp-*` crates consumed by git tag (report those upstream at https://github.com/mechubsec/mecmcp), third-party crates, PAN-OS itself, `fuzz/` harness code (separate workspace), and `config/*.example.json` sample values.

## How to exercise it
- `cargo test --workspace --locked` runs unit and integration tests, including local HTTPS mock-firewall tests (trust success and refusal, header and form behaviour, oversized and slow responses, cancellation, concurrency, job polling) and full MCP tool calls. No real firewall or network is needed.
- `fuzz/` holds cargo-fuzz targets for bearer and digest parsing, token-store JSON, PAN-OS response XML, candidate XML and XPath validation. They are not buildable in the offline scanner image (no nightly toolchain or cargo-fuzz, and `fuzz/` dependencies are not fetched), so review them by reading.
- The binary runs with `--help`; `config/*.example.json` shows inventory and token formats. Mock-server tests in `rust-panosmcp-core` are the best driver for exercising the client end to end.

## How you rate severity
- Critical: authentication bypass on the HTTP transport; token-scope escape (calling a tool or reaching a device the token does not name); bypass of the change-set approval or ownership rules so a configuration change reaches the firewall without them; XPath, XML or op-command injection that reaches the firewall beyond what the validators and allowed roots permit; TLS verification bypass or downgrade not requested by the operator; memory-safety bugs that could give code execution (the project forbids `unsafe`, so these would come from dependencies or FFI).
- High: leakage of a PAN-OS API key or bearer token into logs, errors, audit records, tool responses or URLs; tampering with or forging audit records or change-set state by an unprivileged party; reading arbitrary local files or SSRF to a destination not in the inventory; Host/Origin check bypass that enables DNS rebinding.
- Medium: denial of service, including a hostile device sending XML bombs, deep nesting, or unbounded or slow responses, memory or CPU exhaustion from MCP arguments, and ways to bypass rate limits or concurrency caps. Panics reachable from remote input count here (the release profile uses `panic = "abort"`).
- Low or out of scope unless a documented guarantee is broken: issues that need an already fully privileged token or operator-level access to the host or config files; behaviour only reachable through documented insecure flags (`--lab-mode`, `--allow-insecure-bind`, no-auth loopback mode, plaintext behind a trusted proxy, insecure TLS options); problems that depend on a shared PAN-OS admin identity, which `THREAT_MODEL.md` lists as a residual risk.

## Anything to leave alone
- The `RUSTSEC-2026-0543` (chrono unmaintained) advisory ignore in `deny.toml` is known.
- Residual risks already documented in `THREAT_MODEL.md` (operation records not surviving a process restart, leaf-pin rotation, in-process rate limiting for multi-replica deployments, firewall administrators who can remove locks) are known; report them only if the code violates a stated mitigation.
- Style, lint and unwrap warnings in tests and fuzz targets.
