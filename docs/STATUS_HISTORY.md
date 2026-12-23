# Status history

Phase and early-release narrative moved verbatim from the README "Status"
section (written as of v0.3.0). It is a historical record: the README's
[Status](../README.md#status) is current, and later releases are in
[CHANGELOG.md](../CHANGELOG.md). Only relative links were rewritten for this
file's location.

Phase 1 implemented validated inventory and secret providers, strict HTTPS with
system roots/custom CA/exact leaf pinning, pooled async PAN-OS XML API calls,
typed errors, timeouts, cancellation, output caps, and a per-device semaphore.
Phase 2 added digest-only bearer tokens, exact device/tool scopes, atomic
inventory/token reload, TLS Streamable HTTP, Host/Origin validation, bounded
request bodies, IP/token rate limits, and audit-safe request tracing. Both
transports share the same 28 tools described in [MCP tools
reference](../README.md#mcp-tools-reference) below; wildcard `*` token scopes reach only
the 17 read-only ones (`list_devices`, `gather_device_facts`,
`execute_panos_op`, `get_panos_config`, `list_panos_entries`,
`get_panos_entry_digest`, `list_panorama_device_groups`,
`list_panorama_templates`, `get_panorama_push_status`,
`list_panos_rulebase_entries`, `get_panos_ha_state`, `get_panos_license_info`,
`get_panos_content_status`, `get_panos_feed_status`, `get_panos_software_status`,
`test_panos_security_policy_match`, `query_panos_logs`); the 11
lifecycle/change tools must be named explicitly.

Phase 3 adds opt-in candidate fingerprints, narrow XPath policy, PAN-OS config
locks, per-device serialization, stage/diff/full validation, admin-scoped
partial commit/revert, job reconciliation, and structured mutation audit. Write
tools require explicit token scopes; `*` remains read-only.

Phase 4 adds a digest-pinned non-root distroless image, hardened systemd unit,
read-only deployment guidance, PAN-OS release-family matrix, five parser fuzz
targets, byte-reproducible archives, security/runbook documentation, and
published Rust/Python measurements.

v0.2 adds persistent multi-action change sets, token-specific XPath/action
grants and expiry, canonical-endpoint serialization, and independent approval
bound to the exact owner/device/fingerprint/action digest. Approved sets apply
under one PAN-OS config lock and automatically admin-revert if a later action
fails. They then use the existing diff, full-validation, commit, or discard
lifecycle. See [docs/V0.2_CHANGE_SETS.md](V0.2_CHANGE_SETS.md).

v0.2.1 makes PAN-OS configuration-lock release a confirmed state transition:
commit/discard records clear `config_lock_held` only after the device accepts
unlock, while a failed unlock is persisted as `indeterminate` for explicit
reconciliation. It also records the default-trusted TLS and lab rollout
evidence in [docs/V0.2.1_ACCEPTANCE.md](V0.2.1_ACCEPTANCE.md).

v0.2.2 updates the maintained Rust dependency graph and GitHub Actions while
preserving the v0.2.1 PAN-OS tool, authorization, inventory, and mutation-state
interfaces. The published release and guarded lab rollout evidence is in
[docs/V0.2.2_ACCEPTANCE.md](V0.2.2_ACCEPTANCE.md). Multi-vsys, HA, and
Panorama work remains deferred.

v0.3.0 moves authentication onto the shared
[`mecmcp-auth`](https://github.com/mechubsec/mecmcp) crate, retiring this
repository's own token, store, and token-file implementations in favour of one
shared, separately tested crate. The PAN-OS tool surface, authorization scopes,
inventory, and mutation-state interfaces are unchanged. Two operator-visible
changes: `tokens.json` must be mode 0600 or the server refuses to start, and the
on-disk envelope version is now preserved on write so a file this release touches
stays readable by the previous one. See [CHANGELOG.md](../CHANGELOG.md) for the
upgrade steps.

The full HTTPS mock, MCP end-to-end, and explicitly configured `panosvm` lab
firewall acceptance suites pass. Phase 1 is complete; the reproducible evidence
is recorded in [docs/PHASE1_ACCEPTANCE.md](PHASE1_ACCEPTANCE.md).

Phase 2 acceptance evidence is recorded in
[docs/PHASE2_ACCEPTANCE.md](PHASE2_ACCEPTANCE.md). Configuration mutation
acceptance is in [docs/PHASE3_ACCEPTANCE.md](PHASE3_ACCEPTANCE.md), with
operator requirements in [docs/PHASE3_OPERATIONS.md](PHASE3_OPERATIONS.md).
Phase 4 release evidence is in
[docs/PHASE4_ACCEPTANCE.md](PHASE4_ACCEPTANCE.md). Production deployment,
rotation, backup/recovery, and upgrades are covered by
[docs/OPERATIONS.md](OPERATIONS.md); see also
[docs/COMPATIBILITY.md](COMPATIBILITY.md),
[docs/BENCHMARKS.md](BENCHMARKS.md), and [SECURITY.md](../SECURITY.md). For
the PAN-OS-side least-privilege administrator accounts (distinct from the MCP
bearer roles above), see
[docs/PANOS_ADMIN_ROLES.md](PANOS_ADMIN_ROLES.md).
