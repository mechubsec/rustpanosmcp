# PAN-OS compatibility

The v0.1 XML API surface targets standalone firewalls in the PAN-OS 10.2,
11.1, 11.2, 12.1, and 12.2 release families. Panorama
support is limited to three read-only tools; commit-all, multi-vsys,
and HA-aware behavior remain out of scope. Vendor support status and model
support change independently; operators must confirm both before deploying.

| Release family | Parser/mock CI | Read lab | Guarded mutation lab |
|---|---:|---:|---:|
| PAN-OS 10.2 | yes | not yet recorded | not yet recorded |
| PAN-OS 11.1 | yes | not yet recorded | not yet recorded |
| PAN-OS 11.2 | yes | not yet recorded | not yet recorded |
| PAN-OS 12.1 | yes | 12.1.5 | 12.1.5 |
| PAN-OS 12.2 | yes | not yet recorded | not yet recorded |

## Software check and disk space

`check_panos_software` and `get_panos_disk_space` are covered by mock-device
tests only; neither has been recorded against a real firewall in any release
family. The check needs the firewall to reach the Palo Alto Networks update
server and a PAN-OS admin role that may run software requests. The disk-space
parser expects the `df` table PAN-OS prints and returns an error for any other
shape.

## Upgrade plan

`plan_panos_upgrade`, `get_panos_upgrade_plan`, `approve_panos_upgrade` and
`apply_panos_upgrade` are covered by mock-device tests only; planning,
downloading, installing and rebooting have not been recorded against a real
firewall in any release family. It needs everything the
software check needs, and reads HA state, `check pending-changes` and
`show jobs all`. It plans standalone firewalls only: HA pairs are refused. It
refuses a target older than the running version, and any version that is not
`major.minor.maintenance` with an optional `-hN` suffix. It does not check that
the target is reachable in one step, so read the PAN-OS upgrade path first.

Upgrade plans are stored in the mutation state file with the change sets. An
older binary can read the file; it cannot follow an installing or rebooting
plan, so do not downgrade while one is `applying`. A plan left `applying` by a release that only
downloaded goes on to install when it is next applied.

The download follows `show jobs id` and then requires `request system software
info` to list the image as downloaded. The install is judged by its job result
alone, and `upgraded` by the running version and an `AutoCom` job in
`show jobs all` with an ID above the install job's. That job type, and job IDs
continuing to rise across a reboot, are assumptions not yet checked on a device;
if they do not hold the plan stays `verifying` and never reports success early.
The response shapes for the requests and their jobs are taken from Palo Alto's
XML API documentation, not recorded from a device. The PAN-OS admin role must be able to run software
requests.

## CVE-2026-0310 version floor

`gather_device_facts` compares the reported `sw-version` against the
published fix levels for CVE-2026-0310 and returns a non-empty `advisories`
list when the device is below its train's fix level. This is advisory only:
per the house rule, it never blocks a call or changes device state, and a
human must act on it.

| Release family | Fix level |
|---|---|
| PAN-OS 10.2 | 10.2.18-h10 |
| PAN-OS 11.1 | 11.1.16-h2 |
| PAN-OS 11.2 | 11.2.13-h2 |
| PAN-OS 12.1 | 12.1.10 |
| PAN-OS 12.2 | 12.2.3 |

PAN-OS 10.1 and 11.0 are no longer supported release families and have no fix
level tracked here; a device reporting one of those trains gets no advisory
from this table, which is not a claim that it is unaffected.

`rust-panosmcp-core/tests/panos_version_matrix.rs` validates representative
system-info envelopes for every selected family on each CI run. That proves
parser compatibility, not device compatibility. The opt-in
`scripts/test-panos-matrix.sh` runs the strict-HTTPS read client and complete
MCP path against each configured real firewall. Mutation remains a separate,
explicitly gated disposable-lab test.

Configure any available labs without placing credentials in the repository:

```bash
export PANOS_MATRIX_11_2_INVENTORY=/secure/11.2/devices.json
export PANOS_MATRIX_11_2_DEVICE=lab-11-2
export PANOS_MATRIX_12_1_INVENTORY=/secure/12.1/devices.json
export PANOS_MATRIX_12_1_DEVICE=lab-12-1
scripts/test-panos-matrix.sh
```

Before adding a row or changing a claim, capture the exact maintenance release,
run both read suites, and—only on a disposable candidate—run the Phase 3
reversible add/delete workflow. A maintenance upgrade does not inherit the
previous row automatically.

Primary vendor release documentation:

- https://docs.paloaltonetworks.com/pan-os
- https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-appliances
