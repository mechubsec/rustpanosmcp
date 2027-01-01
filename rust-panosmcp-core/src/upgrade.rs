//! Governed PAN-OS software upgrade (issue #330). Only the plan step exists:
//! nothing here downloads, installs or reboots.

use crate::{
    PanosMcpError, Result,
    observability::AuditScope,
    tools::{
        DISK_SPACE_COMMAND, HA_STATE_COMMAND, PanosService, SOFTWARE_CHECK_COMMAND,
        SYSTEM_INFO_COMMAND,
    },
    xml::{
        DiskSpaceEntry, HaState, hex_digest, parse_device_facts, parse_disk_space, parse_ha_state,
        parse_software_entries, parse_unfinished_jobs,
    },
};
use rust_panosmcp_auth::CallerContext;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

const ALL_JOBS_COMMAND: &str = "<show><jobs><all></all></jobs></show>";
const BACKUP_WARNING: &str = "Configuration reads from this server are redacted and cannot \
    serve as a backup. Before upgrading, export the configuration from the firewall itself.";

/// Input for `plan_panos_upgrade`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlanPanosUpgradeInput {
    /// Exact inventory device name.
    pub device: String,
    /// PAN-OS version to upgrade to, exactly as the software list spells it.
    pub target_version: String,
}

/// Result of `plan_panos_upgrade`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanPanosUpgradeOutput {
    /// Exact inventory device name.
    pub device: String,
    /// Serial number the device reports.
    pub serial: String,
    /// Running PAN-OS version.
    pub current_version: String,
    /// Requested PAN-OS version.
    pub target_version: String,
    /// Whether the target image is already on the device.
    pub image_downloaded: bool,
    /// Every filesystem PAN-OS reported, with its free space.
    pub filesystems: Vec<DiskSpaceEntry>,
    /// HA state; a returned plan always reports HA off.
    pub ha: HaState,
    /// Uncommitted candidate changes; always `false` on a returned plan.
    pub pending_changes: bool,
    /// Unfinished jobs; always empty on a returned plan.
    pub running_jobs: Vec<String>,
    /// SHA-256 over device, serial, current version and target version.
    pub plan_digest: String,
    /// What to do about backups before upgrading.
    pub backup_warning: String,
}

fn refuse(reason: impl Into<String>) -> PanosMcpError {
    PanosMcpError::Policy {
        field: "upgrade",
        reason: reason.into(),
    }
}

impl PanosService {
    /// Plan a software upgrade of a standalone firewall without changing what
    /// it runs. The only request it makes of the device beyond reads is to
    /// refresh the software version list.
    pub async fn plan_panos_upgrade(
        &self,
        input: PlanPanosUpgradeInput,
        ctx: Option<&CallerContext>,
        cancellation: CancellationToken,
    ) -> Result<PlanPanosUpgradeOutput> {
        let mut audit = match ctx {
            Some(ctx) => AuditScope::from_caller(
                ctx,
                "plan_panos_upgrade",
                "upgrade-plan",
                vec![input.device.clone()],
            ),
            None => AuditScope::stdio(
                "plan_panos_upgrade",
                "upgrade-plan",
                vec![input.device.clone()],
            ),
        };
        let result = self.build_upgrade_plan(input, cancellation).await;
        match &result {
            Ok(plan) => {
                audit.meta("current_version", plan.current_version.clone());
                audit.meta("target_version", plan.target_version.clone());
                audit.meta("digest", plan.plan_digest.clone());
                audit.succeed();
            }
            Err(e) => audit.fail(e),
        }
        result
    }

    async fn build_upgrade_plan(
        &self,
        input: PlanPanosUpgradeInput,
        cancellation: CancellationToken,
    ) -> Result<PlanPanosUpgradeOutput> {
        let client = self.client(&input.device)?;

        // Refusals that need no update server come first.
        let ha = parse_ha_state(
            &client
                .operational(HA_STATE_COMMAND, cancellation.clone())
                .await?,
        )?;
        if ha.enabled.as_deref() != Some("no") {
            return Err(refuse(
                "HA is enabled or its state is unknown; only standalone firewalls can be upgraded",
            ));
        }
        if client.check_pending_changes(cancellation.clone()).await? {
            return Err(refuse(
                "the candidate configuration has uncommitted changes; commit or discard them first",
            ));
        }
        let jobs = client
            .operational(ALL_JOBS_COMMAND, cancellation.clone())
            .await?;
        let running_jobs = parse_unfinished_jobs(&jobs)?;
        if !running_jobs.is_empty() {
            return Err(refuse(format!(
                "another job is running: {}",
                running_jobs.join(", ")
            )));
        }

        let software = client
            .fixed_op(SOFTWARE_CHECK_COMMAND, cancellation.clone())
            .await?;
        let image = parse_software_entries(&software)?
            .into_iter()
            .find(|entry| entry.version.as_deref() == Some(input.target_version.as_str()))
            .ok_or_else(|| refuse("the target version is not in the device's software list"))?;

        let info = client
            .operational(SYSTEM_INFO_COMMAND, cancellation.clone())
            .await?;
        let facts = parse_device_facts(&info)?;
        let (Some(serial), Some(current_version)) = (facts.serial, facts.software_version) else {
            return Err(PanosMcpError::Xml(
                "system info reports no serial or software version".to_owned(),
            ));
        };
        if current_version == input.target_version {
            return Err(refuse("the device already runs the target version"));
        }

        let disk = client.fixed_op(DISK_SPACE_COMMAND, cancellation).await?;
        let filesystems = parse_disk_space(&disk)?;

        // Download state and free space are left out: applying changes both.
        let bound =
            serde_json::json!([input.device, serial, current_version, input.target_version]);
        let plan_digest = format!("sha256:{}", hex_digest(&Sha256::digest(bound.to_string())));

        Ok(PlanPanosUpgradeOutput {
            device: input.device,
            serial,
            current_version,
            target_version: input.target_version,
            image_downloaded: image.downloaded.as_deref() == Some("yes"),
            filesystems,
            ha,
            pending_changes: false,
            running_jobs,
            plan_digest,
            backup_warning: BACKUP_WARNING.to_owned(),
        })
    }
}
