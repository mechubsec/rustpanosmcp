//! Governed PAN-OS software upgrade (issue #330). Only the plan and approve
//! steps exist: nothing here downloads, installs or reboots.
//!
//! A plan is stored as a change-set record in the shared coordinator, so it is
//! approved, waived and expired by the same rules as a config change set.

use crate::{
    PanosMcpError, Result,
    mutation::{
        UPGRADE_ACTION_KIND, coord_error, is_upgrade_record, new_operation_id, now_unix,
        token_approver,
    },
    observability::AuditScope,
    tools::{
        DISK_SPACE_COMMAND, HA_STATE_COMMAND, PanosService, SOFTWARE_CHECK_COMMAND,
        SYSTEM_INFO_COMMAND,
    },
    version_advisory::PanosVersion,
    xml::{
        DiskSpaceEntry, HaState, hex_digest, parse_device_facts, parse_disk_space, parse_ha_state,
        parse_software_entries, parse_unfinished_jobs,
    },
};
use mecmcp_changeset::{ChangeSetRecord, ChangeSetState};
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

/// Input for `approve_panos_upgrade`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovePanosUpgradeInput {
    /// Exact inventory device name.
    pub device: String,
    /// Plan identifier returned by `plan_panos_upgrade`.
    pub plan_id: String,
    /// Exact digest the approver reviewed.
    pub expected_digest: String,
}

/// Input for `get_panos_upgrade_plan`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPanosUpgradePlanInput {
    /// Exact inventory device name.
    pub device: String,
    /// Plan identifier returned by `plan_panos_upgrade`.
    pub plan_id: String,
}

/// A stored upgrade plan: what its digest covers and where approval stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PanosUpgradePlan {
    /// Plan identifier.
    pub plan_id: String,
    /// Exact inventory device name.
    pub device: String,
    /// Principal that made the plan.
    pub owner: String,
    /// Serial number the device reported.
    pub serial: String,
    /// PAN-OS version running when the plan was made.
    pub current_version: String,
    /// Requested PAN-OS version.
    pub target_version: String,
    /// SHA-256 over owner, device, serial, current version and target version.
    pub plan_digest: String,
    /// Planned, approved, expired or cancelled.
    pub state: String,
    /// Independent approver, when approved by one.
    pub approver: Option<String>,
    /// `lab-mode` when approval was waived rather than given.
    pub approval_waiver: Option<String>,
    /// Approval deadline.
    pub expires_at_unix: u64,
}

impl PanosUpgradePlan {
    fn from_record(record: &ChangeSetRecord) -> Result<Self> {
        if !is_upgrade_record(record) {
            return Err(refuse(
                "this is a config change set; use the change-set tools",
            ));
        }
        let field = |name: &str| {
            record.actions[0]
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    PanosMcpError::Configuration(format!("stored upgrade plan has no {name}"))
                })
        };
        let approval = record.approval.as_ref();
        Ok(Self {
            plan_id: record.id.clone(),
            device: record.device.clone(),
            owner: record.owner.clone(),
            serial: field("serial")?,
            current_version: field("current_version")?,
            target_version: field("target_version")?,
            plan_digest: record.digest.clone(),
            state: record.state.as_str().to_owned(),
            approver: approval.and_then(|approval| approval.approver.clone()),
            approval_waiver: approval
                .and_then(|approval| approval.waived.as_ref())
                .map(|waiver| waiver.reason.clone()),
            expires_at_unix: record.expires_at_unix,
        })
    }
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
    /// Identifier of the stored plan, for approval.
    pub plan_id: String,
    /// SHA-256 over owner, device, serial, current version and target version.
    pub plan_digest: String,
    /// `planned`, or `approved` when lab mode waived approval.
    pub state: String,
    /// `lab-mode` when approval was waived.
    pub approval_waiver: Option<String>,
    /// Approval deadline.
    pub expires_at_unix: u64,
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
    /// it runs, and store the plan for approval. The only request it makes of
    /// the device beyond reads is to refresh the software version list.
    pub async fn plan_panos_upgrade(
        &self,
        input: PlanPanosUpgradeInput,
        ctx: Option<&CallerContext>,
        owner: &str,
        cancellation: CancellationToken,
    ) -> Result<PlanPanosUpgradeOutput> {
        let mut audit = upgrade_audit(ctx, "plan_panos_upgrade", "upgrade-plan", &input.device);
        let result = self.build_upgrade_plan(input, owner, cancellation).await;
        match &result {
            Ok(plan) => {
                audit.meta("current_version", plan.current_version.clone());
                audit.meta("target_version", plan.target_version.clone());
                audit.meta("digest", plan.plan_digest.clone());
                audit.meta("plan_id", plan.plan_id.clone());
                if let Some(waiver) = &plan.approval_waiver {
                    audit.meta("approval_waiver", waiver.clone());
                }
                audit.succeed();
            }
            Err(e) => audit.fail(e),
        }
        result
    }

    async fn build_upgrade_plan(
        &self,
        input: PlanPanosUpgradeInput,
        owner: &str,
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
        let (Some(current), Some(target)) = (
            PanosVersion::parse(&current_version),
            PanosVersion::parse(&input.target_version),
        ) else {
            return Err(refuse(
                "cannot compare the running and target versions, so a downgrade cannot be ruled out",
            ));
        };
        if target < current {
            return Err(refuse(
                "the target version is older than the running version; downgrades are not supported",
            ));
        }

        let disk = client.fixed_op(DISK_SPACE_COMMAND, cancellation).await?;
        let filesystems = parse_disk_space(&disk)?;

        let stored = self
            .store_upgrade_plan(
                owner,
                &input.device,
                serde_json::json!({
                    "kind": UPGRADE_ACTION_KIND,
                    "serial": serial,
                    "current_version": current_version,
                    "target_version": input.target_version,
                }),
            )
            .await?;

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
            plan_id: stored.plan_id,
            plan_digest: stored.plan_digest,
            state: stored.state,
            approval_waiver: stored.approval_waiver,
            expires_at_unix: stored.expires_at_unix,
            backup_warning: BACKUP_WARNING.to_owned(),
        })
    }

    /// Persist the plan, waiving approval when the server runs in lab mode.
    async fn store_upgrade_plan(
        &self,
        owner: &str,
        device: &str,
        action: serde_json::Value,
    ) -> Result<PanosUpgradePlan> {
        // Download state and free space are left out: applying changes both.
        // There is no candidate to fingerprint, so the slot carries the facts.
        let fingerprint = format!("sha256:{}", hex_digest(&Sha256::digest(action.to_string())));
        let actions = vec![action];
        let digest = mecmcp_changeset::change_set_digest(owner, device, &fingerprint, &actions)
            .map_err(|error| {
                PanosMcpError::Configuration(format!("could not compute digest: {error}"))
            })?;
        let id = new_operation_id()?;
        // The optional fields stay empty for the reasons given where
        // `create_change_set` builds its record: they keep the state file
        // readable by the previous binary.
        self.mutations
            .insert_change_set(ChangeSetRecord {
                id: id.clone(),
                owner: owner.to_owned(),
                device: device.to_owned(),
                expected_candidate_fingerprint: fingerprint,
                actions,
                digest: digest.clone(),
                state: ChangeSetState::Planned,
                owner_subject: None,
                owner_verified: false,
                approver: None,
                approval: None,
                expires_at_unix: now_unix()?
                    .saturating_add(self.mutations.approval_ttl().as_secs()),
                operation_id: None,
                policy_signature: String::new(),
                targets: Vec::new(),
                preview: None,
                apply_without_handle: false,
                task_id: None,
            })
            .await
            .map_err(coord_error)?;
        self.mutations
            .waive_if_lab_mode(id.clone(), device.to_owned(), owner.to_owned(), digest)
            .await
            .map_err(coord_error)?;
        let record = self
            .mutations
            .change_set(&id, device)
            .await
            .map_err(coord_error)?;
        PanosUpgradePlan::from_record(&record)
    }

    /// Approve the exact digest of another principal's unexpired upgrade plan.
    pub async fn approve_panos_upgrade(
        &self,
        input: ApprovePanosUpgradeInput,
        ctx: Option<&CallerContext>,
        approver: &str,
    ) -> Result<PanosUpgradePlan> {
        let mut audit = upgrade_audit(ctx, "approve_panos_upgrade", "approve", &input.device);
        // Recorded before any check, so a refusal is audited with them too.
        audit.meta("plan_id", input.plan_id.clone());
        audit.meta("digest", input.expected_digest.clone());
        let result = async {
            // Refuses a config change set before the coordinator can approve it.
            self.upgrade_record(&input.plan_id, &input.device).await?;
            self.mutations
                .approve_change_set(
                    input.plan_id.clone(),
                    input.device.clone(),
                    &token_approver(ctx, approver),
                    input.expected_digest,
                )
                .await
                .map_err(coord_error)?;
            PanosUpgradePlan::from_record(
                &self.upgrade_record(&input.plan_id, &input.device).await?,
            )
        }
        .await;
        match &result {
            Ok(plan) => {
                audit.meta("owner", plan.owner.clone());
                audit.meta("target_version", plan.target_version.clone());
                audit.succeed();
            }
            Err(e) => audit.fail(e),
        }
        result
    }

    /// Return a stored upgrade plan, for review before approval.
    pub async fn get_panos_upgrade_plan(
        &self,
        input: GetPanosUpgradePlanInput,
        ctx: Option<&CallerContext>,
    ) -> Result<PanosUpgradePlan> {
        let mut audit = upgrade_audit(ctx, "get_panos_upgrade_plan", "get-plan", &input.device);
        audit.meta("plan_id", input.plan_id.clone());
        let result = async {
            let mut record = self.upgrade_record(&input.plan_id, &input.device).await?;
            self.expire_if_overdue(&mut record).await?;
            PanosUpgradePlan::from_record(&record)
        }
        .await;
        match &result {
            Ok(_) => audit.succeed(),
            Err(e) => audit.fail(e),
        }
        result
    }

    async fn upgrade_record(&self, plan_id: &str, device: &str) -> Result<ChangeSetRecord> {
        let record = self
            .mutations
            .change_set(plan_id, device)
            .await
            .map_err(coord_error)?;
        PanosUpgradePlan::from_record(&record)?;
        Ok(record)
    }
}

fn upgrade_audit(
    ctx: Option<&CallerContext>,
    tool: &'static str,
    action: &'static str,
    device: &str,
) -> AuditScope {
    let devices = vec![device.to_owned()];
    match ctx {
        Some(ctx) => AuditScope::from_caller(ctx, tool, action, devices),
        None => AuditScope::stdio(tool, action, devices),
    }
}
