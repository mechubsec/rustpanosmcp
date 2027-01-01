//! Governed PAN-OS software upgrade (issue #330): plan, approve, then apply,
//! which downloads, installs, reboots and verifies.
//!
//! A plan is stored as a change-set record in the shared coordinator, so it is
//! approved, waived and expired by the same rules as a config change set.
//!
//! Progress lives in that record too. `applying` is claimed before the device
//! is asked for anything, and `task_id` holds the step and its job ID (the
//! `Progress` type reads it). A step already recorded is only ever followed, never
//! submitted again. Only a call that starts with a saved finished install
//! reboots. The plan becomes `applied` only once the device runs the target
//! version and its auto-commit job succeeded.

use crate::{
    PanosMcpError, Result,
    client::{PanosClient, SoftwareVerb},
    mutation::{
        APPROVAL_TTL_SECS, MAX_CHANGE_SETS, MAX_STATE_BYTES, UPGRADE_ACTION_KIND, coord_error,
        is_upgrade_record, new_operation_id, now_unix, token_approver,
    },
    observability::AuditScope,
    tools::{
        DISK_SPACE_COMMAND, HA_STATE_COMMAND, PanosService, SOFTWARE_CHECK_COMMAND,
        SOFTWARE_INFO_COMMAND, SYSTEM_INFO_COMMAND,
    },
    version_advisory::PanosVersion,
    xml::{
        DiskSpaceEntry, HaState, hex_digest, parse_auto_commit, parse_device_facts,
        parse_disk_space, parse_ha_state, parse_job_id, parse_software_entries,
        parse_unfinished_jobs,
    },
};
use mecmcp_changeset::{
    ApplyHandle, ChangeSetRecord, ChangeSetState, ChangesetCoordinator, OperationLimits,
    StagedRecovery,
};
use rust_panosmcp_auth::CallerContext;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;

const APPLY_TOOL: &str = "apply_panos_upgrade";
/// How long one call follows a job before reporting it as still running.
const JOB_WAIT: Duration = Duration::from_secs(60);
const INSTALL_MARK: &str = "install:";
const INSTALLED_MARK: &str = "installed:";
const REBOOT_MARK: &str = "reboot:";
/// How long after approval, or a lab-mode waiver, a reboot may still be sent.
const REBOOT_WINDOW_SECS: u64 = 4 * 60 * 60;
const RESTART_COMMAND: &str = "<request><restart><system></system></restart></request>";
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

/// Input for `apply_panos_upgrade`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyPanosUpgradeInput {
    /// Exact inventory device name.
    pub device: String,
    /// Plan identifier returned by `plan_panos_upgrade`.
    pub plan_id: String,
    /// Exact approved digest.
    pub expected_digest: String,
}

/// Result of `apply_panos_upgrade`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PanosUpgradeApply {
    /// Plan identifier.
    pub plan_id: String,
    /// Exact inventory device name.
    pub device: String,
    /// Image that was asked for.
    pub target_version: String,
    /// `downloading`, `installing`, `installed` (reboot pending),
    /// `rebooting`, `verifying` (waiting for auto-commit), `upgraded` or
    /// `indeterminate`. `downloaded` is reported only for a plan applied by
    /// a release that stopped after the download.
    pub status: String,
    /// PAN-OS job of the latest step, when its ID is known.
    pub job_id: Option<String>,
    /// What to do next, when there is something to do.
    pub details: Option<String>,
}

/// What the device showed about an apply.
enum Observed {
    Downloaded,
    Downloading,
    Installing,
    Installed,
    /// Installed, but this server may not send the reboot.
    RebootWithheld(&'static str),
    Rebooting,
    Verifying,
    Upgraded,
    Indeterminate,
    /// The download or install failed.
    Failed(String),
    /// The plan is over for another reason, given in full.
    Ended(String),
}

/// The step a stored plan has reached, as kept in `task_id`: a bare job ID is
/// the download, `install:<job>` the install (no job once asked for but not
/// answered), `installed:<job>` a finished install and `reboot:<job>` a reboot
/// asked for (the job is still the install's), whether or not it was answered.
enum Progress<'a> {
    Download(Option<&'a str>),
    Install(Option<&'a str>),
    Installed(Option<&'a str>),
    Reboot(Option<&'a str>),
}

impl<'a> Progress<'a> {
    fn of(task_id: Option<&'a str>) -> Self {
        let job = |id: &'a str| (!id.is_empty()).then_some(id);
        let Some(task_id) = task_id else {
            return Self::Download(None);
        };
        if let Some(id) = task_id.strip_prefix(INSTALLED_MARK) {
            return Self::Installed(job(id));
        }
        if let Some(id) = task_id.strip_prefix(REBOOT_MARK) {
            return Self::Reboot(job(id));
        }
        match task_id.strip_prefix(INSTALL_MARK) {
            Some(id) => Self::Install(job(id)),
            None => Self::Download(job(task_id)),
        }
    }

    fn job_id(&self) -> Option<&'a str> {
        match self {
            Self::Download(id) | Self::Install(id) | Self::Installed(id) | Self::Reboot(id) => *id,
        }
    }

    /// The install job, which the post-reboot auto-commit must come after.
    fn install_job(&self) -> Option<u64> {
        match self {
            Self::Download(_) => None,
            Self::Install(id) | Self::Installed(id) | Self::Reboot(id) => {
                id.and_then(|id| id.parse().ok())
            }
        }
    }
}

/// What the device says about itself and the target image, after every
/// refusal that does not depend on a stored plan.
struct Inspection {
    serial: String,
    current_version: String,
    image_downloaded: bool,
    ha: HaState,
}

impl Inspection {
    /// Whether this is still the device, on the version, that was approved.
    fn matches(&self, plan: &PanosUpgradePlan) -> bool {
        self.serial == plan.serial && self.current_version == plan.current_version
    }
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
    /// Planned, approved, applying (download or install under way, or waiting
    /// for a reboot), applied (running the target), failed, expired or
    /// cancelled.
    pub state: String,
    /// PAN-OS job of the latest step, once known.
    pub job_id: Option<String>,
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
            job_id: Progress::of(record.task_id.as_deref())
                .job_id()
                .map(str::to_owned),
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

        let Inspection {
            serial,
            current_version,
            image_downloaded,
            ha,
        } = inspect(&client, &input.target_version, cancellation.clone()).await?;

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
            image_downloaded,
            filesystems,
            ha,
            pending_changes: false,
            running_jobs: Vec::new(),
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

    /// Apply an approved plan: download its image, install it, reboot and
    /// verify, or follow the step already started. The device is asked to
    /// download, to install and to reboot at most once each per plan.
    pub async fn apply_panos_upgrade(
        &self,
        input: ApplyPanosUpgradeInput,
        ctx: Option<&CallerContext>,
        owner: &str,
        cancellation: CancellationToken,
    ) -> Result<PanosUpgradeApply> {
        let mut audit = upgrade_audit(ctx, APPLY_TOOL, "apply", &input.device);
        audit.meta("plan_id", input.plan_id.clone());
        audit.meta("digest", input.expected_digest.clone());
        let result = self.run_apply(input, ctx, owner, cancellation).await;
        match &result {
            Ok(download) => {
                audit.meta("target_version", download.target_version.clone());
                audit.meta("status", download.status.clone());
                if let Some(job_id) = &download.job_id {
                    audit.meta("job_id", job_id.clone());
                }
                audit.succeed();
            }
            Err(e) => audit.fail(e),
        }
        result
    }

    async fn run_apply(
        &self,
        input: ApplyPanosUpgradeInput,
        ctx: Option<&CallerContext>,
        owner: &str,
        cancellation: CancellationToken,
    ) -> Result<PanosUpgradeApply> {
        // Ownership and digest are fixed at creation, so they are safe to
        // check before waiting for the device.
        let record = self.upgrade_record(&input.plan_id, &input.device).await?;
        if record.owner != owner {
            return Err(refuse("only the principal that made the plan may apply it"));
        }
        if record.digest != input.expected_digest {
            return Err(refuse("expected_digest does not match the plan"));
        }
        let client = self.client(&input.device)?;
        let guard = self
            .mutations
            .device_guard(&client.mutation_lock_key(), &cancellation)
            .await
            .map_err(coord_error)?;
        let mut record = self.upgrade_record(&input.plan_id, &input.device).await?;
        self.expire_if_overdue(&mut record).await?;
        let plan = PanosUpgradePlan::from_record(&record)?;

        let (observed, guard) = match record.state {
            // Applied by this release means upgraded; earlier ones stopped
            // after the download.
            ChangeSetState::Applied => (
                match Progress::of(record.task_id.as_deref()) {
                    Progress::Installed(_) => Observed::Upgraded,
                    _ => Observed::Downloaded,
                },
                guard,
            ),
            ChangeSetState::Applying => {
                let observed = self
                    .resume(&client, &record, &plan, cancellation.clone())
                    .await?;
                // Only an install saved by an earlier call is rebooted, so
                // the caller picks the moment.
                if matches!(observed, Observed::Installed)
                    && matches!(
                        Progress::of(record.task_id.as_deref()),
                        Progress::Installed(_)
                    )
                {
                    self.reboot(
                        ctx,
                        &client,
                        &mut record,
                        &plan,
                        guard,
                        cancellation.clone(),
                    )
                    .await?
                } else {
                    (observed, guard)
                }
            }
            ChangeSetState::Approved => {
                let mut audit = step_audit(ctx, "download-recheck", &record, &plan);
                let checked = async {
                    let found =
                        inspect(&client, &plan.target_version, cancellation.clone()).await?;
                    if !found.matches(&plan) {
                        return Err(refuse(
                            "the device no longer matches the approved plan; plan again",
                        ));
                    }
                    if cancellation.is_cancelled() {
                        return Err(PanosMcpError::Cancelled);
                    }
                    Ok(found.image_downloaded)
                }
                .await;
                match &checked {
                    Ok(_) => audit.succeed(),
                    Err(e) => audit.fail(e),
                }
                let already_downloaded = checked?;
                // The claim re-checks approval and expiry, and is saved before
                // the device is asked for anything.
                record = self
                    .mutations
                    .claim_change_set_for_apply(&record.id, &record.device, ApplyHandle::None)
                    .await
                    .map_err(coord_error)?;
                if already_downloaded {
                    (Observed::Downloaded, guard)
                } else {
                    let (submitted, guard) = self
                        .submit(
                            ctx,
                            &client,
                            &mut record,
                            &plan,
                            SoftwareVerb::Download,
                            guard,
                        )
                        .await?;
                    let observed = match submitted {
                        Ok(job_id) => {
                            follow_download(
                                &client,
                                &job_id,
                                &plan.target_version,
                                cancellation.clone(),
                            )
                            .await?
                        }
                        // PAN-OS answered with an error: no job was created.
                        Err(error @ PanosMcpError::Api { .. }) => {
                            Observed::Failed(error.to_string())
                        }
                        Err(_) => {
                            reconcile(&client, &plan.target_version, false, cancellation.clone())
                                .await
                        }
                    };
                    (observed, guard)
                }
            }
            _ => {
                return Err(refuse(format!(
                    "the plan is {}; an approved plan is required",
                    record.state.as_str()
                )));
            }
        };
        // A verified download goes on to the install under the same approval.
        let (observed, _guard) = match observed {
            Observed::Downloaded if record.state == ChangeSetState::Applying => {
                self.install(ctx, &client, &mut record, &plan, guard, cancellation)
                    .await?
            }
            observed => (observed, guard),
        };
        self.settle(ctx, record, plan, observed).await
    }

    /// Check the device once more, then ask for the install. A refusal here
    /// has sent nothing and leaves the plan applying, to be called again.
    async fn install(
        &self,
        ctx: Option<&CallerContext>,
        client: &Arc<PanosClient>,
        record: &mut ChangeSetRecord,
        plan: &PanosUpgradePlan,
        guard: OwnedMutexGuard<()>,
        cancellation: CancellationToken,
    ) -> Result<(Observed, OwnedMutexGuard<()>)> {
        let mut audit = step_audit(ctx, "install-recheck", record, plan);
        let checked = async {
            let found = inspect(client, &plan.target_version, cancellation.clone()).await?;
            if cancellation.is_cancelled() {
                return Err(PanosMcpError::Cancelled);
            }
            Ok(found.matches(plan))
        }
        .await;
        match &checked {
            Ok(true) => audit.succeed(),
            Ok(false) => audit.fail(refuse("the device no longer matches the approved plan")),
            Err(e) => audit.fail(e),
        }
        if !checked? {
            let reason = "the device no longer matches the approved plan".to_owned();
            return Ok((Observed::Failed(reason), guard));
        }
        let (submitted, guard) = self
            .submit(ctx, client, record, plan, SoftwareVerb::Install, guard)
            .await?;
        let observed = match submitted {
            Ok(job_id) => follow_install(client, &job_id, cancellation).await?,
            Err(error @ PanosMcpError::Api { .. }) => Observed::Failed(error.to_string()),
            // The request may have arrived, and nothing the device reports
            // proves either way until it runs the target.
            Err(_) => Observed::Indeterminate,
        };
        Ok((observed, guard))
    }

    /// Reboot a device whose install an earlier call saw finish. The mark is
    /// saved before the request, so it is never sent again. A refusal from the
    /// recheck has sent nothing and leaves the plan applying.
    async fn reboot(
        &self,
        ctx: Option<&CallerContext>,
        client: &Arc<PanosClient>,
        record: &mut ChangeSetRecord,
        plan: &PanosUpgradePlan,
        guard: OwnedMutexGuard<()>,
        cancellation: CancellationToken,
    ) -> Result<(Observed, OwnedMutexGuard<()>)> {
        let mut audit = step_audit(ctx, "reboot-recheck", record, plan);
        let checked = async {
            let found = inspect(client, &plan.target_version, cancellation.clone()).await?;
            if cancellation.is_cancelled() {
                return Err(PanosMcpError::Cancelled);
            }
            if !found.matches(plan) {
                return Ok(Some(Observed::Failed(
                    "the device no longer matches the approved plan".to_owned(),
                )));
            }
            let Some(approval) = record.approval.as_ref() else {
                return Err(refuse("the plan has no approval record"));
            };
            // As the download claim does: a waiver counts only in lab mode.
            if approval.approver.is_none() && !self.mutations.lab_mode() {
                return Ok(Some(Observed::RebootWithheld(
                    "approval was waived by lab mode, which is now off; reboot the firewall \
                     yourself, then call again with the same plan_id",
                )));
            }
            if !reboot_window_open(approval.approved_at_unix, now_unix()?) {
                return Ok(Some(Observed::RebootWithheld(
                    "the approval is more than 4 hours old; reboot the firewall yourself, then \
                     call again with the same plan_id",
                )));
            }
            Ok(None)
        }
        .await;
        match &checked {
            Ok(None) => audit.succeed(),
            Ok(Some(Observed::RebootWithheld(reason))) => audit.fail(refuse(*reason)),
            Ok(Some(_)) => audit.fail(refuse("the device no longer matches the approved plan")),
            Err(e) => audit.fail(e),
        }
        if let Some(observed) = checked? {
            return Ok((observed, guard));
        }

        let mut marked = record.clone();
        let install_job = Progress::of(record.task_id.as_deref())
            .job_id()
            .unwrap_or_default();
        marked.task_id = Some(format!("{REBOOT_MARK}{install_job}"));
        let mut audit = step_audit(ctx, "reboot-submit", record, plan);
        let mutations = Arc::clone(&self.mutations);
        let client = Arc::clone(client);
        let saved = marked.clone();
        // Detached, so a dropped call cannot cut the request off.
        let task = tokio::spawn(async move {
            if let Err(error) = mutations.update_change_set(saved).await {
                let error = coord_error(error);
                audit.fail(&error);
                return (Err(error), guard);
            }
            let sent = client
                .fixed_op(RESTART_COMMAND, CancellationToken::new())
                .await;
            match &sent {
                Ok(_) => audit.succeed(),
                Err(e) => audit.fail(e),
            }
            (Ok(sent), guard)
        });
        let (sent, guard) = task.await.map_err(|error| {
            PanosMcpError::Configuration(format!("reboot request task failed: {error}"))
        })?;
        let sent = sent?;
        *record = marked;
        let observed = match sent {
            Ok(_) => Observed::Rebooting,
            Err(error @ PanosMcpError::Api { .. }) => Observed::Ended(format!(
                "PAN-OS refused the reboot: {error}; the image is installed, reboot the \
                 firewall yourself"
            )),
            // Losing the connection is expected, but proves nothing either way.
            Err(_) => Observed::Indeterminate,
        };
        Ok((observed, guard))
    }

    /// Send one software request from a detached task, so a dropped call
    /// cannot lose the job ID, and mirror the saved progress into `record`.
    /// The outer error means nothing was sent.
    async fn submit(
        &self,
        ctx: Option<&CallerContext>,
        client: &Arc<PanosClient>,
        record: &mut ChangeSetRecord,
        plan: &PanosUpgradePlan,
        verb: SoftwareVerb,
        guard: OwnedMutexGuard<()>,
    ) -> Result<(Result<String>, OwnedMutexGuard<()>)> {
        let step = match verb {
            SoftwareVerb::Download => "download-submit",
            SoftwareVerb::Install => "install-submit",
        };
        let submission = tokio::spawn(submit_request(
            Arc::clone(&self.mutations),
            Arc::clone(client),
            step_audit(ctx, step, record, plan),
            record.clone(),
            verb,
            plan.target_version.clone(),
            guard,
        ));
        let (sent, guard) = submission.await.map_err(|error| {
            PanosMcpError::Configuration(format!("software request task failed: {error}"))
        })?;
        let submitted = sent?;
        let mark = mark_of(verb);
        match &submitted {
            Ok(job_id) => record.task_id = Some(format!("{mark}{job_id}")),
            Err(_) if verb == SoftwareVerb::Install => record.task_id = Some(mark.to_owned()),
            Err(_) => {}
        }
        Ok((submitted, guard))
    }

    /// Follow the step that an earlier call, or an earlier run of this server,
    /// started. Never submits.
    async fn resume(
        &self,
        client: &PanosClient,
        record: &ChangeSetRecord,
        plan: &PanosUpgradePlan,
        cancellation: CancellationToken,
    ) -> Result<Observed> {
        let progress = Progress::of(record.task_id.as_deref());
        let info = client
            .operational(SYSTEM_INFO_COMMAND, cancellation.clone())
            .await
            .and_then(|response| parse_device_facts(&response));
        match info {
            Ok(facts) if facts.serial.as_deref() == Some(plan.serial.as_str()) => {
                if facts.software_version.as_deref() == Some(plan.target_version.as_str()) {
                    return verify_auto_commit(client, progress.install_job(), cancellation).await;
                }
            }
            Ok(facts) if facts.serial.is_some() => {
                return Ok(Observed::Failed(
                    "the device behind this name is not the one in the plan".to_owned(),
                ));
            }
            Err(PanosMcpError::Cancelled) => return Err(PanosMcpError::Cancelled),
            // A firewall that is restarting does not answer.
            _ if matches!(progress, Progress::Reboot(_)) => return Ok(Observed::Rebooting),
            _ => return Ok(Observed::Indeterminate),
        }
        match progress {
            Progress::Download(Some(job_id)) => {
                follow_download(client, job_id, &plan.target_version, cancellation).await
            }
            Progress::Download(None) => {
                Ok(reconcile(client, &plan.target_version, true, cancellation).await)
            }
            Progress::Install(Some(job_id)) => follow_install(client, job_id, cancellation).await,
            Progress::Install(None) => Ok(Observed::Indeterminate),
            Progress::Installed(_) => Ok(Observed::Installed),
            // Still on the old version: the reboot may be pending or lost.
            Progress::Reboot(_) => Ok(Observed::Indeterminate),
        }
    }

    /// Save what was observed and report it.
    async fn settle(
        &self,
        ctx: Option<&CallerContext>,
        mut record: ChangeSetRecord,
        plan: PanosUpgradePlan,
        observed: Observed,
    ) -> Result<PanosUpgradeApply> {
        let mut audit = step_audit(ctx, "apply-result", &record, &plan);
        let stored = record.clone();
        let progress = Progress::of(stored.task_id.as_deref());
        let job_id = progress.job_id().map(str::to_owned);
        let finished = format!("{INSTALLED_MARK}{}", job_id.as_deref().unwrap_or_default());
        let (status, details) = match observed {
            Observed::Downloaded => (
                "downloaded",
                Some("applied by an earlier release; make a new plan to install"),
            ),
            Observed::Downloading => (
                "downloading",
                Some("call again with the same plan_id to keep following the job"),
            ),
            Observed::Installing => (
                "installing",
                Some("call again with the same plan_id to keep following the job"),
            ),
            Observed::Installed => {
                record.task_id = Some(finished);
                (
                    "installed",
                    Some("call again with the same plan_id to reboot the firewall"),
                )
            }
            Observed::RebootWithheld(reason) => ("installed", Some(reason)),
            Observed::Rebooting => (
                "rebooting",
                Some("the firewall is restarting; call again with the same plan_id to verify it"),
            ),
            Observed::Verifying => (
                "verifying",
                Some(
                    "the firewall runs the target, but its auto-commit job is not finished; \
                     call again with the same plan_id",
                ),
            ),
            Observed::Upgraded => {
                record.task_id = Some(finished);
                record.state = ChangeSetState::Applied;
                ("upgraded", None)
            }
            Observed::Indeterminate => (
                "indeterminate",
                Some(
                    "the state is unknown; call again with the same plan_id to re-read it. \
                     Nothing is downloaded, installed or rebooted a second time",
                ),
            ),
            Observed::Failed(reason) => {
                let step = match progress {
                    Progress::Download(_) => "download",
                    _ => "install",
                };
                let reason = format!(
                    "{step} failed: {reason}{}; do not reboot, make a new plan to retry",
                    job_id.map(|id| format!(" (job {id})")).unwrap_or_default()
                );
                return Err(self.end_plan(record, audit, reason).await?);
            }
            Observed::Ended(reason) => return Err(self.end_plan(record, audit, reason).await?),
        };
        audit.meta("status", status);
        if record.state != stored.state || record.task_id != stored.task_id {
            self.mutations
                .update_change_set(record)
                .await
                .map_err(coord_error)?;
        }
        audit.succeed();
        Ok(PanosUpgradeApply {
            plan_id: plan.plan_id,
            device: plan.device,
            target_version: plan.target_version,
            status: status.to_owned(),
            job_id,
            details: details.map(str::to_owned),
        })
    }

    /// Save a plan as failed and return the error that says why.
    async fn end_plan(
        &self,
        mut record: ChangeSetRecord,
        mut audit: AuditScope,
        reason: String,
    ) -> Result<PanosMcpError> {
        record.state = ChangeSetState::Failed;
        self.mutations
            .update_change_set(record)
            .await
            .map_err(coord_error)?;
        let error = refuse(reason);
        audit.fail(&error);
        Ok(error)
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

/// Close an upgrade plan stuck `applying` (which includes one reported
/// `indeterminate`) as `failed`, so its owner can plan the device again.
///
/// Offline only: the coordinator refuses a state file a running server holds.
/// Nothing is sent to a device, and the outcome on the device stays unknown.
/// `confirmation` must be exactly `ABANDON <plan_id>`.
pub async fn abandon_persisted_upgrade(
    state_file: &Path,
    plan_id: &str,
    device: &str,
    confirmation: &str,
) -> Result<PanosUpgradePlan> {
    let mut audit = upgrade_audit(None, "state_resolve_upgrade", "abandon", device);
    audit.meta("plan_id", plan_id.to_owned());
    let result = async {
        if confirmation != format!("ABANDON {plan_id}") {
            return Err(refuse("confirmation must be exactly 'ABANDON <plan-id>'"));
        }
        // `Retain`, as the server loads it: the default would also rewrite
        // staged config operations in the same file.
        let coordinator = ChangesetCoordinator::load_with_recovery(
            Some(state_file),
            OperationLimits {
                max_change_sets: MAX_CHANGE_SETS,
                max_state_bytes: MAX_STATE_BYTES,
                ..OperationLimits::default()
            },
            Duration::from_secs(APPROVAL_TTL_SECS),
            false,
            StagedRecovery::Retain,
        )
        .map_err(coord_error)?;
        let mut record = coordinator
            .change_set(plan_id, device)
            .await
            .map_err(coord_error)?;
        let plan = PanosUpgradePlan::from_record(&record)?;
        audit.meta("owner", plan.owner);
        audit.meta("digest", plan.plan_digest);
        audit.meta("target_version", plan.target_version);
        let step = match Progress::of(record.task_id.as_deref()) {
            Progress::Download(_) => "download",
            Progress::Install(_) => "install",
            Progress::Installed(_) => "installed",
            Progress::Reboot(_) => "reboot",
        };
        audit.meta("step", step);
        if let Some(job_id) = plan.job_id {
            audit.meta("job_id", job_id);
        }
        if record.state != ChangeSetState::Applying {
            return Err(refuse(format!(
                "the plan is {}; only an applying plan can be abandoned",
                record.state.as_str()
            )));
        }
        record.state = ChangeSetState::Failed;
        coordinator
            .update_change_set(record.clone())
            .await
            .map_err(coord_error)?;
        PanosUpgradePlan::from_record(&record)
    }
    .await;
    match &result {
        Ok(_) => audit.succeed(),
        Err(e) => audit.fail(e),
    }
    result
}

fn mark_of(verb: SoftwareVerb) -> &'static str {
    match verb {
        SoftwareVerb::Download => "",
        SoftwareVerb::Install => INSTALL_MARK,
    }
}

/// Send one software request and save its job ID, holding the device guard
/// until both are done. The outer error means nothing was sent.
async fn submit_request(
    mutations: Arc<ChangesetCoordinator>,
    client: Arc<PanosClient>,
    mut audit: AuditScope,
    mut record: ChangeSetRecord,
    verb: SoftwareVerb,
    version: String,
    guard: OwnedMutexGuard<()>,
) -> (Result<Result<String>>, OwnedMutexGuard<()>) {
    // The claim marks the download. The install needs its own mark, saved
    // first, so that a crash from here on can never ask for it again.
    if verb == SoftwareVerb::Install {
        record.task_id = Some(INSTALL_MARK.to_owned());
        if let Err(error) = mutations.update_change_set(record.clone()).await {
            let error = coord_error(error);
            audit.fail(&error);
            return (Err(error), guard);
        }
    }
    let submitted = async {
        let response = client
            .software_request(verb, &version, CancellationToken::new())
            .await?;
        let job_id = parse_job_id(&response)?;
        audit.meta("job_id", job_id.clone());
        record.task_id = Some(format!("{}{job_id}", mark_of(verb)));
        mutations
            .update_change_set(record)
            .await
            .map_err(coord_error)?;
        Ok(job_id)
    }
    .await;
    match &submitted {
        Ok(_) => audit.succeed(),
        Err(e) => audit.fail(e),
    }
    (Ok(submitted), guard)
}

/// Follow a saved install job for a bounded time.
async fn follow_install(
    client: &PanosClient,
    job_id: &str,
    cancellation: CancellationToken,
) -> Result<Observed> {
    Ok(
        match client.poll_job(job_id, JOB_WAIT, cancellation).await {
            Ok(status) if status.result.as_deref() == Some("OK") => Observed::Installed,
            Ok(status) => Observed::Failed(
                status
                    .details
                    .unwrap_or_else(|| "the install job did not succeed".to_owned()),
            ),
            Err(PanosMcpError::Timeout {
                operation: "poll_job",
            }) => Observed::Installing,
            Err(PanosMcpError::Cancelled) => return Err(PanosMcpError::Cancelled),
            Err(_) => Observed::Indeterminate,
        },
    )
}

fn reboot_window_open(approved_at_unix: u64, now: u64) -> bool {
    now.saturating_sub(approved_at_unix) < REBOOT_WINDOW_SECS
}

/// Decide whether a device already on the target is ready: its auto-commit job,
/// newer than the install, must have succeeded.
async fn verify_auto_commit(
    client: &PanosClient,
    install_job: Option<u64>,
    cancellation: CancellationToken,
) -> Result<Observed> {
    let job = client
        .operational(ALL_JOBS_COMMAND, cancellation)
        .await
        .and_then(|response| parse_auto_commit(&response, install_job));
    Ok(match job {
        Ok(Some((_, status))) if status.is_finished() && status.result.as_deref() == Some("OK") => {
            Observed::Upgraded
        }
        Ok(Some((id, status))) if status.is_finished() => Observed::Ended(format!(
            "the firewall runs the target version, but auto-commit job {id} failed: {}; check \
             the firewall",
            status.details.as_deref().unwrap_or("no details")
        )),
        Err(PanosMcpError::Cancelled) => return Err(PanosMcpError::Cancelled),
        _ => Observed::Verifying,
    })
}

/// Read what an upgrade depends on and refuse if the device cannot take one.
/// Refreshes the software list; changes nothing else.
async fn inspect(
    client: &PanosClient,
    target_version: &str,
    cancellation: CancellationToken,
) -> Result<Inspection> {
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
        .find(|entry| entry.version.as_deref() == Some(target_version))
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
    if current_version == target_version {
        return Err(refuse("the device already runs the target version"));
    }
    let (Some(current), Some(target)) = (
        PanosVersion::parse(&current_version),
        PanosVersion::parse(target_version),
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

    Ok(Inspection {
        serial,
        current_version,
        image_downloaded: image.downloaded.as_deref() == Some("yes"),
        ha,
    })
}

/// Whether the device's own list says the image is on disk.
async fn image_on_device(
    client: &PanosClient,
    version: &str,
    cancellation: CancellationToken,
) -> Result<bool> {
    let software = client.fixed_op(SOFTWARE_INFO_COMMAND, cancellation).await?;
    Ok(parse_software_entries(&software)?.iter().any(|entry| {
        entry.version.as_deref() == Some(version) && entry.downloaded.as_deref() == Some("yes")
    }))
}

/// Settle a download whose job cannot be followed, from what the device shows
/// now. `may_fail` is false straight after a lost submission, when the request
/// could still be on its way.
async fn reconcile(
    client: &PanosClient,
    version: &str,
    may_fail: bool,
    cancellation: CancellationToken,
) -> Observed {
    // Jobs are read first: a job that finishes between the reads then shows
    // its image, rather than looking like a download that never happened.
    let idle = match client
        .operational(ALL_JOBS_COMMAND, cancellation.clone())
        .await
    {
        Ok(jobs) => parse_unfinished_jobs(&jobs).is_ok_and(|unfinished| unfinished.is_empty()),
        Err(_) => false,
    };
    match image_on_device(client, version, cancellation).await {
        Ok(true) => Observed::Downloaded,
        Ok(false) if may_fail && idle => {
            Observed::Failed("the image is not on the device and no job is running".to_owned())
        }
        _ => Observed::Indeterminate,
    }
}

/// Follow a saved download job for a bounded time.
async fn follow_download(
    client: &PanosClient,
    job_id: &str,
    version: &str,
    cancellation: CancellationToken,
) -> Result<Observed> {
    let polled = client
        .poll_job(job_id, JOB_WAIT, cancellation.clone())
        .await;
    Ok(match polled {
        Ok(status) if status.result.as_deref() == Some("OK") => {
            match image_on_device(client, version, cancellation).await {
                Ok(true) => Observed::Downloaded,
                Ok(false) => Observed::Failed(
                    "the job finished but the image is not on the device".to_owned(),
                ),
                Err(_) => Observed::Indeterminate,
            }
        }
        Ok(status) => Observed::Failed(
            status
                .details
                .unwrap_or_else(|| "the download job did not succeed".to_owned()),
        ),
        Err(PanosMcpError::Timeout {
            operation: "poll_job",
        }) => Observed::Downloading,
        Err(PanosMcpError::Cancelled) => return Err(PanosMcpError::Cancelled),
        // PAN-OS answered but not about this job, which it may have purged.
        Err(PanosMcpError::Api { .. }) => reconcile(client, version, true, cancellation).await,
        Err(_) => Observed::Indeterminate,
    })
}

fn approver_of(record: &ChangeSetRecord) -> String {
    record
        .approval
        .as_ref()
        .and_then(|approval| {
            approval
                .approver
                .clone()
                .or_else(|| approval.waived.as_ref().map(|waiver| waiver.reason.clone()))
        })
        .unwrap_or_default()
}

/// One audit event for one step of an apply.
fn step_audit(
    ctx: Option<&CallerContext>,
    step: &'static str,
    record: &ChangeSetRecord,
    plan: &PanosUpgradePlan,
) -> AuditScope {
    let mut audit = upgrade_audit(ctx, APPLY_TOOL, step, &record.device);
    audit.meta("plan_id", record.id.clone());
    audit.meta("digest", record.digest.clone());
    audit.meta("target_version", plan.target_version.clone());
    audit.meta("approver", approver_of(record));
    if let Some(job_id) = Progress::of(record.task_id.as_deref()).job_id() {
        audit.meta("job_id", job_id.to_owned());
    }
    audit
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reboot_needs_an_approval_less_than_four_hours_old() {
        assert!(reboot_window_open(1_000, 1_000));
        assert!(reboot_window_open(1_000, 1_000 + 4 * 3600 - 1));
        assert!(!reboot_window_open(1_000, 1_000 + 4 * 3600));
    }
}
