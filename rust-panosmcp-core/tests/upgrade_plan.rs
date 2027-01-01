//! Upgrade planning, approval and apply against a mock PAN-OS device.

use axum::{
    Router,
    extract::{Form, State},
    http::StatusCode,
    routing::post,
};
use rcgen::generate_simple_self_signed;
use rust_panosmcp_auth::{ActorType, CallerContext, ScopeSet};
use rust_panosmcp_core::{
    PanosMcpError,
    inventory::{Environment, Inventory},
    mutation::{ApplyChangeSetInput, ApproveChangeSetInput, ChangeSetStatusInput},
    tools::PanosService,
    upgrade::{
        ApplyPanosUpgradeInput, ApprovePanosUpgradeInput, GetPanosUpgradePlanInput,
        PanosUpgradeApply, PanosUpgradePlan, PlanPanosUpgradeInput, PlanPanosUpgradeOutput,
        abandon_persisted_upgrade,
    },
};
use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const CHECK: &str = "<request><system><software><check></check></software></system></request>";
const DOWNLOAD: &str = "<request><system><software><download><version>11.1.4</version></download></software></system></request>";
const INSTALL: &str = "<request><system><software><install><version>11.1.4</version></install></software></system></request>";
const RESTART: &str = "<request><restart><system></system></restart></request>";

struct TestEnvironment;

impl Environment for TestEnvironment {
    fn variable(&self, name: &str) -> Option<String> {
        (name == "PANOS_UPGRADE_TEST_KEY").then(|| "test-api-key".to_owned())
    }
}

/// What the mock device reports; `commands` records what it was asked.
struct Device {
    ha: &'static str,
    pending: &'static str,
    jobs: &'static str,
    serial: &'static str,
    commands: Mutex<Vec<String>>,
    download: Mutex<Download>,
}

/// How the mock answers the download request and its job.
#[derive(Clone, Copy)]
struct Download {
    /// `ok`, `refused` (API error), `lost` (HTTP 500) or `slow`.
    submit: &'static str,
    /// `ok`, `running`, `failed`, `purged` or `lost`.
    job: &'static str,
    on_disk: bool,
    replaced: bool,
    /// Same values as `submit` and `job`, for the install.
    install: &'static str,
    install_job: &'static str,
    /// The device runs the target, as after a reboot.
    rebooted: bool,
    /// Same values as `submit`, for the reboot.
    restart: &'static str,
    /// Nothing is answered, as while restarting.
    down: bool,
    /// The auto-commit job of a rebooted device: `ok`, `running`, `failed` or
    /// `none` when only the previous boot's is listed.
    auto_commit: &'static str,
}

impl Default for Device {
    fn default() -> Self {
        Self {
            ha: "<enabled>no</enabled>",
            pending: "no",
            jobs: "<job><id>7</id><type>Downld</type><status>FIN</status><result>OK</result></job>",
            serial: "000000000001",
            commands: Mutex::default(),
            download: Mutex::new(Download {
                submit: "ok",
                job: "ok",
                on_disk: false,
                replaced: false,
                install: "ok",
                install_job: "ok",
                rebooted: false,
                restart: "ok",
                down: false,
                auto_commit: "ok",
            }),
        }
    }
}

async fn api(
    State(device): State<Arc<Device>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> (StatusCode, String) {
    let command = form.get("cmd").cloned().unwrap_or_default();
    device
        .commands
        .lock()
        .expect("commands")
        .push(command.clone());
    let download = *device.download.lock().expect("download");
    let lost = (StatusCode::INTERNAL_SERVER_ERROR, String::new());
    let refused = (
        StatusCode::OK,
        r#"<response status="error"><msg><line>refused</line></msg></response>"#.to_owned(),
    );
    if download.down {
        return lost;
    }
    if command == DOWNLOAD || command == INSTALL || command == RESTART {
        let submit = match command.as_str() {
            DOWNLOAD => download.submit,
            INSTALL => download.install,
            _ => download.restart,
        };
        match submit {
            "refused" => return refused,
            "lost" => return lost,
            "slow" => tokio::time::sleep(Duration::from_millis(500)).await,
            _ => {}
        }
    }
    let job = match command.as_str() {
        "<show><jobs><id>12</id></jobs></show>" => Some(("12", download.job)),
        "<show><jobs><id>13</id></jobs></show>" => Some(("13", download.install_job)),
        _ => None,
    };
    if let Some((_, answer)) = job {
        match answer {
            "purged" => return refused,
            "lost" => return lost,
            _ => {}
        }
    }
    let result = match command.as_str() {
        CHECK => "<sw-updates><versions><entry><version>11.1.4</version><downloaded>no</downloaded><current>no</current></entry><entry><version>11.0.6</version><downloaded>no</downloaded><current>no</current></entry><entry><version>11.1.3-xfr</version><downloaded>no</downloaded><current>no</current></entry><entry><version>11.1.2</version><downloaded>yes</downloaded><current>yes</current></entry></versions></sw-updates>".to_owned(),
        DOWNLOAD => "<job>12</job>".to_owned(),
        INSTALL => "<job>13</job>".to_owned(),
        RESTART => "<msg>restarting</msg>".to_owned(),
        "<request><system><software><info></info></software></system></request>" => format!(
            "<sw-updates><versions><entry><version>11.1.4</version><downloaded>{}</downloaded></entry></versions></sw-updates>",
            if download.on_disk { "yes" } else { "no" }
        ),
        _ if job.is_some() => {
            let (id, answer) = job.expect("job");
            let state = match answer {
                "running" => "<status>ACT</status>",
                "failed" => "<status>FIN</status><result>FAIL</result><details><line>no space</line></details>",
                _ => "<status>FIN</status><result>OK</result>",
            };
            format!("<job><id>{id}</id>{state}</job>")
        }
        "<show><system><info></info></system></show>" => format!(
            "<system><hostname>fw</hostname><serial>{}</serial><sw-version>{}</sw-version></system>",
            if download.replaced { "999999999999" } else { device.serial },
            if download.rebooted { "11.1.4" } else { "11.1.2" }
        ),
        "<show><jobs><all></all></jobs></show>" => {
            // The previous boot's auto-commit stays listed.
            let old = "<job><id>2</id><type>AutoCom</type><status>FIN</status><result>OK</result></job>";
            let new = match download.auto_commit {
                "ok" => "<status>FIN</status><result>OK</result>",
                "running" => "<status>ACT</status>",
                "failed" => "<status>FIN</status><result>FAIL</result><details><line>bad config</line></details>",
                _ => "",
            };
            let new = if download.rebooted && !new.is_empty() {
                format!("<job><id>14</id><type>AutoCom</type>{new}</job>")
            } else {
                String::new()
            };
            format!("{old}{}{new}", device.jobs)
        }
        "<show><system><disk-space></disk-space></system></show>" => {
            "<![CDATA[Filesystem Size Used Avail Use% Mounted on\n/dev/sda8 16G 2.1G 13G 15% /opt/panrepo\n]]>".to_owned()
        }
        "<check><pending-changes></pending-changes></check>" => device.pending.to_owned(),
        other if other.contains("<high-availability>") => device.ha.to_owned(),
        other => panic!("unexpected command {other}"),
    };
    (
        StatusCode::OK,
        format!(r#"<response status="success"><result>{result}</result></response>"#),
    )
}

struct Fixture {
    directory: tempfile::TempDir,
    device: Arc<Device>,
    service: PanosService,
}

async fn fixture(device: Device, lab_mode: bool) -> Fixture {
    let directory = tempfile::tempdir().expect("tempdir");
    let issued = generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let cert_path = directory.path().join("ca.pem");
    fs::write(&cert_path, issued.cert.pem()).expect("certificate file");
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        issued.cert.pem().into_bytes(),
        issued.signing_key.serialize_pem().into_bytes(),
    )
    .await
    .expect("server TLS");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let address = listener.local_addr().expect("address");
    let device = Arc::new(device);
    let app = Router::new()
        .route("/api/", post(api))
        .with_state(device.clone());
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(listener, tls)
            .expect("TLS server")
            .serve(app.into_make_service())
            .await
            .expect("mock server");
    });

    let inventory_path = directory.path().join("devices.json");
    fs::write(
        &inventory_path,
        format!(
            r#"{{"version":1,"devices":[{{"name":"test-fw","endpoint":"https://localhost:{}","api_key":{{"type":"env","name":"PANOS_UPGRADE_TEST_KEY"}},"tls":{{"type":"custom_ca","path":"{}"}}}}]}}"#,
            address.port(),
            cert_path.display()
        ),
    )
    .expect("inventory");
    let service = service(directory.path(), lab_mode);
    Fixture {
        directory,
        device,
        service,
    }
}

fn service(directory: &std::path::Path, lab_mode: bool) -> PanosService {
    let inventory =
        Inventory::load_with_environment(directory.join("devices.json"), &TestEnvironment)
            .expect("load inventory");
    PanosService::new_with_options(
        inventory,
        Some(&directory.join("mutation-state.json")),
        lab_mode,
        None,
        false,
        false,
        None,
    )
    .expect("service")
}

impl Fixture {
    async fn plan(&self, target: &str) -> Result<PlanPanosUpgradeOutput, PanosMcpError> {
        self.service
            .plan_panos_upgrade(
                PlanPanosUpgradeInput {
                    device: "test-fw".to_owned(),
                    target_version: target.to_owned(),
                },
                None,
                "planner",
                CancellationToken::new(),
            )
            .await
    }
}

async fn plan(
    device: Device,
    target: &str,
) -> (Result<PlanPanosUpgradeOutput, PanosMcpError>, Arc<Device>) {
    let fixture = fixture(device, false).await;
    let result = fixture.plan(target).await;
    (result, fixture.device.clone())
}

fn approval(plan: &PlanPanosUpgradeOutput) -> ApprovePanosUpgradeInput {
    ApprovePanosUpgradeInput {
        device: plan.device.clone(),
        plan_id: plan.plan_id.clone(),
        expected_digest: plan.plan_digest.clone(),
    }
}

fn caller(name: &str, actor_type: ActorType) -> CallerContext {
    CallerContext {
        token_name: name.to_owned(),
        devices: ScopeSet::Wildcard,
        tools: ScopeSet::Wildcard,
        grant: None,
        provider: None,
        provider_tier: None,
        on_behalf_of: None,
        actor_type,
        oidc_subject: None,
        verified_approver: None,
        client_name: None,
        model_id: None,
        session_id: None,
        request_id: uuid::Uuid::new_v4(),
        verified_proposer: None,
        oauth: None,
        token_created_at: None,
        token_expires_at: None,
    }
}

async fn stored(fixture: &Fixture, plan: &PlanPanosUpgradeOutput) -> PanosUpgradePlan {
    fixture
        .service
        .get_panos_upgrade_plan(
            GetPanosUpgradePlanInput {
                device: plan.device.clone(),
                plan_id: plan.plan_id.clone(),
            },
            None,
        )
        .await
        .expect("stored plan")
}

#[tokio::test]
async fn a_second_human_principal_approves_the_exact_digest() {
    let fixture = fixture(Device::default(), false).await;
    let planned = fixture.plan("11.1.4").await.expect("plan");
    assert_eq!(planned.state, "planned");

    // Missing approval is visible as such, and stays that way through every
    // refused attempt.
    let human = caller("reviewer", ActorType::Human);
    let agent = caller("reviewer", ActorType::Agent);
    let planner = caller("planner", ActorType::Human);
    let mut stale = approval(&planned);
    stale.expected_digest = format!("sha256:{}", "0".repeat(64));
    for (input, ctx, name, expected) in [
        (approval(&planned), &planner, "planner", "own"),
        (approval(&planned), &agent, "reviewer", "human"),
        (stale, &human, "reviewer", "digest"),
    ] {
        let error = fixture
            .service
            .approve_panos_upgrade(input, Some(ctx), name)
            .await
            .expect_err(expected)
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
    let pending = stored(&fixture, &planned).await;
    assert_eq!(pending.state, "planned");
    assert_eq!(pending.approver, None);
    assert_eq!(pending.target_version, "11.1.4");
    assert_eq!(pending.serial, "000000000001");

    let approved = fixture
        .service
        .approve_panos_upgrade(approval(&planned), Some(&human), "reviewer")
        .await
        .expect("approval");
    assert_eq!(approved.state, "approved");
    assert_eq!(approved.approver.as_deref(), Some("reviewer"));
    assert_eq!(approved.approval_waiver, None);
    assert_eq!(stored(&fixture, &planned).await, approved);
}

#[tokio::test]
async fn lab_mode_records_a_waiver_instead_of_an_approver() {
    let fixture = fixture(Device::default(), true).await;
    let planned = fixture.plan("11.1.4").await.expect("plan");
    assert_eq!(planned.state, "approved");
    assert_eq!(planned.approval_waiver.as_deref(), Some("lab-mode"));
    let record = stored(&fixture, &planned).await;
    assert_eq!(record.approver, None);
    assert_eq!(record.approval_waiver.as_deref(), Some("lab-mode"));
}

#[tokio::test]
async fn config_change_set_tools_refuse_an_upgrade_plan() {
    let fixture = fixture(Device::default(), false).await;
    let planned = fixture.plan("11.1.4").await.expect("plan");
    let human = caller("reviewer", ActorType::Human);
    let approve = fixture
        .service
        .approve_change_set(
            ApproveChangeSetInput {
                device: "test-fw".to_owned(),
                change_set_id: planned.plan_id.clone(),
                expected_digest: planned.plan_digest.clone(),
            },
            Some(&human),
            "reviewer",
        )
        .await
        .expect_err("approve")
        .to_string();
    let status = fixture
        .service
        .change_set_status(
            ChangeSetStatusInput {
                device: "test-fw".to_owned(),
                change_set_id: planned.plan_id.clone(),
            },
            None,
        )
        .await
        .expect_err("status")
        .to_string();
    let apply = fixture
        .service
        .apply_change_set(
            ApplyChangeSetInput {
                device: "test-fw".to_owned(),
                change_set_id: planned.plan_id.clone(),
                expected_digest: planned.plan_digest.clone(),
                expected_candidate_fingerprint: planned.plan_digest.clone(),
            },
            None,
            "planner",
            None,
            CancellationToken::new(),
        )
        .await
        .expect_err("apply")
        .to_string();
    for error in [approve, status, apply] {
        assert!(error.contains("upgrade"), "{error}");
    }
    assert_eq!(stored(&fixture, &planned).await.state, "planned");
}

#[tokio::test]
async fn plan_reports_state_and_only_refreshes_the_software_list() {
    let (result, device) = plan(Device::default(), "11.1.4").await;
    let plan = result.expect("plan");
    assert_eq!(plan.current_version, "11.1.2");
    assert_eq!(plan.target_version, "11.1.4");
    assert!(!plan.image_downloaded);
    assert_eq!(plan.filesystems[0].available, "13G");
    assert_eq!(plan.ha.enabled.as_deref(), Some("no"));
    assert!(!plan.pending_changes);
    assert!(plan.running_jobs.is_empty());
    assert!(plan.plan_digest.starts_with("sha256:"));
    assert!(plan.backup_warning.contains("export"));

    // The software check is the only `<request>`: nothing downloads,
    // installs or reboots.
    let commands = device.commands.lock().expect("commands");
    assert_eq!(
        commands
            .iter()
            .filter(|command| command.starts_with("<request>"))
            .collect::<Vec<_>>(),
        [CHECK]
    );
}

#[tokio::test]
async fn digest_is_stable_and_bound_to_the_device_and_target() {
    let digest = |device, target: &'static str| async move {
        plan(device, target).await.0.expect("plan").plan_digest
    };
    let first = digest(Device::default(), "11.1.4").await;
    assert_eq!(first, digest(Device::default(), "11.1.4").await);
    let replaced = Device {
        serial: "000000000002",
        ..Device::default()
    };
    assert_ne!(first, digest(replaced, "11.1.4").await);
}

#[tokio::test]
async fn plan_is_refused() {
    let running = "<job><id>9</id><type>Commit</type><status>ACT</status></job>";
    for (device, target, expected) in [
        (
            Device::default(),
            "12.0.0",
            "not in the device's software list",
        ),
        (Device::default(), "11.1.2", "already runs"),
        (Device::default(), "11.0.6", "downgrades are not supported"),
        (Device::default(), "11.1.3-xfr", "cannot compare"),
        (
            Device {
                ha: "<enabled>yes</enabled>",
                ..Device::default()
            },
            "11.1.4",
            "HA",
        ),
        // An answer that does not say HA is off is not taken as off.
        (
            Device {
                ha: "",
                ..Device::default()
            },
            "11.1.4",
            "HA",
        ),
        (
            Device {
                pending: "yes",
                ..Device::default()
            },
            "11.1.4",
            "uncommitted",
        ),
        (
            Device {
                jobs: running,
                ..Device::default()
            },
            "11.1.4",
            "job 9 (Commit)",
        ),
    ] {
        let (result, _) = plan(device, target).await;
        let error = result.expect_err(expected).to_string();
        assert!(error.contains(expected), "{error}");
    }
}

/// A lab-mode fixture, whose plan is approved on creation.
async fn approved() -> (Fixture, PlanPanosUpgradeOutput) {
    let fixture = fixture(Device::default(), true).await;
    let planned = fixture.plan("11.1.4").await.expect("plan");
    (fixture, planned)
}

fn download_input(plan: &PlanPanosUpgradeOutput) -> ApplyPanosUpgradeInput {
    ApplyPanosUpgradeInput {
        device: plan.device.clone(),
        plan_id: plan.plan_id.clone(),
        expected_digest: plan.plan_digest.clone(),
    }
}

impl Fixture {
    fn mock(&self, change: impl FnOnce(&mut Download)) {
        change(&mut self.device.download.lock().expect("download"));
    }

    fn sent(&self, command: &str) -> usize {
        let commands = self.device.commands.lock().expect("commands");
        commands.iter().filter(|sent| *sent == command).count()
    }

    async fn download(
        &self,
        plan: &PlanPanosUpgradeOutput,
    ) -> Result<PanosUpgradeApply, PanosMcpError> {
        self.service
            .apply_panos_upgrade(
                download_input(plan),
                None,
                "planner",
                CancellationToken::new(),
            )
            .await
    }

    /// Stop the server and start it again on the same state file.
    fn restart(self) -> Self {
        let Self {
            directory,
            device,
            service: old,
        } = self;
        drop(old);
        let service = service(directory.path(), true);
        Self {
            directory,
            device,
            service,
        }
    }
}

#[tokio::test]
async fn an_approved_plan_downloads_and_installs_once() {
    let (fixture, planned) = approved().await;
    // The image appears when the job is done.
    fixture.mock(|mock| mock.on_disk = true);
    // The recheck reads the refreshed list, which still says "no".
    let done = fixture.download(&planned).await.expect("download");
    assert_eq!(done.status, "installed");
    assert_eq!(done.job_id.as_deref(), Some("13"));
    assert_eq!(fixture.sent(RESTART), 0);
    let plan = stored(&fixture, &planned).await;
    assert_eq!(plan.state, "applying");
    assert_eq!(plan.job_id.as_deref(), Some("13"));
    // No second plan while the reboot is pending.
    let blocked = fixture.plan("11.1.4").await.expect_err("blocked");
    assert!(blocked.to_string().contains("pending"), "{blocked}");

    let fixture = fixture.restart();
    fixture.mock(|mock| mock.rebooted = true);
    for _ in 0..2 {
        let upgraded = fixture.download(&planned).await.expect("upgraded");
        assert_eq!(upgraded.status, "upgraded");
        assert_eq!(upgraded.job_id.as_deref(), Some("13"));
    }
    assert_eq!(stored(&fixture, &planned).await.state, "applied");
    assert_eq!(fixture.sent(DOWNLOAD), 1);
    assert_eq!(fixture.sent(INSTALL), 1);
    // The operator rebooted it, so the server never did.
    assert_eq!(fixture.sent(RESTART), 0);
}

#[tokio::test]
async fn download_needs_the_owners_approved_and_current_plan() {
    let fixture = fixture(Device::default(), false).await;
    let planned = fixture.plan("11.1.4").await.expect("plan");
    let unapproved = fixture.download(&planned).await.expect_err("unapproved");
    assert!(unapproved.to_string().contains("approved"), "{unapproved}");

    let human = caller("reviewer", ActorType::Human);
    fixture
        .service
        .approve_panos_upgrade(approval(&planned), Some(&human), "reviewer")
        .await
        .expect("approval");
    let mut stale = download_input(&planned);
    stale.expected_digest = format!("sha256:{}", "0".repeat(64));
    for (input, owner, expected) in [
        (download_input(&planned), "reviewer", "made the plan"),
        (stale, "planner", "digest"),
    ] {
        let error = fixture
            .service
            .apply_panos_upgrade(input, None, owner, CancellationToken::new())
            .await
            .expect_err(expected)
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
    fixture.mock(|mock| mock.replaced = true);
    let moved = fixture.download(&planned).await.expect_err("moved");
    assert!(moved.to_string().contains("no longer matches"), "{moved}");
    // A refused recheck spends nothing.
    assert_eq!(stored(&fixture, &planned).await.state, "approved");
    assert_eq!(fixture.sent(DOWNLOAD), 0);
}

#[tokio::test]
async fn a_failed_download_ends_the_plan() {
    for (submit, job, expected) in [("ok", "failed", "no space"), ("refused", "ok", "refused")] {
        let (fixture, planned) = approved().await;
        fixture.mock(|mock| (mock.submit, mock.job) = (submit, job));
        let error = fixture.download(&planned).await.expect_err(expected);
        assert!(error.to_string().contains(expected), "{error}");
        assert_eq!(stored(&fixture, &planned).await.state, "failed");
        let retry = fixture.download(&planned).await.expect_err("retry");
        assert!(retry.to_string().contains("failed"), "{retry}");
        assert_eq!(fixture.sent(DOWNLOAD), 1);
    }
}

#[tokio::test]
async fn a_dropped_request_and_a_restart_resume_by_job_id() {
    let (fixture, planned) = approved().await;
    fixture.mock(|mock| (mock.submit, mock.job) = ("slow", "running"));
    // The client goes away while PAN-OS is still answering the submission.
    tokio::time::timeout(Duration::from_millis(250), fixture.download(&planned))
        .await
        .expect_err("dropped");
    assert_eq!(fixture.sent(DOWNLOAD), 1);
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert_eq!(
        stored(&fixture, &planned).await.job_id.as_deref(),
        Some("12")
    );

    let fixture = fixture.restart();
    assert_eq!(stored(&fixture, &planned).await.state, "applying");
    fixture.mock(|mock| (mock.job, mock.on_disk) = ("ok", true));
    let done = fixture.download(&planned).await.expect("resume");
    assert_eq!(done.status, "installed");
    assert_eq!(fixture.sent(DOWNLOAD), 1);
    assert_eq!(fixture.sent(INSTALL), 1);
}

#[tokio::test]
async fn cancelling_while_following_keeps_the_job() {
    let (fixture, planned) = approved().await;
    fixture.mock(|mock| mock.job = "running");
    let cancellation = CancellationToken::new();
    let call = fixture.service.apply_panos_upgrade(
        download_input(&planned),
        None,
        "planner",
        cancellation.clone(),
    );
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancellation.cancel();
    };
    let (result, ()) = tokio::join!(call, cancel);
    assert!(
        matches!(result, Err(PanosMcpError::Cancelled)),
        "{result:?}"
    );

    // A job that cannot be read is unknown, not failed.
    fixture.mock(|mock| mock.job = "lost");
    let unknown = fixture.download(&planned).await.expect("unknown");
    assert_eq!(unknown.status, "indeterminate");
    assert_eq!(unknown.job_id.as_deref(), Some("12"));

    // A purged job is settled from what is on disk.
    fixture.mock(|mock| (mock.job, mock.on_disk) = ("purged", true));
    let done = fixture.download(&planned).await.expect("settled");
    assert_eq!(done.status, "installed");
    assert_eq!(fixture.sent(DOWNLOAD), 1);
}

#[tokio::test]
async fn a_lost_submission_is_indeterminate_and_never_resent() {
    for arrived in [true, false] {
        let (fixture, planned) = approved().await;
        fixture.mock(|mock| mock.submit = "lost");
        let unknown = fixture.download(&planned).await.expect("unknown");
        assert_eq!(unknown.status, "indeterminate");
        assert_eq!(unknown.job_id, None);
        assert_eq!(stored(&fixture, &planned).await.state, "applying");

        let fixture = fixture.restart();
        fixture.mock(|mock| mock.on_disk = arrived);
        let retry = fixture.download(&planned).await;
        if arrived {
            assert_eq!(retry.expect("arrived").status, "installed");
        } else {
            let error = retry.expect_err("never arrived").to_string();
            assert!(error.contains("not on the device"), "{error}");
        }
        assert_eq!(fixture.sent(DOWNLOAD), 1);
    }
}

/// A lab-mode fixture whose download succeeds, so apply reaches the install.
async fn installable() -> (Fixture, PlanPanosUpgradeOutput) {
    let (fixture, planned) = approved().await;
    fixture.mock(|mock| mock.on_disk = true);
    (fixture, planned)
}

#[tokio::test]
async fn a_failed_install_ends_the_plan() {
    for (submit, job, expected) in [("ok", "failed", "no space"), ("refused", "ok", "refused")] {
        let (fixture, planned) = installable().await;
        fixture.mock(|mock| (mock.install, mock.install_job) = (submit, job));
        let error = fixture.download(&planned).await.expect_err(expected);
        let error = error.to_string();
        assert!(error.contains("install failed"), "{error}");
        assert!(error.contains(expected), "{error}");
        assert_eq!(stored(&fixture, &planned).await.state, "failed");
        fixture.download(&planned).await.expect_err("retry");
        assert_eq!(fixture.sent(INSTALL), 1);
    }
}

#[tokio::test]
async fn a_disconnect_and_restart_during_install_resume_by_job_id() {
    let (fixture, planned) = installable().await;
    fixture.mock(|mock| (mock.install, mock.install_job) = ("slow", "running"));
    tokio::time::timeout(Duration::from_millis(250), fixture.download(&planned))
        .await
        .expect_err("dropped");
    assert_eq!(fixture.sent(INSTALL), 1);
    tokio::time::sleep(Duration::from_millis(750)).await;

    let fixture = fixture.restart();
    let saved = stored(&fixture, &planned).await;
    assert_eq!(saved.state, "applying");
    assert_eq!(saved.job_id.as_deref(), Some("13"));
    // A job that cannot be read, purged or not, is unknown, not failed.
    for answer in ["lost", "purged"] {
        fixture.mock(|mock| mock.install_job = answer);
        let unknown = fixture.download(&planned).await.expect("unknown");
        assert_eq!(unknown.status, "indeterminate");
    }
    fixture.mock(|mock| mock.install_job = "ok");
    let done = fixture.download(&planned).await.expect("resume");
    assert_eq!(done.status, "installed");
    // Once seen to finish, a purged job changes nothing: the next call reboots.
    fixture.mock(|mock| mock.install_job = "purged");
    let again = fixture.download(&planned).await.expect("again");
    assert_eq!(again.status, "rebooting");
    assert_eq!(fixture.sent(DOWNLOAD), 1);
    assert_eq!(fixture.sent(INSTALL), 1);
}

#[tokio::test]
async fn a_lost_install_submission_is_indeterminate_and_never_resent() {
    let (fixture, planned) = installable().await;
    fixture.mock(|mock| mock.install = "lost");
    let unknown = fixture.download(&planned).await.expect("unknown");
    assert_eq!(unknown.status, "indeterminate");
    assert_eq!(unknown.job_id, None);

    let fixture = fixture.restart();
    let retry = fixture.download(&planned).await.expect("retry");
    assert_eq!(retry.status, "indeterminate");
    assert_eq!(stored(&fixture, &planned).await.state, "applying");

    // Only the running version settles it.
    fixture.mock(|mock| mock.rebooted = true);
    let upgraded = fixture.download(&planned).await.expect("upgraded");
    assert_eq!(upgraded.status, "upgraded");
    assert_eq!(fixture.sent(INSTALL), 1);
}

#[tokio::test]
async fn nothing_is_installed_on_a_device_that_changed_during_the_download() {
    let (fixture, planned) = approved().await;
    fixture.mock(|mock| mock.job = "running");
    let cancellation = CancellationToken::new();
    let call = fixture.service.apply_panos_upgrade(
        download_input(&planned),
        None,
        "planner",
        cancellation.clone(),
    );
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancellation.cancel();
    };
    tokio::join!(call, cancel).0.expect_err("cancelled");

    fixture.mock(|mock| (mock.job, mock.on_disk, mock.replaced) = ("ok", true, true));
    let error = fixture.download(&planned).await.expect_err("replaced");
    assert!(error.to_string().contains("not the one"), "{error}");
    assert_eq!(fixture.sent(INSTALL), 0);
}

#[tokio::test]
async fn an_operator_can_abandon_a_stuck_plan_offline_without_contacting_the_device() {
    let (fixture, planned) = approved().await;
    fixture.mock(|mock| mock.submit = "lost");
    let unknown = fixture.download(&planned).await.expect("unknown");
    assert_eq!(unknown.status, "indeterminate");

    let Fixture {
        directory,
        device,
        service: running,
    } = fixture;
    let state = directory.path().join("mutation-state.json");
    let confirmation = format!("ABANDON {}", planned.plan_id);
    let abandon = async |confirmation: &str| {
        abandon_persisted_upgrade(&state, &planned.plan_id, "test-fw", confirmation).await
    };

    let held = abandon(&confirmation).await.expect_err("server running");
    assert!(held.to_string().contains("holds"), "{held}");
    drop(running);
    let wrong = abandon("ABANDON").await.expect_err("confirmation");
    assert!(wrong.to_string().contains("confirmation"), "{wrong}");

    let sent = device.commands.lock().expect("commands").len();
    assert_eq!(
        abandon(&confirmation).await.expect("abandon").state,
        "failed"
    );
    let again = abandon(&confirmation).await.expect_err("terminal");
    assert!(again.to_string().contains("only an applying"), "{again}");
    assert_eq!(device.commands.lock().expect("commands").len(), sent);

    let service = service(directory.path(), true);
    let fixture = Fixture {
        directory,
        device,
        service,
    };
    let retry = fixture.download(&planned).await.expect_err("spent");
    assert!(retry.to_string().contains("failed"), "{retry}");
    assert_eq!(fixture.sent(DOWNLOAD), 1);
    // The block is gone: the same principal can plan the device again.
    fixture.plan("11.1.4").await.expect("new plan");
}

/// A lab-mode fixture whose install has been seen to finish.
async fn installed() -> (Fixture, PlanPanosUpgradeOutput) {
    let (fixture, planned) = installable().await;
    let done = fixture.download(&planned).await.expect("install");
    assert_eq!(done.status, "installed");
    assert_eq!(fixture.sent(RESTART), 0);
    (fixture, planned)
}

impl Fixture {
    async fn status(&self, plan: &PlanPanosUpgradeOutput) -> String {
        self.download(plan).await.expect("apply").status
    }
}

#[tokio::test]
async fn the_next_call_reboots_once_and_success_waits_for_auto_commit() {
    let (fixture, planned) = installed().await;
    assert_eq!(fixture.status(&planned).await, "rebooting");
    // Accepted but not yet gone down: unknown, and not sent again.
    assert_eq!(fixture.status(&planned).await, "indeterminate");
    fixture.mock(|mock| mock.down = true);
    assert_eq!(fixture.status(&planned).await, "rebooting");

    // The server restarts while the firewall does.
    let fixture = fixture.restart();
    assert_eq!(fixture.status(&planned).await, "rebooting");
    fixture.mock(|mock| (mock.down, mock.rebooted, mock.auto_commit) = (false, true, "none"));
    assert_eq!(fixture.status(&planned).await, "verifying");
    fixture.mock(|mock| mock.auto_commit = "running");
    assert_eq!(fixture.status(&planned).await, "verifying");
    assert_eq!(stored(&fixture, &planned).await.state, "applying");
    fixture.mock(|mock| mock.auto_commit = "ok");
    let done = fixture.download(&planned).await.expect("upgraded");
    assert_eq!(done.status, "upgraded");
    assert_eq!(done.job_id.as_deref(), Some("13"));
    assert_eq!(stored(&fixture, &planned).await.state, "applied");
    assert_eq!(fixture.sent(RESTART), 1);
    assert_eq!(fixture.sent(INSTALL), 1);
}

#[tokio::test]
async fn a_disconnect_during_the_reboot_request_does_not_reboot_twice() {
    let (fixture, planned) = installed().await;
    fixture.mock(|mock| mock.restart = "slow");
    tokio::time::timeout(Duration::from_millis(250), fixture.download(&planned))
        .await
        .expect_err("dropped");
    tokio::time::sleep(Duration::from_millis(750)).await;
    let fixture = fixture.restart();
    assert_eq!(fixture.status(&planned).await, "indeterminate");
    assert_eq!(fixture.sent(RESTART), 1);
}

#[tokio::test]
async fn an_unanswered_reboot_is_indeterminate_and_never_resent() {
    let (fixture, planned) = installed().await;
    fixture.mock(|mock| mock.restart = "lost");
    assert_eq!(fixture.status(&planned).await, "indeterminate");
    let fixture = fixture.restart();
    assert_eq!(fixture.status(&planned).await, "indeterminate");
    assert_eq!(fixture.sent(RESTART), 1);
}

#[tokio::test]
async fn a_refused_reboot_or_failed_auto_commit_ends_the_plan() {
    for (restart, auto_commit, expected) in [
        ("refused", "ok", "refused the reboot"),
        ("ok", "failed", "bad config"),
    ] {
        let (fixture, planned) = installed().await;
        fixture.mock(|mock| mock.restart = restart);
        if restart == "ok" {
            assert_eq!(fixture.status(&planned).await, "rebooting");
            fixture.mock(|mock| (mock.rebooted, mock.auto_commit) = (true, auto_commit));
        }
        let error = fixture.download(&planned).await.expect_err(expected);
        assert!(error.to_string().contains(expected), "{error}");
        assert_eq!(stored(&fixture, &planned).await.state, "failed");
        fixture.download(&planned).await.expect_err("spent");
        assert_eq!(fixture.sent(RESTART), 1);
    }
}

#[tokio::test]
async fn nothing_reboots_after_an_unknown_install_or_a_refused_recheck() {
    let (fixture, planned) = installable().await;
    fixture.mock(|mock| mock.install_job = "lost");
    assert_eq!(fixture.status(&planned).await, "indeterminate");
    assert_eq!(fixture.status(&planned).await, "indeterminate");
    // Seen to finish only now: this call records it, the next may reboot.
    fixture.mock(|mock| mock.install_job = "ok");
    assert_eq!(fixture.status(&planned).await, "installed");
    assert_eq!(fixture.sent(RESTART), 0);

    fixture.mock(|mock| mock.replaced = true);
    fixture.download(&planned).await.expect_err("replaced");
    assert_eq!(fixture.sent(RESTART), 0);
}

#[tokio::test]
async fn a_lab_waiver_does_not_reboot_once_lab_mode_is_off() {
    let (fixture, planned) = installed().await;
    let Fixture {
        directory,
        device,
        service: old,
    } = fixture;
    drop(old);
    let service = service(directory.path(), false);
    let fixture = Fixture {
        directory,
        device,
        service,
    };
    let held = fixture.download(&planned).await.expect("held");
    assert_eq!(held.status, "installed");
    assert!(held.details.expect("details").contains("lab mode"));
    assert_eq!(fixture.sent(RESTART), 0);
}
