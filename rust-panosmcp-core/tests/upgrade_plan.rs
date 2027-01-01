//! Upgrade planning and approval against a mock PAN-OS device.

use axum::{
    Router,
    extract::{Form, State},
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
        ApprovePanosUpgradeInput, GetPanosUpgradePlanInput, PanosUpgradePlan,
        PlanPanosUpgradeInput, PlanPanosUpgradeOutput,
    },
};
use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

const CHECK: &str = "<request><system><software><check></check></software></system></request>";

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
}

impl Default for Device {
    fn default() -> Self {
        Self {
            ha: "<enabled>no</enabled>",
            pending: "no",
            jobs: "<job><id>7</id><type>Downld</type><status>FIN</status><result>OK</result></job>",
            serial: "000000000001",
            commands: Mutex::default(),
        }
    }
}

async fn api(
    State(device): State<Arc<Device>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> String {
    let command = form.get("cmd").cloned().unwrap_or_default();
    device
        .commands
        .lock()
        .expect("commands")
        .push(command.clone());
    let result = match command.as_str() {
        CHECK => "<sw-updates><versions><entry><version>11.1.4</version><downloaded>no</downloaded><current>no</current></entry><entry><version>11.0.6</version><downloaded>no</downloaded><current>no</current></entry><entry><version>11.1.3-xfr</version><downloaded>no</downloaded><current>no</current></entry><entry><version>11.1.2</version><downloaded>yes</downloaded><current>yes</current></entry></versions></sw-updates>".to_owned(),
        "<show><system><info></info></system></show>" => format!(
            "<system><hostname>fw</hostname><serial>{}</serial><sw-version>11.1.2</sw-version></system>",
            device.serial
        ),
        "<show><jobs><all></all></jobs></show>" => device.jobs.to_owned(),
        "<show><system><disk-space></disk-space></system></show>" => {
            "<![CDATA[Filesystem Size Used Avail Use% Mounted on\n/dev/sda8 16G 2.1G 13G 15% /opt/panrepo\n]]>".to_owned()
        }
        "<check><pending-changes></pending-changes></check>" => device.pending.to_owned(),
        other if other.contains("<high-availability>") => device.ha.to_owned(),
        other => panic!("unexpected command {other}"),
    };
    format!(r#"<response status="success"><result>{result}</result></response>"#)
}

struct Fixture {
    _directory: tempfile::TempDir,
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
    let inventory = Inventory::load_with_environment(&inventory_path, &TestEnvironment)
        .expect("load inventory");
    let service = PanosService::new_with_options(
        inventory,
        Some(&directory.path().join("mutation-state.json")),
        lab_mode,
        None,
        false,
        false,
        None,
    )
    .expect("service");
    Fixture {
        _directory: directory,
        device,
        service,
    }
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
