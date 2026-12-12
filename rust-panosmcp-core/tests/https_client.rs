//! End-to-end coverage against an in-process HTTPS PAN-OS mock.

use axum::{
    Router,
    extract::{ConnectInfo, Form, OriginalUri, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rust_panosmcp_core::{
    PanosMcpError,
    client::PanosClient,
    inventory::{Environment, Inventory},
    xml::{
        parse_device_facts, parse_panorama_device_groups_op, parse_panorama_templates_op,
        parse_push_job_status, scan_config_entries,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const API_KEY: &str = "mock-pan-os-api-key";

#[derive(Debug, Clone)]
struct RequestRecord {
    api_key_ok: bool,
    uri_has_query: bool,
    form: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct MockState {
    records: Mutex<Vec<RequestRecord>>,
    peers: Mutex<BTreeSet<SocketAddr>>,
    active: AtomicUsize,
    max_active: AtomicUsize,
    jobs: AtomicUsize,
}

struct ActiveGuard(Arc<MockState>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct MockHttps {
    endpoint: String,
    cert_path: PathBuf,
    leaf_digest: [u8; 32],
    state: Arc<MockState>,
    handle: axum_server::Handle<SocketAddr>,
    _directory: tempfile::TempDir,
}

impl MockHttps {
    async fn start() -> Self {
        #[allow(deprecated)] // rustls ring provider deprecated; see #313
        let _ = rustls::crypto::ring::default_provider().install_default();
        let directory = tempfile::tempdir().expect("temporary mock directory");
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).expect("mock certificate");
        let cert_pem = cert.pem();
        let key_pem = signing_key.serialize_pem();
        let cert_path = directory.path().join("ca.pem");
        fs::write(&cert_path, &cert_pem).expect("write mock CA");
        let leaf_digest = Sha256::digest(cert.der().as_ref()).into();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            cert_pem.into_bytes(),
            key_pem.into_bytes(),
        )
        .await
        .expect("mock TLS config");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock HTTPS");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("mock address");
        let state = Arc::new(MockState::default());
        let app = Router::new()
            .route("/api/", post(api))
            .with_state(state.clone());
        let handle = axum_server::Handle::new();
        let server_handle = handle.clone();
        tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, tls)
                .expect("create mock HTTPS server")
                .handle(server_handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .expect("mock HTTPS server");
        });
        tokio::task::yield_now().await;
        Self {
            endpoint: format!("https://localhost:{}", address.port()),
            cert_path,
            leaf_digest,
            state,
            handle,
            _directory: directory,
        }
    }

    fn client(&self, tls: &str, extra: &str) -> PanosClient {
        let inventory_path = self._directory.path().join(format!(
            "inventory-{}.json",
            self.state.records.lock().expect("records").len()
        ));
        let tls_json = match tls {
            "system" => r#"{"type":"system"}"#.to_owned(),
            "custom_ca" => format!(
                r#"{{"type":"custom_ca","path":"{}"}}"#,
                self.cert_path.display()
            ),
            "pin" => format!(
                r#"{{"type":"leaf_sha256","fingerprint":"{}"}}"#,
                digest_hex(self.leaf_digest)
            ),
            "bad_pin" => format!(
                r#"{{"type":"leaf_sha256","fingerprint":"{}"}}"#,
                "00".repeat(32)
            ),
            _ => panic!("unknown test TLS mode"),
        };
        fs::write(
            &inventory_path,
            format!(
                r#"{{"version":1,"devices":[{{"name":"mock-fw","endpoint":"{}","api_key":{{"type":"env","name":"PANOS_TEST_KEY"}},"tls":{}, {extra}}}]}}"#,
                self.endpoint, tls_json
            ),
        )
        .expect("write inventory");
        let inventory = Inventory::load_with_environment(inventory_path, &TestEnvironment)
            .expect("load mock inventory");
        PanosClient::new(inventory.device("mock-fw").expect("mock device"))
            .expect("build PAN-OS client")
    }
}

impl Drop for MockHttps {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

struct TestEnvironment;

impl Environment for TestEnvironment {
    fn variable(&self, name: &str) -> Option<String> {
        (name == "PANOS_TEST_KEY").then(|| API_KEY.to_owned())
    }
}

async fn api(
    State(state): State<Arc<MockState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Form(form): Form<BTreeMap<String, String>>,
) -> impl IntoResponse {
    state.peers.lock().expect("peers").insert(peer);
    state.records.lock().expect("records").push(RequestRecord {
        api_key_ok: headers
            .get("X-PAN-KEY")
            .is_some_and(|value| value.as_bytes() == API_KEY.as_bytes()),
        uri_has_query: uri.query().is_some(),
        form: form.clone(),
    });
    let active = state.active.fetch_add(1, Ordering::SeqCst) + 1;
    state.max_active.fetch_max(active, Ordering::SeqCst);
    let _active = ActiveGuard(state.clone());

    let command = form.get("cmd").map(String::as_str).unwrap_or_default();
    if command.contains("<timeout") {
        tokio::time::sleep(Duration::from_millis(1_200)).await;
    }
    if command.contains("<slow") {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    if command.contains("<large") {
        return (
            StatusCode::OK,
            format!(
                "<response status=\"success\" code=\"19\"><result>{}</result></response>",
                "x".repeat(4096)
            ),
        );
    }
    if command.contains("<error") {
        return (StatusCode::OK, "<response status=\"error\" code=\"7\"><msg><line>Object is not present</line></msg></response>".to_owned());
    }
    if command.contains("<unauthorized") {
        return (StatusCode::OK, "<response status=\"error\" code=\"16\"><msg><line>Invalid credential</line></msg></response>".to_owned());
    }
    // PAN-OS's documented shape for a bad or revoked API key: an HTTP-level
    // rejection, not an HTTP 200 wrapping an XML error code.
    if command.contains("<badkey") {
        return (StatusCode::FORBIDDEN, "<response status=\"error\" code=\"403\"><msg><line>Invalid Credential</line></msg></response>".to_owned());
    }
    if command.contains("<id>777</id>") {
        // A Panorama push (CommitAll) job: overall state plus a per-target-firewall breakdown.
        // Real PAN-OS reports the per-device serial as a `<serial-no>` child
        // element, not a `name` attribute on `<entry>` -- see `parse_push_devices`.
        return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><job><id>777</id><type>CommitAll</type><status>FIN</status><result>OK</result><progress>100</progress><devices><entry><serial-no>0011C1</serial-no><devicename>fw-01</devicename><status>FIN</status><result>OK</result><progress>100</progress></entry></devices></job></result></response>".to_owned());
    }
    if command.contains("<jobs>") {
        if state.jobs.fetch_add(1, Ordering::SeqCst) == 0 {
            return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><job><status>ACT</status><progress>25</progress></job></result></response>".to_owned());
        }
        return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><job><status>FIN</status><result>OK</result><progress>100</progress></job></result></response>".to_owned());
    }
    if command == "<show><devicegroups></devicegroups></show>" {
        return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><devicegroups><entry name=\"DG-Branch\"><devices><entry name=\"0011C1\"/></devices></entry></devicegroups></result></response>".to_owned());
    }
    if command == "<show><templates></templates></show>" {
        return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><templates><entry name=\"TMPL-Base\"><devices><entry name=\"0011C1\"/></devices></entry></templates></result></response>".to_owned());
    }
    if form.get("type").map(String::as_str) == Some("config") {
        let xpath = form.get("xpath").map(String::as_str).unwrap_or_default();
        if xpath
            == "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='TMPL-Base']/variable"
        {
            return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><variable><entry name=\"$var1\"/></variable></result></response>".to_owned());
        }
        // MEC-759: a regression back to fetching the whole `device-group`/
        // `template` container would land here and get a fixture carrying a
        // large sibling subtree the current two-phase read never requests.
        if xpath.ends_with("/device-group") {
            return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><device-group><entry name=\"DG-Branch\"><pre-rulebase><security><rules><entry name=\"deny-all\"/></rules></security></pre-rulebase><devices><entry name=\"0011C1\"/></devices></entry></device-group></result></response>".to_owned());
        }
        if xpath.ends_with("/template") {
            return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><template><entry name=\"TMPL-Base\"><config><devices><entry name=\"localhost.localdomain\"><vsys><entry name=\"vsys1\"><zone><entry name=\"trust\"/></zone></entry></vsys></entry></devices></config><variable><entry name=\"$var1\"/></variable></entry></template></result></response>".to_owned());
        }
        return (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><config><devices/></config></result></response>".to_owned());
    }
    (StatusCode::OK, "<response status=\"success\" code=\"19\"><result><system><hostname>mock-fw</hostname><ip-address>192.0.2.10</ip-address><model>PA-VM</model><serial>012345</serial><sw-version>11.2.4</sw-version><uptime>1 day</uptime></system></result></response>".to_owned())
}

fn digest_hex(digest: [u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn assert_post_protocol(records: &[RequestRecord]) {
    assert!(!records.is_empty());
    for record in records {
        assert!(record.api_key_ok, "X-PAN-KEY header must carry the API key");
        assert!(
            !record.uri_has_query,
            "API request URL must contain no query"
        );
        assert!(
            !record.form.contains_key("key"),
            "API key must never enter the form"
        );
    }
}

#[tokio::test]
async fn custom_ca_supports_facts_config_and_typed_api_errors() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":2");
    assert!(!format!("{client:?}").contains(API_KEY));
    let response = client
        .operational(
            "<show><system><info/></system></show>",
            CancellationToken::new(),
        )
        .await
        .expect("custom CA operational read");
    let facts = parse_device_facts(&response).expect("parse facts");
    assert_eq!(facts.hostname.as_deref(), Some("mock-fw"));
    assert_eq!(facts.software_version.as_deref(), Some("11.2.4"));

    client
        .configuration(true, "/config/devices", CancellationToken::new())
        .await
        .expect("candidate config read");
    let error = client
        .operational("<show><error/></show>", CancellationToken::new())
        .await
        .expect_err("PAN-OS error envelope");
    assert!(matches!(error, PanosMcpError::Api { code: 7, .. }));

    let records = mock.state.records.lock().expect("records");
    assert_post_protocol(&records);
    assert!(records.iter().any(|record| {
        record.form.get("action").map(String::as_str) == Some("get")
            && record.form.get("xpath").map(String::as_str) == Some("/config/devices")
    }));
}

#[tokio::test]
async fn system_roots_reject_self_signed_while_exact_leaf_pin_is_enforced() {
    let mock = MockHttps::start().await;
    let system = mock.client("system", "\"max_concurrency\":1");
    assert!(matches!(
        system
            .operational("<show/>", CancellationToken::new())
            .await,
        Err(PanosMcpError::Transport { .. })
    ));

    let pinned = mock.client("pin", "\"max_concurrency\":1");
    pinned
        .operational("<show/>", CancellationToken::new())
        .await
        .expect("exact leaf pin");
    let bad_pin = mock.client("bad_pin", "\"max_concurrency\":1");
    assert!(matches!(
        bad_pin
            .operational("<show/>", CancellationToken::new())
            .await,
        Err(PanosMcpError::Transport { .. })
    ));
}

#[tokio::test]
async fn response_timeout_cancellation_concurrency_and_pooling_are_bounded() {
    let mock = MockHttps::start().await;
    let client = mock.client(
        "custom_ca",
        "\"max_concurrency\":2,\"request_timeout_secs\":1,\"max_response_bytes\":2048",
    );
    assert!(matches!(
        client
            .operational("<show><large/></show>", CancellationToken::new())
            .await,
        Err(PanosMcpError::ResponseTooLarge { .. })
    ));
    assert!(matches!(
        client
            .operational("<show><timeout/></show>", CancellationToken::new())
            .await,
        Err(PanosMcpError::Timeout { .. })
    ));

    let cancellation = CancellationToken::new();
    let cancel_now = cancellation.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel_now.cancel();
    });
    assert!(matches!(
        client
            .operational("<show><slow/></show>", cancellation)
            .await,
        Err(PanosMcpError::Cancelled)
    ));

    let calls = (0..6).map(|_| {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .operational("<show><slow/></show>", CancellationToken::new())
                .await
        })
    });
    for call in calls {
        call.await.expect("join call").expect("bounded call");
    }
    assert!(mock.state.max_active.load(Ordering::SeqCst) <= 2);

    let pool_mock = MockHttps::start().await;
    let pooled = pool_mock.client("custom_ca", "\"max_concurrency\":1");
    for _ in 0..3 {
        pooled
            .operational("<show/>", CancellationToken::new())
            .await
            .expect("pooled request");
    }
    assert_eq!(pool_mock.state.peers.lock().expect("peers").len(), 1);
}

#[tokio::test]
async fn asynchronous_job_polling_reaches_terminal_state() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":1");
    let job = client
        .poll_job("42", Duration::from_secs(3), CancellationToken::new())
        .await
        .expect("job polling");
    assert!(job.succeeded());
    assert!(mock.state.jobs.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn auth_health_flips_on_http_403_invalid_credential_and_recovers_on_success() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":1");
    assert!(
        client.is_auth_healthy(),
        "starts healthy before any request"
    );

    // A revoked or invalid API key: PAN-OS answers with an HTTP-level 403,
    // not an HTTP 200 wrapping an XML error code (MEC-530 review F1).
    let error = client
        .operational("<show><badkey/></show>", CancellationToken::new())
        .await
        .expect_err("mock invalid-credential rejection");
    assert!(matches!(
        error,
        PanosMcpError::HttpStatus { status: 403, .. }
    ));
    assert!(
        !client.is_auth_healthy(),
        "an HTTP 403 invalid-credential rejection must flip auth_healthy"
    );

    // An unrelated failure (object-not-present) must not mask the known-bad
    // key by resetting the flag to healthy.
    let unrelated = client
        .operational("<show><error/></show>", CancellationToken::new())
        .await
        .expect_err("mock generic API error");
    assert!(matches!(unrelated, PanosMcpError::Api { code: 7, .. }));
    assert!(
        !client.is_auth_healthy(),
        "an unrelated API error must not clear a known auth failure"
    );

    client
        .operational(
            "<show><system><info/></system></show>",
            CancellationToken::new(),
        )
        .await
        .expect("subsequent healthy read");
    assert!(
        client.is_auth_healthy(),
        "a later success must clear the auth failure"
    );
}

#[tokio::test]
async fn auth_health_is_unaffected_by_non_auth_errors() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":1");

    let error = client
        .operational("<show><error/></show>", CancellationToken::new())
        .await
        .expect_err("mock generic API error");
    assert!(matches!(error, PanosMcpError::Api { code: 7, .. }));
    assert!(
        client.is_auth_healthy(),
        "a non-auth API error must not flip readiness"
    );
}

#[tokio::test]
async fn auth_health_is_unaffected_by_panos_unauthorized_role_error() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":1");

    // Code 16 ("unauthorized") is PAN-OS's response when a *valid* key's
    // role lacks rights for this specific command, not a bad key. A
    // correctly-scoped least-privilege key can hit this on every
    // out-of-role request, so it must not flip readiness for the whole
    // server (MEC-530 review F2).
    let error = client
        .operational("<show><unauthorized/></show>", CancellationToken::new())
        .await
        .expect_err("mock unauthorized (role) response");
    assert!(matches!(error, PanosMcpError::Api { code: 16, .. }));
    assert!(
        client.is_auth_healthy(),
        "code 16 (unauthorized) is a role/permission error, not a key failure"
    );
}

#[tokio::test]
#[ignore = "manual release benchmark: run with --release --ignored --nocapture"]
async fn benchmark_warm_pooled_https_read_latency() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":1");
    for _ in 0..10 {
        client
            .operational(
                "<show><system><info/></system></show>",
                CancellationToken::new(),
            )
            .await
            .expect("warm-up read");
    }

    let mut samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let started = Instant::now();
        let result = client
            .operational(
                "<show><system><info/></system></show>",
                CancellationToken::new(),
            )
            .await
            .expect("benchmark read");
        std::hint::black_box(result);
        samples.push(started.elapsed());
    }
    samples.sort_unstable();
    let p50 = percentile(&samples, 50);
    let p95 = percentile(&samples, 95);
    println!("warm pooled mock HTTPS facts: p50={p50:?}, p95={p95:?}, n=200");
    assert_eq!(
        mock.state.peers.lock().expect("peers").len(),
        1,
        "benchmark must retain one pooled HTTPS connection"
    );
}

fn percentile(samples: &[Duration], percentile: usize) -> Duration {
    let index = (samples.len() * percentile).div_ceil(100).saturating_sub(1);
    samples[index]
}

/// MEC-536/MEC-759: Panorama device-group/template/push-status reads, end to
/// end through the real HTTPS transport -- not just the XML parser in
/// isolation.
///
/// Device groups and template *names* come from read-only op commands
/// (`<show><devicegroups/></show>` / `<show><templates/></show>`), and a
/// template's variables come from a second, single-entry config `get`
/// scoped to exactly that template's `/variable` child -- never a config
/// `get`/`show` on the whole `device-group`/`template` container, which is
/// asserted below against the requests this mock actually received.
#[tokio::test]
async fn panorama_device_groups_templates_and_push_status_read_over_https() {
    let mock = MockHttps::start().await;
    let client = mock.client("custom_ca", "\"max_concurrency\":1");

    let response = client
        .operational(
            "<show><devicegroups></devicegroups></show>",
            CancellationToken::new(),
        )
        .await
        .expect("device-group op read");
    let groups = parse_panorama_device_groups_op(&response).expect("device groups parse");
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name, "DG-Branch");
    assert_eq!(groups[0].member_serials, vec!["0011C1".to_owned()]);

    let response = client
        .operational(
            "<show><templates></templates></show>",
            CancellationToken::new(),
        )
        .await
        .expect("template op read");
    let template_names = parse_panorama_templates_op(&response).expect("template names parse");
    assert_eq!(template_names, vec!["TMPL-Base".to_owned()]);

    let response = client
        .configuration(
            false,
            "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='TMPL-Base']/variable",
            CancellationToken::new(),
        )
        .await
        .expect("per-template variable read");
    let variables: Vec<String> = scan_config_entries(response.xml.as_bytes(), 0, 100, 3)
        .expect("variable entries scan")
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(variables, vec!["$var1".to_owned()]);

    let sent_xpaths: Vec<String> = mock
        .state
        .records
        .lock()
        .expect("records")
        .iter()
        .filter_map(|record| record.form.get("xpath").cloned())
        .collect();
    assert!(
        !sent_xpaths
            .iter()
            .any(|xpath| xpath.ends_with("/device-group") || xpath.ends_with("/template")),
        "must never request the whole device-group/template container: sent {sent_xpaths:?}"
    );

    let response = client
        .job_response("777", CancellationToken::new())
        .await
        .expect("push job status read");
    let status = parse_push_job_status(&response).expect("push status parses");
    assert_eq!(status.job.status.as_deref(), Some("FIN"));
    assert_eq!(status.job.result.as_deref(), Some("OK"));
    assert_eq!(status.devices.len(), 1);
    assert_eq!(status.devices[0].serial, "0011C1");
    assert_eq!(status.devices[0].device_name.as_deref(), Some("fw-01"));
    assert_eq!(status.devices[0].status.as_deref(), Some("FIN"));
}
