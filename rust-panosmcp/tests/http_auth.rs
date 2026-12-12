//! Phase 2 remote transport/authentication integration tests.

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use rmcp::{
    ServiceExt as _,
    model::CallToolRequestParams,
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use rust_panosmcp::{
    RuntimeState,
    http_transport::{HttpOptions, build_router, serve},
};
use rust_panosmcp_auth::{KnownNames, ScopeSet, TokenStoreFile};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"phase2-test","version":"1"}}}"#;

struct Fixture {
    _directory: TempDir,
    runtime: RuntimeState,
    token_path: PathBuf,
    secret: String,
}

fn fixture(devices: ScopeSet, tools: ScopeSet) -> Fixture {
    let directory = tempfile::tempdir().expect("temporary directory");
    let key_path = directory.path().join("panos-api-key");
    fs::write(&key_path, "not-a-live-key").expect("API key fixture");
    make_private(&key_path);
    let inventory_path = directory.path().join("devices.json");
    fs::write(
        &inventory_path,
        format!(
            r#"{{"version":1,"devices":[{{"name":"lab-fw","endpoint":"https://fw.example.test","api_key":{{"type":"file","path":"{}"}}}}]}}"#,
            key_path.display()
        ),
    )
    .expect("inventory fixture");

    let token_path = directory.path().join("tokens.json");
    let known_devices = ["lab-fw".to_owned()];
    let known = KnownNames {
        devices: Some(&known_devices),
        tools: rust_panosmcp_auth::KNOWN_TOOLS,
    };
    let secret = TokenStoreFile::add(&token_path, "reader", devices, tools, &known)
        .expect("token add")
        .expose_secret()
        .to_owned();
    let runtime = RuntimeState::load(&inventory_path, Some(&token_path)).expect("runtime");
    Fixture {
        _directory: directory,
        runtime,
        token_path,
        secret,
    }
}

fn options() -> HttpOptions {
    HttpOptions {
        port: 30031,
        tls: false,
        allow_insecure_bind: false,
        allowed_hosts: Vec::new(),
        allowed_origins: Vec::new(),
        ip_rate_per_minute: 1_000,
        token_rate_per_minute: 1_000,
        request_body_limit: 1024 * 1024,
        max_inflight_requests: 64,
        max_inflight_requests_per_token: 16,
        max_inflight_requests_per_target: 4,
        max_sessions: 128,
        max_sessions_per_token: 16,
    }
}

fn post(body: impl Into<Body>, authorization: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost:30031")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(value) = authorization {
        builder = builder.header(header::AUTHORIZATION, value);
    }
    builder.body(body.into()).expect("request")
}

async fn status(
    runtime: &RuntimeState,
    options: HttpOptions,
    request: Request<Body>,
) -> StatusCode {
    let shutdown = CancellationToken::new();
    let plan = build_router(runtime.clone(), options, false, shutdown.clone()).expect("router");
    let served = mecmcp_transport::test_harness::serve_on_loopback(plan).await;

    // Convert Request<Body> to a real HTTP request
    let uri = format!("http://{}{}", served.address, request.uri().path());
    let client = reqwest::Client::new();
    let mut req = client.request(request.method().clone(), &uri);

    // Copy headers
    for (name, value) in request.headers() {
        req = req.header(name, value);
    }

    // Copy body
    let body_bytes = axum::body::to_bytes(request.into_body(), usize::MAX)
        .await
        .expect("body");
    if !body_bytes.is_empty() {
        req = req.body(body_bytes);
    }

    let response = req.send().await.expect("request");
    let status = response.status();

    shutdown.cancel();
    served.serving.await.expect("server").expect("serve");
    status
}

#[tokio::test]
async fn missing_malformed_and_invalid_tokens_are_rfc6750_unauthorized() {
    let fixture = fixture(ScopeSet::Wildcard, ScopeSet::Wildcard);
    for authorization in [
        None,
        Some("Basic abc"),
        Some("Bearer"),
        Some("Bearer wrong"),
    ] {
        assert_eq!(
            status(&fixture.runtime, options(), post(INITIALIZE, authorization)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    let shutdown = CancellationToken::new();
    let plan =
        build_router(fixture.runtime.clone(), options(), false, shutdown.clone()).expect("router");
    let served = mecmcp_transport::test_harness::serve_on_loopback(plan).await;

    let uri = format!("http://{}/mcp", served.address);
    let response = reqwest::Client::new()
        .post(&uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(INITIALIZE)
        .send()
        .await
        .expect("request");

    assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));

    shutdown.cancel();
    served.serving.await.expect("server").expect("serve");
}

#[tokio::test]
async fn valid_token_initializes_but_wrong_tool_or_device_is_http_forbidden() {
    let fixture = fixture(
        ScopeSet::Allowlist(vec!["lab-fw".to_owned()]),
        ScopeSet::Allowlist(vec!["get_panos_config".to_owned()]),
    );
    let bearer = format!("Bearer {}", fixture.secret);
    assert_eq!(
        status(&fixture.runtime, options(), post(INITIALIZE, Some(&bearer))).await,
        StatusCode::OK
    );

    let wrong_tool = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_panos_op","arguments":{"device":"lab-fw","command":"<show><system><info/></system></show>"}}}"#;
    assert_eq!(
        status(&fixture.runtime, options(), post(wrong_tool, Some(&bearer))).await,
        StatusCode::FORBIDDEN
    );
    let wrong_device = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_panos_config","arguments":{"device":"other-fw","xpath":"/config"}}}"#;
    assert_eq!(
        status(
            &fixture.runtime,
            options(),
            post(wrong_device, Some(&bearer))
        )
        .await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn rotation_revocation_and_failed_reload_are_atomic() {
    let fixture = fixture(ScopeSet::Wildcard, ScopeSet::Wildcard);
    let old_bearer = format!("Bearer {}", fixture.secret);
    let known_devices = ["lab-fw".to_owned()];
    let known = KnownNames {
        devices: Some(&known_devices),
        tools: rust_panosmcp_auth::KNOWN_TOOLS,
    };
    let rotated = TokenStoreFile::rotate(&fixture.token_path, "reader", &known)
        .expect("rotate")
        .expose_secret()
        .to_owned();
    fixture.runtime.reload().expect("reload rotation");
    assert_eq!(
        status(
            &fixture.runtime,
            options(),
            post(INITIALIZE, Some(&old_bearer))
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    let new_bearer = format!("Bearer {rotated}");
    assert_eq!(
        status(
            &fixture.runtime,
            options(),
            post(INITIALIZE, Some(&new_bearer))
        )
        .await,
        StatusCode::OK
    );

    fs::write(&fixture.token_path, b"not-json").expect("corrupt replacement");
    assert!(fixture.runtime.reload().is_err());
    assert_eq!(
        status(
            &fixture.runtime,
            options(),
            post(INITIALIZE, Some(&new_bearer))
        )
        .await,
        StatusCode::OK,
        "failed reload must retain the last complete snapshot"
    );
}

#[tokio::test]
async fn revoked_token_is_rejected_after_reload() {
    let fixture = fixture(ScopeSet::Wildcard, ScopeSet::Wildcard);
    let bearer = format!("Bearer {}", fixture.secret);
    let known_devices = ["lab-fw".to_owned()];
    let known = KnownNames {
        devices: Some(&known_devices),
        tools: rust_panosmcp_auth::KNOWN_TOOLS,
    };
    assert!(TokenStoreFile::revoke(&fixture.token_path, "reader", &known).expect("revoke"));
    fixture.runtime.reload().expect("reload revocation");
    assert_eq!(
        status(&fixture.runtime, options(), post(INITIALIZE, Some(&bearer))).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn host_origin_body_and_rate_guards_reject_requests() {
    let fixture = fixture(ScopeSet::Wildcard, ScopeSet::Wildcard);
    let bearer = format!("Bearer {}", fixture.secret);

    let mut bad_host = post(INITIALIZE, Some(&bearer));
    bad_host
        .headers_mut()
        .insert(header::HOST, "evil.example".parse().expect("header"));
    assert_eq!(
        status(&fixture.runtime, options(), bad_host).await,
        StatusCode::MISDIRECTED_REQUEST,
        "unlisted Host must be rejected with 421 MISDIRECTED_REQUEST per mecmcp-transport 0.7.0"
    );

    let mut bad_origin = post(INITIALIZE, Some(&bearer));
    bad_origin.headers_mut().insert(
        header::ORIGIN,
        "https://evil.example".parse().expect("header"),
    );
    assert_eq!(
        status(&fixture.runtime, options(), bad_origin).await,
        StatusCode::FORBIDDEN
    );

    let mut small = options();
    small.request_body_limit = 1024;
    assert_eq!(
        status(
            &fixture.runtime,
            small,
            post(vec![b'x'; 1025], Some(&bearer))
        )
        .await,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let mut rate_limited = options();
    rate_limited.token_rate_per_minute = 1;
    let shutdown = CancellationToken::new();
    let plan = build_router(
        fixture.runtime.clone(),
        rate_limited,
        false,
        shutdown.clone(),
    )
    .expect("router");
    let served = mecmcp_transport::test_harness::serve_on_loopback(plan).await;

    let uri = format!("http://{}/mcp", served.address);
    let client = reqwest::Client::new();

    // First request should succeed
    let response = client
        .post(&uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, &bearer)
        .body(INITIALIZE)
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::OK);

    // Second request should be rate limited
    let response = client
        .post(&uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, &bearer)
        .body(INITIALIZE)
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(header::RETRY_AFTER));

    shutdown.cancel();
    served.serving.await.expect("server").expect("serve");
}

fn make_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("private mode");
    }
}

#[tokio::test]
async fn native_tls_listener_completes_authenticated_mcp_initialize() {
    let fixture = fixture(ScopeSet::Wildcard, ScopeSet::Wildcard);
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("self-signed certificate");
    let cert_path = fixture._directory.path().join("listener.pem");
    let key_path = fixture._directory.path().join("listener.key");
    let cert_pem = issued.cert.pem();
    fs::write(&cert_path, &cert_pem).expect("certificate");
    fs::write(&key_path, issued.signing_key.serialize_pem()).expect("private key");
    make_private(&key_path);
    #[allow(deprecated)] // rustls ring provider deprecated; see #313
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls = mecmcp_transport::tls::load(&cert_path, &key_path, provider).expect("listener TLS");

    let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("ephemeral port");
    let address = probe.local_addr().expect("local address");
    drop(probe);
    let mut listener_options = options();
    listener_options.port = address.port();
    listener_options.tls = true;
    let runtime = fixture.runtime.clone();
    let server =
        tokio::spawn(
            async move { serve(runtime, address, listener_options, false, Some(tls)).await },
        );

    let root = reqwest::Certificate::from_pem(cert_pem.as_bytes()).expect("root certificate");
    let client = reqwest::Client::builder()
        .add_root_certificate(root)
        .no_proxy()
        .build()
        .expect("HTTPS client");
    let endpoint = format!("https://localhost:{}/mcp", address.port());
    let bearer = format!("Bearer {}", fixture.secret);
    let mut response = None;
    for _ in 0..50 {
        match client
            .post(&endpoint)
            .header(header::AUTHORIZATION, &bearer)
            .header(
                header::ORIGIN,
                format!("https://localhost:{}", address.port()),
            )
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .body(INITIALIZE)
            .send()
            .await
        {
            Ok(result) => {
                response = Some(result);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let response = response.expect("TLS listener became reachable");
    assert_eq!(response.status(), StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn rmcp_client_observes_handler_level_device_scope_over_http() {
    let fixture = fixture(
        ScopeSet::Allowlist(Vec::new()),
        ScopeSet::Allowlist(vec!["list_devices".to_owned()]),
    );
    let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("ephemeral port");
    let address = probe.local_addr().expect("local address");
    drop(probe);
    let mut listener_options = options();
    listener_options.port = address.port();
    let runtime = fixture.runtime.clone();
    let server =
        tokio::spawn(async move { serve(runtime, address, listener_options, false, None).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(format!("http://{address}/mcp"))
            .auth_header(fixture.secret.clone()),
    );
    let client = ().serve(transport).await.expect("remote MCP initialize");
    let result = client
        .call_tool(CallToolRequestParams::new("list_devices"))
        .await
        .expect("list devices");
    let text = result
        .content
        .first()
        .and_then(|content| content.as_text())
        .expect("text result");
    let value: serde_json::Value = serde_json::from_str(&text.text).expect("JSON result");
    assert_eq!(value["devices"], serde_json::json!([]));
    client.cancel().await.expect("client shutdown");
    server.abort();
}

/// `--allow-insecure-bind` must reach the transport, not just this repo's own
/// CLI validator.
///
/// Regression test for the wiring gap that took the sibling Junos server's
/// production host (LXC 950) down during its 0.20.0 upgrade: the flag was
/// parsed, shown in `--help`, checked by the repo's local `cli_validate`, and
/// never converted into an `InsecureBindAcknowledgement` for the transport.
/// mecmcp 0.9.x refuses a plaintext off-loopback listener without it, so the
/// server crash-looped on a flag the operator had supplied.
///
/// Latent here — every panos deployment runs TLS, which satisfies the same
/// branch by another route — so only a test keeps it fixed.
///
/// Three things make this prove something, each learned the hard way:
///   * an AUTHENTICATED fixture, because with no token store
///     `UnauthenticatedOffLoopback` fires first and the insecure-bind check is
///     never reached — a version of this test without it passed with the fix
///     reverted;
///   * a NON-loopback address, because loopback is exempt from every check;
///   * an assertion on `InsecureBindNotAcknowledged` specifically, not on
///     `Refused` generally.
///
/// Verified by sabotage in both directions.
#[tokio::test]
async fn insecure_bind_acknowledgement_reaches_the_transport() {
    let fixture = fixture(ScopeSet::Wildcard, ScopeSet::Wildcard);
    let mut options = options();
    options.allow_insecure_bind = true;
    options.tls = false;

    let shutdown = CancellationToken::new();
    let plan = build_router(fixture.runtime, options, false, shutdown.clone()).expect("router");

    // 192.0.2.1 is TEST-NET-1: non-loopback and unbindable here. Refused means
    // the acknowledgement never arrived; a bind failure means it did.
    let error = mecmcp_transport::serve_router(
        plan,
        "192.0.2.1:30031".parse().expect("address"),
        None,
        std::time::Duration::from_millis(50),
    )
    .await
    .expect_err("TEST-NET-1 cannot be bound");

    assert!(
        !matches!(
            error,
            mecmcp_transport::HttpServeError::Refused(
                mecmcp_transport::ListenerRefusal::InsecureBindNotAcknowledged { .. }
            )
        ),
        "refused for want of an insecure-bind acknowledgement despite \
         allow_insecure_bind = true, so the flag never reached the transport: {error:?}"
    );
}
