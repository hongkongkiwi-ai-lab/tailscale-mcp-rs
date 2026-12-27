use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use tailscale_mcp_rust::config::{AppConfig, CliArgs, ToolRisk, TransportMode};
use tailscale_mcp_rust::mcp::server::TailscaleMcpServer;
use tailscale_mcp_rust::proxy::{ProxyConfig, redact_proxy_url};
use tailscale_mcp_rust::security::auth::{
    is_allowed_host, is_allowed_origin, normalize_allowed_host, normalize_host_header,
    validate_bearer_token,
};
use tailscale_mcp_rust::security::rate_limit::RateLimiter;
use tailscale_mcp_rust::security::redaction::redact;
use tailscale_mcp_rust::security::scopes::require_risk;
use tailscale_mcp_rust::tailscale::service::TailscaleService;
use tailscale_mcp_rust::tailscale::validation::{
    is_valid_cidr, is_valid_ip, validate_login_server, validate_routes, validate_string_input,
    validate_target,
};
use tailscale_mcp_rust::transport::http::build_http_router;

fn default_args() -> CliArgs {
    CliArgs {
        stdio: false,
        http: false,
        host: None,
        port: None,
        proxy: None,
        no_proxy: None,
        command: None,
    }
}

fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn config_requires_credentials() {
    let err = AppConfig::from_pairs(&[], &default_args()).unwrap_err();
    assert!(err.to_string().contains("Set OAuth credentials"));
}

#[test]
fn config_rejects_partial_oauth() {
    let err = AppConfig::from_pairs(
        &kv(&[("TAILSCALE_OAUTH_CLIENT_ID", "cid")]),
        &default_args(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("Set both"));
}

#[test]
fn config_rejects_plaintext_non_localhost_api_url() {
    let err = AppConfig::from_pairs(
        &kv(&[
            ("TAILSCALE_API_KEY", "tskey-api-test"),
            ("TAILSCALE_API_BASE_URL", "http://example.com"),
        ]),
        &default_args(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("must use https"));
}

#[test]
fn config_allows_localhost_http_api_url() {
    let cfg = AppConfig::from_pairs(
        &kv(&[
            ("TAILSCALE_API_KEY", "tskey-api-test"),
            ("TAILSCALE_API_BASE_URL", "http://127.0.0.1:8080/"),
        ]),
        &default_args(),
    )
    .unwrap();
    assert_eq!(cfg.api_base_url, "http://127.0.0.1:8080");
    assert_eq!(cfg.transport, TransportMode::Stdio);
    assert_eq!(cfg.allowed_tool_risk, ToolRisk::Read);
}

#[test]
fn config_http_requires_32_char_bearer_token() {
    let mut args = default_args();
    args.http = true;
    let err =
        AppConfig::from_pairs(&kv(&[("TAILSCALE_API_KEY", "tskey-api-test")]), &args).unwrap_err();
    assert!(err.to_string().contains("MCP_HTTP_BEARER_TOKEN"));

    let err_short = AppConfig::from_pairs(
        &kv(&[
            ("TAILSCALE_API_KEY", "tskey-api-test"),
            ("MCP_HTTP_BEARER_TOKEN", "too-short"),
        ]),
        &args,
    )
    .unwrap_err();
    assert!(err_short.to_string().contains("at least 32"));
}

#[test]
fn risk_gating_enforces_hierarchy() {
    let cfg = AppConfig::from_pairs(
        &kv(&[
            ("TAILSCALE_API_KEY", "tskey-api-test"),
            ("TAILSCALE_ALLOWED_TOOL_RISK", "write"),
        ]),
        &default_args(),
    )
    .unwrap();
    assert!(require_risk(&cfg, ToolRisk::Read).is_ok());
    assert!(require_risk(&cfg, ToolRisk::Write).is_ok());
    assert!(require_risk(&cfg, ToolRisk::Admin).is_err());
}

#[test]
fn redaction_strips_secrets() {
    let raw = "cmd --authkey=tskey-auth-abc123 Authorization: Bearer secretToken123 clientSecret=mysecret";
    let safe = redact(raw);
    assert!(!safe.contains("tskey-auth-abc123"));
    assert!(!safe.contains("secretToken123"));
    assert!(!safe.contains("mysecret"));
    assert!(safe.contains("[REDACTED]"));
}

#[test]
fn host_and_bearer_validation() {
    assert!(validate_bearer_token(
        Some("Bearer 12345678901234567890123456789012"),
        "12345678901234567890123456789012"
    ));
    assert!(!validate_bearer_token(
        Some("Bearer wrong"),
        "12345678901234567890123456789012"
    ));
    assert!(!validate_bearer_token(None, "token"));

    assert_eq!(normalize_host_header("[::1]:3000"), "::1");
    assert_eq!(normalize_allowed_host("[::1]"), "::1");
    assert!(is_allowed_host(Some("localhost:3000"), &[]));
    assert!(is_allowed_host(Some("127.0.0.1:3000"), &[]));
    assert!(is_allowed_host(Some("[::1]:3000"), &[]));
    assert!(is_allowed_host(Some("sub.localhost:3000"), &[]));
    assert!(!is_allowed_host(Some("evil.com"), &[]));
    assert!(is_allowed_host(
        Some("mcp.internal:3000"),
        &["mcp.internal".to_string()]
    ));
}

#[test]
fn rate_limiter_enforces_limit() {
    let limiter = RateLimiter::new(2, Duration::from_secs(60));
    assert!(limiter.check("127.0.0.1"));
    assert!(limiter.check("127.0.0.1"));
    assert!(!limiter.check("127.0.0.1"));
    assert!(limiter.check("10.0.0.1"));
}

#[test]
fn target_and_route_validation() {
    assert!(is_valid_ip("100.64.0.1"));
    assert!(is_valid_ip("fd7a:115c:a1e0::1"));
    assert!(!is_valid_ip("999.0.0.1"));

    assert!(is_valid_cidr("10.0.0.0/24"));
    assert!(is_valid_cidr("::/0"));
    assert!(!is_valid_cidr("10.0.0.0/33"));

    assert!(validate_target("100.64.0.1").is_ok());
    assert!(validate_target("my-host.tailnet.ts.net").is_ok());
    assert!(validate_target("host;rm -rf /").is_err());
    assert!(validate_target("--flag").is_err());
    assert!(validate_target("999.999.999.999").is_err());

    assert!(validate_string_input("my-host", "hostname").is_ok());
    assert!(validate_string_input("bad$(cmd)", "hostname").is_err());

    assert!(validate_routes(&["10.0.0.0/24".to_string()]).is_ok());
    assert!(validate_routes(&[]).is_err());
    assert!(validate_routes(&["not-a-cidr".to_string()]).is_err());
}

#[tokio::test]
async fn api_client_oauth_and_devices() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v2/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "oauth-access-token-xyz",
            "expires_in": 3600,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/devices"))
        .and(query_param("fields", "all"))
        .and(header("Authorization", "Bearer oauth-access-token-xyz"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "devices": [
                {
                    "id": "dev-1",
                    "name": "macbook.tailnet.ts.net",
                    "hostname": "macbook",
                    "os": "macOS",
                    "online": true,
                    "authorized": true,
                    "addresses": ["100.64.0.10"],
                    "advertisedRoutes": ["0.0.0.0/0"],
                    "enabledRoutes": ["0.0.0.0/0"],
                    "tags": ["tag:dev"]
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    let cfg = Arc::new(
        AppConfig::from_pairs(
            &kv(&[
                ("TAILSCALE_OAUTH_CLIENT_ID", "cid"),
                ("TAILSCALE_OAUTH_CLIENT_SECRET", "csecret"),
                ("TAILSCALE_API_BASE_URL", &mock_server.uri()),
            ]),
            &default_args(),
        )
        .unwrap(),
    );

    let svc = TailscaleService::new(cfg);
    // Call twice to verify OAuth token caching (expect(1) on token endpoint)
    let devices_first = svc.list_devices(true, true).await.unwrap();
    let devices_second = svc.list_devices(true, true).await.unwrap();
    assert_eq!(devices_first.len(), 1);
    assert_eq!(devices_second.len(), 1);
    assert_eq!(devices_first[0].id, "dev-1");
    assert_eq!(
        devices_first[0].advertised_routes.as_deref(),
        Some(&["0.0.0.0/0".to_string()][..])
    );
}

#[tokio::test]
async fn http_router_health_and_auth_middleware() {
    let token = "0123456789abcdef0123456789abcdef";
    let mut args = default_args();
    args.http = true;
    let cfg = Arc::new(
        AppConfig::from_pairs(
            &kv(&[
                ("TAILSCALE_API_KEY", "tskey-api-test"),
                ("MCP_HTTP_BEARER_TOKEN", token),
            ]),
            &args,
        )
        .unwrap(),
    );

    let app = build_http_router(cfg).unwrap();

    // /health is open
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("Host", "localhost:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    // /mcp rejects evil Host header (DNS rebinding protection)
    let bad_host_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Host", "evil.example.com")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host_resp.status(), StatusCode::FORBIDDEN);

    // /mcp rejects missing/wrong bearer token
    let unauth_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Host", "localhost:3000")
                .header("Authorization", "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn cli_subcommands_parse_correctly() {
    use clap::Parser;
    use tailscale_mcp_rust::cli::{Command, DevicesCmd, DnsCmd, UsersCmd};

    let args = CliArgs::try_parse_from(["tailscale-mcp-rust"]).unwrap();
    assert!(args.command.is_none());
    assert!(!args.http);

    let args = CliArgs::try_parse_from(["tailscale-mcp-rust", "serve", "--http", "--port", "4000"])
        .unwrap();
    assert!(matches!(
        args.command,
        Some(Command::Serve {
            http: true,
            port: Some(4000),
            ..
        })
    ));

    let args = CliArgs::try_parse_from(["tailscale-mcp-rust", "diagnose"]).unwrap();
    assert!(matches!(args.command, Some(Command::Diagnose)));

    let args = CliArgs::try_parse_from(["tailscale-mcp-rust", "devices", "list"]).unwrap();
    assert!(matches!(
        args.command,
        Some(Command::Devices {
            action: DevicesCmd::List { .. }
        })
    ));

    let args = CliArgs::try_parse_from(["tailscale-mcp-rust", "users", "list"]).unwrap();
    assert!(matches!(
        args.command,
        Some(Command::Users {
            action: UsersCmd::List { .. }
        })
    ));

    let args = CliArgs::try_parse_from(["tailscale-mcp-rust", "dns", "split-dns"]).unwrap();
    assert!(matches!(
        args.command,
        Some(Command::Dns {
            action: DnsCmd::SplitDns
        })
    ));
}

#[tokio::test]
async fn api_client_extended_endpoints_work() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{ "id": "u-1", "loginName": "alice@example.com", "role": "owner" }]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/contacts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "account": { "email": "admin@example.com" }
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/dns/split-dns"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "corp.internal": ["10.0.0.53"]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "vipServices": []
        })))
        .mount(&mock_server)
        .await;

    let cfg = Arc::new(
        AppConfig::from_pairs(
            &kv(&[
                ("TAILSCALE_API_KEY", "tskey-api-test"),
                ("TAILSCALE_API_BASE_URL", &mock_server.uri()),
            ]),
            &default_args(),
        )
        .unwrap(),
    );
    let ts = TailscaleService::new(cfg);

    let users = ts.api.list_users(None, None).await.unwrap();
    assert_eq!(users["users"][0]["id"], "u-1");

    let contacts = ts.api.get_contacts().await.unwrap();
    assert_eq!(contacts["account"]["email"], "admin@example.com");

    let split_dns = ts.api.get_split_dns().await.unwrap();
    assert_eq!(split_dns["corp.internal"][0], "10.0.0.53");

    let services = ts.api.list_services().await.unwrap();
    assert!(services["vipServices"].as_array().unwrap().is_empty());
}

#[test]
fn origin_validation_allows_loopback_and_rejects_foreign() {
    assert!(is_allowed_origin(None, &[]));
    assert!(is_allowed_origin(Some("http://localhost:3000"), &[]));
    assert!(is_allowed_origin(Some("https://localhost"), &[]));
    assert!(is_allowed_origin(Some("http://127.0.0.1:8080"), &[]));
    assert!(is_allowed_origin(Some("http://[::1]:3000"), &[]));
    assert!(is_allowed_origin(Some("http://sub.localhost:3000"), &[]));
    assert!(!is_allowed_origin(Some("https://evil.example.com"), &[]));
    assert!(!is_allowed_origin(Some("null"), &[]));
    assert!(!is_allowed_origin(Some(""), &[]));
    assert!(!is_allowed_origin(Some("ftp://localhost:3000"), &[]));
    assert!(is_allowed_origin(
        Some("https://mcp.internal:3000"),
        &["mcp.internal".to_string()]
    ));
}

#[tokio::test]
async fn http_router_rejects_foreign_origin_header() {
    let token = "0123456789abcdef0123456789abcdef";
    let mut args = default_args();
    args.http = true;
    let cfg = Arc::new(
        AppConfig::from_pairs(
            &kv(&[
                ("TAILSCALE_API_KEY", "tskey-api-test"),
                ("MCP_HTTP_BEARER_TOKEN", token),
            ]),
            &args,
        )
        .unwrap(),
    );
    let app = build_http_router(cfg).unwrap();

    // Foreign Origin is rejected with 403 even with valid Host and Bearer token
    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Host", "localhost:3000")
                .header("Origin", "https://evil.example.com")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // Null Origin is rejected with 403
    let null_origin = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Host", "localhost:3000")
                .header("Origin", "null")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(null_origin.status(), StatusCode::FORBIDDEN);
}

#[test]
fn validation_rejects_control_chars_and_validates_login_server() {
    assert!(validate_string_input("ok-host", "hostname").is_ok());
    assert!(validate_string_input("bad\nhost", "hostname").is_err());
    assert!(validate_string_input("bad\rhost", "hostname").is_err());
    assert!(validate_string_input("bad\0host", "hostname").is_err());
    assert!(validate_string_input("bad\x1bhost", "hostname").is_err());
    assert!(validate_target("host\nname").is_err());

    assert!(validate_login_server("https://headscale.example.com").is_ok());
    assert!(validate_login_server("http://localhost:8080").is_ok());
    assert!(validate_login_server("http://127.0.0.1:8080").is_ok());
    assert!(validate_login_server("http://[::1]:8080").is_ok());
    assert!(validate_login_server("http://headscale.example.com").is_err());
    assert!(validate_login_server("ftp://headscale.example.com").is_err());
    assert!(validate_login_server("https://headscale.example.com\n").is_err());
}

#[test]
fn proxy_resolution_redaction_and_warnings() {
    assert_eq!(
        redact_proxy_url("http://alice:secret@proxy.internal:8080/path"),
        "http://***:***@proxy.internal:8080/path"
    );
    assert_eq!(
        redact_proxy_url("socks5://token@proxy.internal:1080"),
        "socks5://***@proxy.internal:1080"
    );
    assert_eq!(
        redact_proxy_url("http://proxy.internal:8080"),
        "http://proxy.internal:8080"
    );

    // Precedence: MCP_PROXY > HTTPS_PROXY > HTTP_PROXY > ALL_PROXY > SOCKS_PROXY
    let env = kv(&[
        ("SOCKS_PROXY", "socks5://127.0.0.1:1080"),
        ("ALL_PROXY", "http://127.0.0.1:8001"),
        ("HTTP_PROXY", "http://127.0.0.1:8002"),
        ("HTTPS_PROXY", "http://127.0.0.1:8003"),
        ("MCP_PROXY", "http://127.0.0.1:8004"),
    ]);
    let cfg = ProxyConfig::from_pairs_and_cli(&env, None, None);
    assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8004"));
    assert!(cfg.warnings.is_empty());

    // CLI override emits redacted warnings; MCP_PROXY_INSECURE emits warning
    let env2 = kv(&[
        ("HTTPS_PROXY", "http://envuser:envpass@env.proxy:8080"),
        ("NO_PROXY", "localhost,127.0.0.1"),
        ("MCP_PROXY_INSECURE", "1"),
    ]);
    let cfg2 = ProxyConfig::from_pairs_and_cli(
        &env2,
        Some("http://cliuser:clipass@cli.proxy:9090"),
        Some(".internal"),
    );
    assert_eq!(
        cfg2.proxy_url.as_deref(),
        Some("http://cliuser:clipass@cli.proxy:9090")
    );
    assert_eq!(cfg2.no_proxy.as_deref(), Some(".internal"));
    assert!(cfg2.insecure);
    assert_eq!(cfg2.warnings.len(), 3);
    assert!(!cfg2.warnings[0].contains("clipass"));
    assert!(!cfg2.warnings[0].contains("envpass"));
    assert!(cfg2.warnings[2].contains("MCP_PROXY_INSECURE"));

    // Invalid proxy URL is rejected during config validation
    let mut args = default_args();
    args.proxy = Some("://not-a-valid-proxy".to_string());
    let err =
        AppConfig::from_pairs(&kv(&[("TAILSCALE_API_KEY", "tskey-api-test")]), &args).unwrap_err();
    assert!(err.to_string().contains("Invalid proxy URL"));
}

#[test]
fn all_mcp_tools_have_complete_annotations() {
    let cfg = Arc::new(
        AppConfig::from_pairs(
            &kv(&[("TAILSCALE_API_KEY", "tskey-api-test")]),
            &default_args(),
        )
        .unwrap(),
    );
    let server = TailscaleMcpServer::new(cfg);
    let tools = server.list_tool_definitions();
    assert_eq!(tools.len(), 28);
    for tool in &tools {
        let ann = tool
            .annotations
            .as_ref()
            .unwrap_or_else(|| panic!("tool {} missing annotations", tool.name));
        assert!(
            ann.read_only_hint.is_some(),
            "tool {} missing read_only_hint",
            tool.name
        );
        assert!(
            ann.destructive_hint.is_some(),
            "tool {} missing destructive_hint",
            tool.name
        );
        assert!(
            ann.idempotent_hint.is_some(),
            "tool {} missing idempotent_hint",
            tool.name
        );
        assert!(
            ann.open_world_hint.is_some(),
            "tool {} missing open_world_hint",
            tool.name
        );
    }
    let acl = tools.iter().find(|t| t.name == "manage_acl").unwrap();
    assert_eq!(
        acl.annotations.as_ref().unwrap().destructive_hint,
        Some(true)
    );
    let list = tools.iter().find(|t| t.name == "list_devices").unwrap();
    assert_eq!(
        list.annotations.as_ref().unwrap().read_only_hint,
        Some(true)
    );
}
