//! End-to-end tests of the OAuth flow and the proxy. Central Auth and the upstream MCP server are
//! local fakes on 127.0.0.1; nothing here calls a real external API.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::{any, post};
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::config::Route;
use crate::util::temp_dir;

const SECRET: &str = "fixture-client-secret-not-a-real-one";
const REDIRECT: &str = "https://connector.example/oauth/callback";
const BASE: &str = "https://mcp.example";

#[derive(Default)]
struct Fake {
    /// The PKCE challenge the gateway sent to Central Auth (copied in by the test).
    challenge: String,
    email: String,
    allowed_by: String,
    /// Headers and URI the upstream saw on its last request.
    seen: Vec<(String, String)>,
    seen_uri: String,
    upstream_status: u16,
}

async fn spawn(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

async fn fakes(fake: Arc<Mutex<Fake>>) -> (String, String) {
    let f = fake.clone();
    let central = Router::new().route(
        "/token",
        post(move |req: Request| {
            let f = f.clone();
            async move {
                let bytes = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
                let form = parse_pairs(std::str::from_utf8(&bytes).unwrap());
                let get = |k: &str| single(&form, k).unwrap().to_string();
                let f = f.lock().unwrap();
                let ok = get("grant_type") == "authorization_code"
                    && get("client_id") == "mcp-gateway"
                    && get("redirect_uri") == format!("{BASE}/oauth/callback")
                    && get("code") == "central-code"
                    && pkce_challenge(&get("code_verifier")) == f.challenge;
                if !ok {
                    return Response::builder()
                        .status(400)
                        .body(Body::from("bad"))
                        .unwrap();
                }
                Response::builder()
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"sub": "u1", "email": f.email, "allowed_by": f.allowed_by})
                            .to_string(),
                    ))
                    .unwrap()
            }
        }),
    );
    let f = fake.clone();
    let upstream = Router::new().fallback(any(move |req: Request| {
        let f = f.clone();
        async move {
            let mut f = f.lock().unwrap();
            f.seen = req
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            f.seen_uri = req.uri().to_string();
            let status = if f.upstream_status == 0 {
                200
            } else {
                f.upstream_status
            };
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .header("mcp-session-id", "sess-1")
                .header("set-cookie", "upstream=1")
                .body(Body::from("data: {}\n\n"))
                .unwrap()
        }
    }));
    (spawn(central).await, spawn(upstream).await)
}

fn route_with_upstream(upstream: &str) -> Route {
    let upstream = Url::parse(upstream).unwrap();
    let upstream_origin = upstream.origin();
    Route {
        upstream,
        upstream_origin,
        header: "Authorization".into(),
        value: "Bearer pat-value".into(),
        extra_headers: BTreeMap::new(),
        allowed_tools: None,
    }
}

fn config(central: &str, upstream: &str) -> Config {
    let mut routes = BTreeMap::new();
    routes.insert(
        "github".to_string(),
        route_with_upstream(&format!("{upstream}/mcp/")),
    );
    let mut extra = BTreeMap::new();
    extra.insert("X-Fixed".to_string(), "1".to_string());
    let stitch_upstream = Url::parse(&format!("{upstream}/stitch")).unwrap();
    let stitch_origin = stitch_upstream.origin();
    routes.insert(
        "stitch".to_string(),
        Route {
            upstream: stitch_upstream,
            upstream_origin: stitch_origin,
            header: "X-Goog-Api-Key".into(),
            value: "stitch-value".into(),
            extra_headers: extra,
            allowed_tools: None,
        },
    );
    Config {
        base_url: BASE.into(),
        addr: String::new(),
        data_dir: temp_dir(),
        client_id: "gemini".into(),
        client_secret: SECRET.into(),
        redirect_uris: vec![REDIRECT.into()],
        central_auth_url: central.into(),
        central_client_id: "mcp-gateway".into(),
        allowed_emails: vec!["owner@example.com".into()],
        access_ttl: Duration::from_secs(30 * 86_400),
        refresh_ttl: Duration::from_secs(90 * 86_400),
        routes,
    }
}

struct Harness {
    app: Router,
    fake: Arc<Mutex<Fake>>,
}

async fn harness() -> Harness {
    let fake = Arc::new(Mutex::new(Fake {
        email: "Owner@Example.com".into(),
        allowed_by: "users".into(),
        ..Fake::default()
    }));
    let (central, upstream) = fakes(fake.clone()).await;
    let cfg = config(&central, &upstream);
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    Harness { app, fake }
}

async fn send(app: &Router, req: Request) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn get_req(uri: &str) -> Request {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn form_req(uri: &str, basic: Option<(&str, &str)>, pairs: &[(&str, &str)]) -> Request {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let mut b = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        b = b.header(
            header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
        );
    }
    b.body(Body::from(body)).unwrap()
}

fn location(headers: &axum::http::HeaderMap) -> Url {
    Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap()
}

fn param(u: &Url, key: &str) -> String {
    u.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn authorize_uri(extra: &str) -> String {
    format!(
        "/oauth/authorize?response_type=code&client_id=gemini&redirect_uri={}&state=st-1&code_challenge={}&code_challenge_method=S256{extra}",
        form_urlencoded::byte_serialize(REDIRECT.as_bytes()).collect::<String>(),
        pkce_challenge(VERIFIER),
    )
}

/// Runs authorize and callback; returns the connector's redirect.
async fn login(h: &Harness, extra: &str) -> Url {
    let (status, headers, _) = send(&h.app, get_req(&authorize_uri(extra))).await;
    assert_eq!(status, StatusCode::FOUND);
    let to_central = location(&headers);
    assert_eq!(to_central.path(), "/authorize");
    assert_eq!(param(&to_central, "client_id"), "mcp-gateway");
    assert_eq!(
        param(&to_central, "redirect_uri"),
        format!("{BASE}/oauth/callback")
    );
    assert_eq!(param(&to_central, "code_challenge_method"), "S256");
    h.fake.lock().unwrap().challenge = param(&to_central, "code_challenge");
    let flow = param(&to_central, "state");
    let (status, headers, _) = send(
        &h.app,
        get_req(&format!("/oauth/callback?code=central-code&state={flow}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    location(&headers)
}

async fn tokens(h: &Harness) -> serde_json::Value {
    let back = login(h, "").await;
    assert!(back.as_str().starts_with(REDIRECT));
    assert_eq!(param(&back, "state"), "st-1");
    let code = param(&back, "code");
    let (status, headers, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    serde_json::from_str(&body).unwrap()
}

fn bearer(uri: &str, token: &str) -> Request {
    Request::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, "session=secret")
        .header("mcp-session-id", "sess-1")
        .header("x-forwarded-for", "1.2.3.4")
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn full_flow_issues_30_day_tokens_and_proxies_with_the_route_credential() {
    let h = harness().await;
    let t = tokens(&h).await;
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["expires_in"], 30 * 86_400);
    let access = t["access_token"].as_str().unwrap();

    let (status, headers, body) = send(&h.app, bearer("/github/x/repos?page=2", access)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "data: {}\n\n");
    assert_eq!(headers["content-type"], "text/event-stream");
    assert_eq!(headers["mcp-session-id"], "sess-1");
    assert!(
        !headers.contains_key("set-cookie"),
        "upstream cookies are not passed back"
    );

    let f = h.fake.lock().unwrap();
    assert_eq!(f.seen_uri, "/mcp/x/repos?page=2");
    let seen = |k: &str| f.seen.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(seen("authorization").as_deref(), Some("Bearer pat-value"));
    assert_eq!(seen("mcp-session-id").as_deref(), Some("sess-1"));
    assert_eq!(seen("cookie"), None);
    assert_eq!(seen("x-forwarded-for"), None);
}

#[tokio::test]
async fn second_route_gets_its_own_header_and_root_path() {
    let h = harness().await;
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();
    let (status, _, _) = send(&h.app, bearer("/stitch", access)).await;
    assert_eq!(status, StatusCode::OK);
    let f = h.fake.lock().unwrap();
    assert_eq!(f.seen_uri, "/stitch");
    let seen = |k: &str| f.seen.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(seen("x-goog-api-key").as_deref(), Some("stitch-value"));
    assert_eq!(seen("x-fixed").as_deref(), Some("1"));
    assert_eq!(
        seen("authorization"),
        None,
        "the connector's token never goes upstream"
    );
}

#[tokio::test]
async fn proxy_requires_a_valid_token() {
    let h = harness().await;
    let (status, headers, _) = send(&h.app, get_req("/github")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers[header::WWW_AUTHENTICATE],
        format!("Bearer resource_metadata=\"{BASE}/.well-known/oauth-protected-resource/github\"")
    );
    let (status, headers, _) = send(&h.app, bearer("/github", "forged")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );
    assert!(
        h.fake.lock().unwrap().seen_uri.is_empty(),
        "nothing reached the upstream"
    );
    let (status, _, _) = send(&h.app, get_req("/unknown")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn proxy_refuses_paths_that_leave_the_route() {
    let h = harness().await;
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();
    for path in ["/github/../x", "/github/a/%2e%2e/x", "/github/a%2fb"] {
        let (status, _, _) = send(&h.app, bearer(path, access)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    let route = route_with_upstream("https://u.example/mcp/");
    assert_eq!(
        upstream_target(&route, "", None).as_ref().map(Url::as_str),
        Some("https://u.example/mcp/")
    );
    assert_eq!(
        upstream_target(&route, "/", None).as_ref().map(Url::as_str),
        Some("https://u.example/mcp/")
    );
    assert_eq!(
        upstream_target(&route, "", Some(""))
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/mcp/")
    );
    assert_eq!(
        upstream_target(&route, "/", Some(""))
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/mcp/")
    );
    assert_eq!(
        upstream_target(&route, "", Some("a=1"))
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/mcp/?a=1")
    );
    assert_eq!(
        upstream_target(&route, "/a", Some("q=1"))
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/mcp/a?q=1")
    );
    assert_eq!(
        upstream_target(&route, "/a", Some(""))
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/mcp/a")
    );

    let no_slash_route = route_with_upstream("https://u.example/stitch");
    assert_eq!(
        upstream_target(&no_slash_route, "", None)
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/stitch")
    );
    assert_eq!(
        upstream_target(&no_slash_route, "/", Some(""))
            .as_ref()
            .map(Url::as_str),
        Some("https://u.example/stitch")
    );

    let root_route = route_with_upstream("https://u.example");
    assert_eq!(upstream_target(&root_route, "@evil.example", None), None);
    assert_eq!(
        upstream_target(&root_route, "@evil.example", Some("a=1")),
        None
    );
    assert_eq!(upstream_target(&route, "\\x", None), None);
}

#[tokio::test]
async fn upstream_credential_rejection_is_not_an_oauth_challenge() {
    let h = harness().await;
    let t = tokens(&h).await;
    h.fake.lock().unwrap().upstream_status = 401;
    let (status, headers, _) = send(
        &h.app,
        bearer("/github", t["access_token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!headers.contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn refresh_rotates_and_reuse_is_refused() {
    let h = harness().await;
    let t = tokens(&h).await;
    let refresh = t["refresh_token"].as_str().unwrap();
    let pairs = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            None,
            &[
                pairs[0],
                pairs[1],
                ("client_id", "gemini"),
                ("client_secret", SECRET),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "client_secret_post works");
    let next: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_ne!(next["refresh_token"], t["refresh_token"]);
    let (status, _, _) = send(
        &h.app,
        form_req("/oauth/token", Some(("gemini", SECRET)), &pairs),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a used refresh token is refused"
    );
    let (status, _, _) = send(
        &h.app,
        bearer("/github", next["access_token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "reuse revoked the family");
}

#[tokio::test]
async fn token_endpoint_checks_client_code_and_pkce() {
    let h = harness().await;
    let back = login(&h, "").await;
    let code = param(&back, "code");
    let exchange = |secret: &'static str, verifier: &'static str, code: String| {
        form_req(
            "/oauth/token",
            Some(("gemini", secret)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", verifier),
            ],
        )
    };
    let (status, headers, body) = send(
        &h.app,
        exchange(
            "wrong-secret-wrong-secret-wrong-secret",
            VERIFIER,
            code.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("invalid_client"));
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));

    let (status, _, body) = send(
        &h.app,
        exchange(
            SECRET,
            "wrong-verifier-wrong-verifier-wrong-verifier-x",
            code.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_grant"));
    let (status, _, _) = send(&h.app, exchange(SECRET, VERIFIER, code)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the code was consumed by the failed attempt"
    );

    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[("grant_type", "password")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("unsupported_grant_type"));
}

#[tokio::test]
async fn authorize_refuses_unknown_redirects_and_clients_without_redirecting() {
    let h = harness().await;
    let bad = "/oauth/authorize?response_type=code&client_id=gemini&redirect_uri=https://evil.example/cb&state=x";
    let (status, headers, _) = send(&h.app, get_req(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!headers.contains_key(header::LOCATION));
    let (status, _, _) = send(
        &h.app,
        get_req(&authorize_uri("").replace("client_id=gemini", "client_id=other")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, headers, _) = send(
        &h.app,
        get_req(
            &authorize_uri("").replace("code_challenge_method=S256", "code_challenge_method=plain"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(param(&location(&headers), "error"), "invalid_request");
}

#[tokio::test]
async fn authorize_requires_valid_s256_pkce() {
    let h = harness().await;
    let redirect = form_urlencoded::byte_serialize(REDIRECT.as_bytes()).collect::<String>();
    let challenge = pkce_challenge(VERIFIER);
    let base = format!(
        "/oauth/authorize?response_type=code&client_id=gemini&redirect_uri={redirect}&state=pkce-st"
    );

    let invalid_cases = [
        ("omitted challenge and method", base.clone()),
        (
            "omitted challenge with S256",
            format!("{base}&code_challenge_method=S256"),
        ),
        (
            "empty challenge with S256",
            format!("{base}&code_challenge=&code_challenge_method=S256"),
        ),
        (
            "valid challenge without method",
            format!("{base}&code_challenge={challenge}"),
        ),
        (
            "valid challenge with empty method",
            format!("{base}&code_challenge={challenge}&code_challenge_method="),
        ),
        (
            "invalid short challenge with S256",
            format!("{base}&code_challenge=too-short&code_challenge_method=S256"),
        ),
        (
            "repeated code_challenge",
            format!(
                "{base}&code_challenge={challenge}&code_challenge={challenge}&code_challenge_method=S256"
            ),
        ),
        (
            "repeated code_challenge_method",
            format!(
                "{base}&code_challenge={challenge}&code_challenge_method=S256&code_challenge_method=S256"
            ),
        ),
    ];

    for (label, uri) in invalid_cases {
        let (status, headers, _) = send(&h.app, get_req(&uri)).await;
        assert_eq!(status, StatusCode::FOUND, "{label}");
        let loc = location(&headers);
        assert!(loc.as_str().starts_with(REDIRECT), "{label}: {loc}");
        assert_eq!(param(&loc, "error"), "invalid_request", "{label}");
        assert_eq!(param(&loc, "state"), "pkce-st", "{label}");
    }
}

#[tokio::test]
async fn token_endpoint_rejects_missing_or_invalid_code_verifier_and_consumes_code() {
    let h = harness().await;

    // 1. Omitted code_verifier is rejected with invalid_grant and consumes the code.
    let code = param(&login(&h, "").await, "code");
    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_grant"), "{body}");

    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("invalid_grant"),
        "code must be consumed: {body}"
    );

    // 2. Empty code_verifier is rejected with invalid_grant and consumes the code.
    let code = param(&login(&h, "").await, "code");
    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", ""),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_grant"), "{body}");

    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("invalid_grant"),
        "code must be consumed: {body}"
    );

    // 3. Repeated code_verifier is rejected with invalid_request.
    let code = param(&login(&h, "").await, "code");
    let (status, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
                ("code_verifier", VERIFIER),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_request"), "{body}");
}

#[tokio::test]
async fn only_the_allowed_owner_gets_a_code() {
    let h = harness().await;
    h.fake.lock().unwrap().email = "someone@example.com".into();
    let back = login(&h, "").await;
    assert_eq!(param(&back, "error"), "access_denied");
    assert!(param(&back, "code").is_empty());

    let h = harness().await;
    h.fake.lock().unwrap().allowed_by = "open".into();
    let back = login(&h, "").await;
    assert_eq!(param(&back, "error"), "access_denied");

    let (status, _, _) = send(
        &h.app,
        get_req("/oauth/callback?code=central-code&state=unknown"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_route_bound_token_works_on_every_route() {
    let h = harness().await;
    let back = login(
        &h,
        &format!(
            "&resource={}",
            form_urlencoded::byte_serialize(format!("{BASE}/github").as_bytes())
                .collect::<String>()
        ),
    )
    .await;
    let code = param(&back, "code");
    let (_, _, body) = send(
        &h.app,
        form_req(
            "/oauth/token",
            Some(("gemini", SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        ),
    )
    .await;
    let t: serde_json::Value = serde_json::from_str(&body).unwrap();
    let access = t["access_token"].as_str().unwrap();
    assert_eq!(
        send(&h.app, bearer("/github", access)).await.0,
        StatusCode::OK
    );
    // The connector reuses one token for every connector of this issuer (a 403 here broke Stitch).
    assert_eq!(
        send(&h.app, bearer("/stitch", access)).await.0,
        StatusCode::OK
    );
    {
        let f = h.fake.lock().unwrap();
        let seen = |k: &str| f.seen.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(seen("x-goog-api-key").as_deref(), Some("stitch-value"));
        assert_eq!(seen("authorization"), None);
    }

    let (status, headers, _) = send(
        &h.app,
        get_req(&authorize_uri("&resource=https://other.example/x")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(param(&location(&headers), "error"), "invalid_target");
}

#[tokio::test]
async fn revoke_ends_the_session() {
    let h = harness().await;
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();
    let (status, _, _) = send(
        &h.app,
        form_req(
            "/oauth/revoke",
            Some(("gemini", SECRET)),
            &[("token", access)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        send(&h.app, bearer("/github", access)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn metadata_documents() {
    let h = harness().await;
    let (status, _, body) = send(&h.app, get_req("/.well-known/oauth-authorization-server")).await;
    assert_eq!(status, StatusCode::OK);
    let m: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(m["issuer"], BASE);
    assert_eq!(m["token_endpoint"], format!("{BASE}/oauth/token"));
    assert_eq!(m["code_challenge_methods_supported"][0], "S256");

    let (status, _, body) = send(
        &h.app,
        get_req("/.well-known/oauth-protected-resource/github"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let m: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(m["resource"], format!("{BASE}/github"));
    assert_eq!(m["authorization_servers"][0], BASE);
    let (status, _, _) = send(
        &h.app,
        get_req("/.well-known/oauth-protected-resource/nope"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(send(&h.app, get_req("/healthz")).await.0, StatusCode::OK);
}

fn allowed_set(names: &[&str]) -> HashSet<String> {
    names.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn filters_tools_list_in_json_and_sse() {
    let allowed = allowed_set(&["list_issues", "get_commit"]);

    let json_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "tools": [
                {"name": "list_issues", "description": "ok"},
                {"name": "delete_repo", "description": "blocked"},
                {"name": "get_commit", "description": "ok"}
            ]
        }
    })
    .to_string();
    let filtered_json = filter_json_tools_list(json_body.as_bytes(), &allowed);
    let parsed: serde_json::Value = serde_json::from_slice(&filtered_json).unwrap();
    let names: Vec<&str> = parsed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["list_issues", "get_commit"]);

    let sse_body = format!("event: message\ndata: {json_body}\n\n");
    let filtered_sse =
        String::from_utf8(filter_sse_tools_list(sse_body.as_bytes(), &allowed)).unwrap();
    assert!(filtered_sse.starts_with("event: message\ndata: "));
    assert!(filtered_sse.contains("list_issues"));
    assert!(filtered_sse.contains("get_commit"));
    assert!(!filtered_sse.contains("delete_repo"));
}

#[tokio::test]
async fn allowed_tools_blocks_disallowed_call_and_filters_proxy_response() {
    let fake = Arc::new(Mutex::new(Fake {
        email: "owner@example.com".into(),
        allowed_by: "users".into(),
        ..Default::default()
    }));
    let (central, _) = fakes(fake.clone()).await;

    let upstream_fake = Arc::new(Mutex::new(Fake::default()));
    let uf = upstream_fake.clone();
    let upstream_router = Router::new().fallback(any(move |req: Request| {
        let f = uf.clone();
        async move {
            let bytes = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
            let req_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            f.lock().unwrap().seen_uri = req_json["method"].as_str().unwrap_or("").to_string();
            let body = if req_json["method"] == "tools/list" {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_json["id"],
                    "result": {
                        "tools": [
                            {"name": "list_issues"},
                            {"name": "dangerous_tool"}
                        ]
                    }
                })
                .to_string()
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_json["id"],
                    "result": {"content": [{"type": "text", "text": "ok"}]}
                })
                .to_string()
            };
            Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap()
        }
    }));
    let upstream_url = spawn(upstream_router).await;

    let mut cfg = config(&central, &upstream_url);
    cfg.routes.get_mut("github").unwrap().allowed_tools = Some(allowed_set(&["list_issues"]));
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    let h = Harness { app, fake };
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();

    // 1. tools/list is filtered
    let list_req = Request::builder()
        .method("POST")
        .uri("/github")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        ))
        .unwrap();
    let (st, _, body) = send(&h.app, list_req).await;
    assert_eq!(st, StatusCode::OK);
    let list_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list_json["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["result"]["tools"][0]["name"], "list_issues");

    // 2. tools/call for disallowed tool is blocked before upstream
    upstream_fake.lock().unwrap().seen_uri.clear();
    let bad_req = Request::builder()
        .method("POST")
        .uri("/github")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dangerous_tool"}}"#,
        ))
        .unwrap();
    let (st, _, body) = send(&h.app, bad_req).await;
    assert_eq!(st, StatusCode::OK);
    let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_json["error"]["code"], -32601);
    assert_eq!(err_json["error"]["message"], "Tool not allowed by gateway");
    assert!(upstream_fake.lock().unwrap().seen_uri.is_empty());

    // 3. tools/call for allowed tool reaches upstream
    let ok_req = Request::builder()
        .method("POST")
        .uri("/github")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_issues"}}"#,
        ))
        .unwrap();
    let (st, _, body) = send(&h.app, ok_req).await;
    assert_eq!(st, StatusCode::OK);
    let ok_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ok_json["result"]["content"][0]["text"], "ok");
    assert_eq!(upstream_fake.lock().unwrap().seen_uri, "tools/call");
}

#[test]
fn filters_batched_json_and_multiline_sse_tools_list() {
    let allowed = allowed_set(&["list_issues", "get_commit"]);

    // 1. JSON batch array containing tools/list and non-tools/list items
    let batch_json = json!([
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {"name": "list_issues"},
                    {"name": "delete_repo"}
                ]
            }
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {"ok": true}
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "tools": [
                    {"name": "dangerous_tool"},
                    {"name": "get_commit"}
                ]
            }
        }
    ])
    .to_string();
    let filtered_batch = filter_json_tools_list(batch_json.as_bytes(), &allowed);
    let parsed: serde_json::Value = serde_json::from_slice(&filtered_batch).unwrap();
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(arr[0]["result"]["tools"][0]["name"], "list_issues");
    assert_eq!(arr[1]["result"]["ok"], true);
    assert_eq!(arr[2]["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(arr[2]["result"]["tools"][0]["name"], "get_commit");

    // 2. Multi-line SSE event with LF line endings
    let multiline_sse = concat!(
        ": ping\n\n",
        "event: message\n",
        "id: evt-1\n",
        "data: {\n",
        "data:   \"jsonrpc\": \"2.0\",\n",
        "data:   \"id\": 10,\n",
        "data:   \"result\": {\n",
        "data:     \"tools\": [\n",
        "data:       {\"name\": \"list_issues\"},\n",
        "data:       {\"name\": \"delete_repo\"}\n",
        "data:     ]\n",
        "data:   }\n",
        "data: }\n",
        "\n",
    );
    let filtered_sse =
        String::from_utf8(filter_sse_tools_list(multiline_sse.as_bytes(), &allowed)).unwrap();
    assert!(filtered_sse.starts_with(": ping\n\nevent: message\nid: evt-1\ndata: "));
    assert!(filtered_sse.contains("list_issues"));
    assert!(!filtered_sse.contains("delete_repo"));
    assert!(filtered_sse.ends_with("\n\n"));

    // 3. Multi-line SSE event with CRLF line endings and batch JSON array payload (no trailing blank line)
    let crlf_sse = concat!(
        "event: message\r\n",
        "data: [{\"jsonrpc\":\"2.0\",\"id\":11,\r\n",
        "data: \"result\":{\"tools\":[{\"name\":\"get_commit\"},{\"name\":\"delete_repo\"}]}}]\r\n",
    );
    let filtered_crlf =
        String::from_utf8(filter_sse_tools_list(crlf_sse.as_bytes(), &allowed)).unwrap();
    assert!(filtered_crlf.starts_with("event: message\r\ndata: "));
    assert!(filtered_crlf.contains("get_commit"));
    assert!(!filtered_crlf.contains("delete_repo"));
    assert!(filtered_crlf.ends_with("\r\n"));
}

#[tokio::test]
async fn allowed_tools_enforces_fail_closed_batch_and_sse_in_proxy() {
    let fake = Arc::new(Mutex::new(Fake {
        email: "owner@example.com".into(),
        allowed_by: "users".into(),
        ..Default::default()
    }));
    let (central, _) = fakes(fake.clone()).await;

    let upstream_hits = Arc::new(Mutex::new(0usize));
    let uh = upstream_hits.clone();
    let upstream_router = Router::new().fallback(any(move |req: Request| {
        let hits = uh.clone();
        async move {
            *hits.lock().unwrap() += 1;
            let sse_mode = req
                .headers()
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("text/event-stream"));
            let bytes = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
            let Ok(req_json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                return Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(Body::from("raw-passthrough"))
                    .unwrap();
            };

            let respond_one = |item: &serde_json::Value| {
                if item["method"] == "tools/list" {
                    json!({
                        "jsonrpc": "2.0",
                        "id": item["id"],
                        "result": {
                            "tools": [
                                {"name": "list_issues"},
                                {"name": "other_tool"}
                            ]
                        }
                    })
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": item["id"],
                        "result": {"content": [{"type": "text", "text": "ok"}]}
                    })
                }
            };

            let resp_val = match &req_json {
                serde_json::Value::Array(items) => {
                    serde_json::Value::Array(items.iter().map(respond_one).collect())
                }
                _ => respond_one(&req_json),
            };

            if sse_mode {
                let pretty = serde_json::to_string_pretty(&resp_val).unwrap();
                let mut sse = String::from("event: message\r\n");
                for line in pretty.lines() {
                    sse.push_str("data: ");
                    sse.push_str(line);
                    sse.push_str("\r\n");
                }
                sse.push_str("\r\n");
                Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from(sse))
                    .unwrap()
            } else {
                Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(resp_val.to_string()))
                    .unwrap()
            }
        }
    }));
    let upstream_url = spawn(upstream_router).await;

    let mut cfg = config(&central, &upstream_url);
    cfg.routes.get_mut("github").unwrap().allowed_tools = Some(allowed_set(&["list_issues"]));
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    let h = Harness { app, fake };
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();

    let post_bytes = |uri: &str, payload: Vec<u8>, accept_sse: bool| {
        let mut b = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .header(header::CONTENT_TYPE, "application/json");
        if accept_sse {
            b = b.header(header::ACCEPT, "text/event-stream");
        }
        b.body(Body::from(payload)).unwrap()
    };

    // 1. Batched disallowed tools/call is blocked before reaching upstream
    let (st, _, body) = send(
        &h.app,
        post_bytes(
            "/github",
            br#"[{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"other_tool"}}]"#
                .to_vec(),
            false,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_json["id"], 2);
    assert_eq!(err_json["error"]["code"], -32601);
    assert_eq!(*upstream_hits.lock().unwrap(), 0);

    // 2. Mixed batch (allowed + disallowed tools/call) is blocked before reaching upstream
    let (st, _, body) = send(
        &h.app,
        post_bytes(
            "/github",
            br#"[{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_issues"}},{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"other_tool"}}]"#
                .to_vec(),
            false,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_json["id"], 11);
    assert_eq!(err_json["error"]["code"], -32601);
    assert_eq!(*upstream_hits.lock().unwrap(), 0);

    // 3. Fail-closed HTTP 400 on BOM, malformed JSON, invalid UTF-8, empty/nested/non-object batches, primitives
    let mut bom_payload = b"\xef\xbb\xbf".to_vec();
    bom_payload.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"other_tool"}}"#,
    );
    let bad_bodies: Vec<(&str, Vec<u8>)> = vec![
        ("utf8-bom", bom_payload),
        ("invalid-utf8", vec![0xff, 0xfe, 0xfd]),
        ("malformed-json", br#"{"jsonrpc":"2.0""#.to_vec()),
        ("empty-array", b"[]".to_vec()),
        (
            "nested-array",
            br#"[[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other_tool"}}]]"#
                .to_vec(),
        ),
        (
            "non-object-in-batch",
            br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}, 42]"#.to_vec(),
        ),
        ("top-level-primitive", b"\"hello\"".to_vec()),
        (
            "non-string-method",
            br#"{"jsonrpc":"2.0","id":1,"method":123}"#.to_vec(),
        ),
    ];
    for (label, payload) in bad_bodies {
        let (st, _, _) = send(&h.app, post_bytes("/github", payload, false)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {label}");
    }
    assert_eq!(
        *upstream_hits.lock().unwrap(),
        0,
        "none of the rejected requests should reach upstream"
    );

    // 4. Batched tools/list JSON response is filtered
    let (st, _, body) = send(
        &h.app,
        post_bytes(
            "/github",
            br#"[{"jsonrpc":"2.0","id":3,"method":"tools/list"}]"#.to_vec(),
            false,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let arr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let tools = arr[0]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "list_issues");
    assert_eq!(*upstream_hits.lock().unwrap(), 1);

    // 5. Batched tools/list + allowed tools/call with multi-line CRLF SSE response is filtered
    let (st, _, body) = send(
        &h.app,
        post_bytes(
            "/github",
            br#"[{"jsonrpc":"2.0","id":5,"method":"tools/list"},{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_issues"}}]"#
                .to_vec(),
            true,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("list_issues"));
    assert!(!body.contains("other_tool"));
    assert_eq!(*upstream_hits.lock().unwrap(), 2);

    // 6. Route without allowed_tools remains unchanged (does not reject non-JSON POST body)
    let (st, _, body) = send(&h.app, post_bytes("/stitch", b"not-json".to_vec(), false)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "raw-passthrough");
    assert_eq!(*upstream_hits.lock().unwrap(), 3);
}

#[tokio::test]
async fn healthz_does_not_rewrite_tokens_and_returns_503_when_read_only() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let fake = Arc::new(Mutex::new(Fake::default()));
    let (central, upstream) = fakes(fake).await;
    let cfg = config(&central, &upstream);
    let data_dir = cfg.data_dir.clone();
    let mut store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    store.set_health_ttl(Duration::from_millis(50));
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));

    let tokens_path = format!("{data_dir}/tokens.json");
    let initial_inode = std::fs::metadata(&tokens_path).unwrap().ino();

    // Repeated and concurrent /healthz requests all return 200 OK without rewriting tokens.json.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let app = app.clone();
        handles.push(tokio::spawn(async move {
            send(&app, get_req("/healthz")).await
        }));
    }
    for h in handles {
        let (st, _, body) = h.await.unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "ok\n");
    }
    assert_eq!(
        std::fs::metadata(&tokens_path).unwrap().ino(),
        initial_inode,
        "tokens.json inode must not change on /healthz"
    );

    // Wait for TTL expiry and hit /healthz again — still no tokens.json rewrite.
    tokio::time::sleep(Duration::from_millis(70)).await;
    let (st, _, body) = send(&app, get_req("/healthz")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "ok\n");
    assert_eq!(
        std::fs::metadata(&tokens_path).unwrap().ino(),
        initial_inode
    );

    // Make data_dir read-only; once TTL expires, /healthz returns 503 Service Unavailable.
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    tokio::time::sleep(Duration::from_millis(70)).await;
    let (st, _, body) = send(&app, get_req("/healthz")).await;
    // Restore permissions before asserting so cleanup always succeeds.
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "store unavailable\n");

    // Once writable again and TTL expires, /healthz recovers to 200 OK.
    tokio::time::sleep(Duration::from_millis(70)).await;
    let (st, _, body) = send(&app, get_req("/healthz")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "ok\n");
    assert_eq!(
        std::fs::metadata(&tokens_path).unwrap().ino(),
        initial_inode
    );
}

#[tokio::test]
async fn authorize_returns_503_with_retry_after_when_flows_are_full() {
    use crate::store::MAX_FLOWS;

    let h = harness().await;
    let mut first_flow_id = String::new();
    for i in 0..MAX_FLOWS {
        let (st, headers, _) = send(&h.app, get_req(&authorize_uri(""))).await;
        assert_eq!(st, StatusCode::FOUND, "flow {i} should be accepted");
        if i == 0 {
            first_flow_id = param(&location(&headers), "state");
            assert!(!first_flow_id.is_empty());
        }
    }

    // Next authorize request must be rejected with 503 Service Unavailable and Retry-After.
    let (st, headers, _) = send(&h.app, get_req(&authorize_uri(""))).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Consuming an existing flow via /oauth/callback frees one slot and preserves live flows.
    let (st, headers, _) = send(
        &h.app,
        get_req(&format!(
            "/oauth/callback?state={first_flow_id}&error=denied"
        )),
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(param(&location(&headers), "error"), "access_denied");

    // One new authorize request now succeeds; the next hits capacity again.
    let (st, _, _) = send(&h.app, get_req(&authorize_uri(""))).await;
    assert_eq!(st, StatusCode::FOUND);
    let (st, _, _) = send(&h.app, get_req(&authorize_uri(""))).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn callback_returns_temporarily_unavailable_when_codes_are_full() {
    use crate::store::MAX_CODES;

    let fake = Arc::new(Mutex::new(Fake {
        email: "Owner@Example.com".into(),
        allowed_by: "users".into(),
        ..Fake::default()
    }));
    let (central, upstream) = fakes(fake.clone()).await;
    let cfg = config(&central, &upstream);
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let expires_at = now_secs() + CODE_TTL;
    for _ in 0..MAX_CODES {
        assert!(
            store
                .put_code(Code {
                    redirect_uri: REDIRECT.into(),
                    code_challenge: pkce_challenge(VERIFIER),
                    resource: None,
                    scope: String::new(),
                    expires_at,
                })
                .is_some()
        );
    }
    let h = Harness {
        app: router(Arc::new(App {
            cfg,
            store,
            http: http_client(),
        })),
        fake,
    };

    let back = login(&h, "").await;
    assert!(back.as_str().starts_with(REDIRECT));
    assert_eq!(param(&back, "error"), "temporarily_unavailable");
    assert_eq!(param(&back, "state"), "st-1");
}

fn large_nested_arguments(items: usize) -> String {
    let mut s = String::with_capacity(items * 64);
    s.push_str(r#"{"nested":{"items":["#);
    for i in 0..items {
        if i > 0 {
            s.push(',');
        }
        s.push_str(r#"{"k":"val","arr":[1,2,3,true,null,{"deep":"data"}]}"#);
    }
    s.push_str("]}}");
    s
}

#[test]
fn check_allowed_tools_request_handles_large_args_ids_and_malformed_params() {
    let allowed = allowed_set(&["list_issues"]);
    let big_args = large_nested_arguments(4_000);

    // Allowed tools/call with large nested params.arguments
    let allowed_body = format!(
        r#"{{"jsonrpc":"2.0","id":"req-1","method":"tools/call","params":{{"arguments":{big_args},"name":"list_issues"}}}}"#
    );
    assert_eq!(
        check_allowed_tools_request(allowed_body.as_bytes(), &allowed),
        AllowlistCheck::Allow {
            filter_tools_list: false
        }
    );

    // Disallowed tools/call with large nested params.arguments and various id types
    let id_cases: Vec<(&str, &str, RpcId)> = vec![
        ("string", r#""req-str""#, RpcId::String("req-str".into())),
        ("u64", "42", RpcId::Number(42u64.into())),
        ("i64", "-7", RpcId::Number((-7i64).into())),
        (
            "f64",
            "1.5",
            RpcId::Number(serde_json::Number::from_f64(1.5).unwrap()),
        ),
        ("null", "null", RpcId::Null),
        ("bool", "true", RpcId::Null),
        ("array", r#"[1,{"a":[2,3]}]"#, RpcId::Null),
        ("object", r#"{"nested":{"k":"v"}}"#, RpcId::Null),
    ];
    for (label, id_json, expected_id) in id_cases {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":{id_json},"method":"tools/call","params":{{"name":"delete_repo","arguments":{big_args}}}}}"#
        );
        assert_eq!(
            check_allowed_tools_request(body.as_bytes(), &allowed),
            AllowlistCheck::DisallowedTool { id: expected_id },
            "id case {label}"
        );
    }

    // Missing id defaults to null
    let missing_id = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_repo"}}"#;
    assert_eq!(
        check_allowed_tools_request(missing_id.as_bytes(), &allowed),
        AllowlistCheck::DisallowedTool { id: RpcId::Null }
    );

    // Non-object params and missing params are denied as DisallowedTool
    let bad_params_cases = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":true}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":123}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"list_issues"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["list_issues",{"x":1}]}"#,
    ];
    for body in bad_params_cases {
        assert_eq!(
            check_allowed_tools_request(body.as_bytes(), &allowed),
            AllowlistCheck::DisallowedTool {
                id: RpcId::Number(1u64.into())
            },
            "params case: {body}"
        );
    }

    // Non-string params.name is denied as DisallowedTool
    let bad_name_cases = [
        r#"{"jsonrpc":"2.0","id":"n","method":"tools/call","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":"n","method":"tools/call","params":{"name":null}}"#,
        r#"{"jsonrpc":"2.0","id":"n","method":"tools/call","params":{"name":false}}"#,
        r#"{"jsonrpc":"2.0","id":"n","method":"tools/call","params":{"name":99}}"#,
        r#"{"jsonrpc":"2.0","id":"n","method":"tools/call","params":{"name":["list_issues"]}}"#,
        r#"{"jsonrpc":"2.0","id":"n","method":"tools/call","params":{"name":{"v":"list_issues"}}}"#,
    ];
    for body in bad_name_cases {
        assert_eq!(
            check_allowed_tools_request(body.as_bytes(), &allowed),
            AllowlistCheck::DisallowedTool {
                id: RpcId::String("n".into())
            },
            "name case: {body}"
        );
    }

    // Escaped "name" key is decoded properly
    let escaped_allowed =
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"\u006eame":"list_issues"}}"#;
    assert_eq!(
        check_allowed_tools_request(escaped_allowed.as_bytes(), &allowed),
        AllowlistCheck::Allow {
            filter_tools_list: false
        }
    );
    let escaped_denied =
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"\u006eame":"delete_repo"}}"#;
    assert_eq!(
        check_allowed_tools_request(escaped_denied.as_bytes(), &allowed),
        AllowlistCheck::DisallowedTool {
            id: RpcId::Number(1u64.into())
        }
    );

    // Duplicate params.name or null method fails closed as InvalidBody
    let dup_name = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues","name":"delete_repo"}}"#;
    assert_eq!(
        check_allowed_tools_request(dup_name.as_bytes(), &allowed),
        AllowlistCheck::InvalidBody
    );
    let null_method = r#"{"jsonrpc":"2.0","id":1,"method":null}"#;
    assert_eq!(
        check_allowed_tools_request(null_method.as_bytes(), &allowed),
        AllowlistCheck::InvalidBody
    );
    let missing_method = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
    assert_eq!(
        check_allowed_tools_request(missing_method.as_bytes(), &allowed),
        AllowlistCheck::Allow {
            filter_tools_list: false
        }
    );
}

#[tokio::test]
async fn allowed_tools_proxy_handles_large_args_ids_and_malformed_params() {
    let fake = Arc::new(Mutex::new(Fake {
        email: "owner@example.com".into(),
        allowed_by: "users".into(),
        ..Default::default()
    }));
    let (central, _) = fakes(fake.clone()).await;

    let upstream_hits = Arc::new(Mutex::new(0usize));
    let uh = upstream_hits.clone();
    let upstream_router = Router::new().fallback(any(move |req: Request| {
        let hits = uh.clone();
        async move {
            *hits.lock().unwrap() += 1;
            let bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();
            let body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"received_bytes": bytes.len()}
            })
            .to_string();
            Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap()
        }
    }));
    let upstream_url = spawn(upstream_router).await;

    let mut cfg = config(&central, &upstream_url);
    cfg.routes.get_mut("github").unwrap().allowed_tools = Some(allowed_set(&["list_issues"]));
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    let h = Harness { app, fake };
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();

    let post_json = |payload: String| {
        Request::builder()
            .method("POST")
            .uri("/github")
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload))
            .unwrap()
    };

    let big_args = large_nested_arguments(8_000);

    // 1. Disallowed tools/call with large nested arguments and string, numeric, missing, and non-scalar IDs
    let deny_cases: Vec<(String, serde_json::Value)> = vec![
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":"str-id","method":"tools/call","params":{{"arguments":{big_args},"name":"dangerous_tool"}}}}"#
            ),
            json!("str-id"),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{{"name":"dangerous_tool","arguments":{big_args}}}}}"#
            ),
            json!(77),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","method":"tools/call","params":{{"name":"dangerous_tool","arguments":{big_args}}}}}"#
            ),
            serde_json::Value::Null,
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":{{"bad":[1,2]}},"method":"tools/call","params":{{"name":"dangerous_tool","arguments":{big_args}}}}}"#
            ),
            serde_json::Value::Null,
        ),
        (
            r#"{"jsonrpc":"2.0","id":88,"method":"tools/call","params":["list_issues"]}"#
                .to_string(),
            json!(88),
        ),
        (
            r#"{"jsonrpc":"2.0","id":"bad-name","method":"tools/call","params":{"name":123}}"#
                .to_string(),
            json!("bad-name"),
        ),
    ];

    for (payload, expected_id) in deny_cases {
        let (st, _, body) = send(&h.app, post_json(payload)).await;
        assert_eq!(st, StatusCode::OK);
        let err: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err["jsonrpc"], "2.0");
        assert_eq!(err["id"], expected_id);
        assert_eq!(err["error"]["code"], -32601);
        assert_eq!(err["error"]["message"], "Tool not allowed by gateway");
    }
    assert_eq!(*upstream_hits.lock().unwrap(), 0);

    // 2. Allowed tools/call with large nested arguments forwards full payload to upstream
    let allowed_payload = format!(
        r#"{{"jsonrpc":"2.0","id":"ok-1","method":"tools/call","params":{{"arguments":{big_args},"name":"list_issues"}}}}"#
    );
    let expected_len = allowed_payload.len();
    let (st, _, body) = send(&h.app, post_json(allowed_payload)).await;
    assert_eq!(st, StatusCode::OK);
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["result"]["received_bytes"], expected_len);
    assert_eq!(*upstream_hits.lock().unwrap(), 1);
}

#[test]
fn sse_tools_filter_handles_chunk_splits_utf8_crlf_and_passthrough() {
    let allowed = allowed_set(&["list_issues"]);

    // Build an SSE stream exercising:
    // - leading comment + invalid UTF-8 comment line
    // - CRLF event with multi-byte UTF-8 ("🦀 日本語") in tool description
    // - non-JSON data line
    // - JSON data line without result.tools
    // - invalid UTF-8 data line
    // - trailing partial line at EOF without \n
    let mut payload = Vec::new();
    payload.extend_from_slice(b": keepalive\r\n");
    payload.extend_from_slice(b": bad-\xff\xfe-utf8\n");
    payload.extend_from_slice(
        concat!(
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[",
            "{\"name\":\"list_issues\",\"description\":\"🦀 日本語\"},",
            "{\"name\":\"delete_repo\",\"description\":\"blocked\"}",
            "]}}\r\n",
            "\r\n",
            "data: not-json-at-all\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}\n\n",
        )
        .as_bytes(),
    );
    payload.extend_from_slice(b"data: \xff\xfe\n\n");
    payload.extend_from_slice(
        br#"data: {"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"list_issues"},{"name":"secret"}]}}"#,
    );

    // Feed 1 byte at a time so every multi-byte UTF-8 sequence, \r\n, and JSON token is split.
    let mut filter = SseToolsFilter::new(allowed, 64 * 1024);
    let mut out = Vec::new();
    for b in &payload {
        filter.push_chunk(Bytes::copy_from_slice(&[*b])).unwrap();
        while let Some(chunk) = filter.pop_ready() {
            out.extend_from_slice(&chunk);
        }
    }
    filter.finish().unwrap();
    while let Some(chunk) = filter.pop_ready() {
        out.extend_from_slice(&chunk);
    }

    assert!(out.starts_with(b": keepalive\r\n: bad-\xff\xfe-utf8\nevent: message\r\ndata: "));
    assert!(
        out.windows(b"data: \xff\xfe\n\n".len())
            .any(|w| w == b"data: \xff\xfe\n\n")
    );

    let lossy = String::from_utf8_lossy(&out);
    assert!(
        lossy.contains("🦀 日本語"),
        "multi-byte UTF-8 preserved: {lossy}"
    );
    assert!(lossy.contains("list_issues"));
    assert!(!lossy.contains("delete_repo"));
    assert!(!lossy.contains("secret"));
    assert!(lossy.contains("data: not-json-at-all\n\n"));
    assert!(lossy.contains(r#"data: {"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#));
    assert!(lossy.contains("\r\n\r\n"), "CRLF event boundary preserved");
    assert!(
        !lossy.ends_with('\n'),
        "trailing partial line without newline preserves empty EOL"
    );
}

#[test]
fn sse_tools_filter_enforces_line_and_event_buffer_limits() {
    let allowed = allowed_set(&["list_issues"]);

    // 1. Single line exceeding limit without newline aborts immediately.
    let mut f = SseToolsFilter::new(allowed.clone(), 32);
    let err = f.push_chunk(Bytes::from(vec![b'a'; 33])).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 2. Multi-line event whose combined data lines exceed limit aborts immediately.
    let mut f = SseToolsFilter::new(allowed.clone(), 40);
    f.push_chunk(Bytes::from_static(b"data: 01234567890123456789\n"))
        .unwrap(); // 27 bytes
    let err = f
        .push_chunk(Bytes::from_static(b"data: 01234567890123456789\n"))
        .unwrap_err(); // 54 > 40
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 3. Event right at the limit followed by CRLF blank line flushes and resets budget.
    let line = b"data: 01234567890123456789\r\n"; // 28 bytes
    let mut f = SseToolsFilter::new(allowed, line.len());
    for _ in 0..5 {
        f.push_chunk(Bytes::from_static(line)).unwrap();
        f.push_chunk(Bytes::from_static(b"\r\n")).unwrap();
        let mut emitted = Vec::new();
        while let Some(c) = f.pop_ready() {
            emitted.extend_from_slice(&c);
        }
        assert_eq!(emitted, [line.as_slice(), b"\r\n"].concat());
    }
    f.finish().unwrap();
}

#[tokio::test]
async fn sse_tools_list_streams_incrementally_before_upstream_eof() {
    struct ReceiverStream(tokio::sync::mpsc::Receiver<Result<Bytes, io::Error>>);

    impl Stream for ReceiverStream {
        type Item = Result<Bytes, io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    let fake = Arc::new(Mutex::new(Fake {
        email: "owner@example.com".into(),
        allowed_by: "users".into(),
        ..Default::default()
    }));
    let (central, _) = fakes(fake.clone()).await;

    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_up = gate.clone();
    let upstream_router = Router::new().fallback(any(move |_req: Request| {
        let gate = gate_up.clone();
        async move {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let first_event = concat!(
                    "event: message\n",
                    "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[",
                    "{\"name\":\"list_issues\"},{\"name\":\"delete_repo\"}]}}\n\n",
                );
                let _ = tx.send(Ok(Bytes::from_static(first_event.as_bytes()))).await;
                // Keep the SSE stream open until the test explicitly releases it after verifying TTFB.
                gate.notified().await;
                let second_event = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"done\":true}}\n\n";
                let _ = tx
                    .send(Ok(Bytes::from_static(second_event.as_bytes())))
                    .await;
            });
            Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(ReceiverStream(rx)))
                .unwrap()
        }
    }));
    let upstream_url = spawn(upstream_router).await;

    let mut cfg = config(&central, &upstream_url);
    cfg.routes.get_mut("github").unwrap().allowed_tools = Some(allowed_set(&["list_issues"]));
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    let h = Harness {
        app: app.clone(),
        fake,
    };
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap().to_string();

    // Serve the gateway on a real local TCP socket so we test true HTTP streaming.
    let gateway_url = spawn(app).await;
    let client = http_client();
    let mut resp = client
        .post(format!("{gateway_url}/github"))
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // First filtered event must arrive immediately BEFORE we release the upstream gate.
    let mut first_buf = String::new();
    while !first_buf.contains("\n\n") {
        let chunk = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
            .await
            .expect("first SSE event must arrive before upstream EOF")
            .unwrap()
            .expect("stream must not close before first event");
        first_buf.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    assert!(first_buf.contains("event: message\n"));
    assert!(first_buf.contains("list_issues"));
    assert!(!first_buf.contains("delete_repo"));

    // Release upstream to send the second event and close cleanly.
    gate.notify_one();
    let mut rest = String::new();
    while let Some(chunk) = resp.chunk().await.unwrap() {
        rest.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    assert!(rest.contains(r#""done":true"#));
}

#[tokio::test]
async fn tools_list_response_limits_enforce_502_on_json_and_abort_sse_stream() {
    struct ChunkStream(VecDeque<Bytes>);

    impl Stream for ChunkStream {
        type Item = Result<Bytes, io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.0.pop_front().map(Ok))
        }
    }

    let fake = Arc::new(Mutex::new(Fake {
        email: "owner@example.com".into(),
        allowed_by: "users".into(),
        ..Default::default()
    }));
    let (central, _) = fakes(fake.clone()).await;

    let upstream_router = Router::new().fallback(any(|req: Request| async move {
        let mode = req
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        match mode.as_str() {
            "big-json-cl" => {
                // Known Content-Length > TOOLS_LIST_RESPONSE_LIMIT.
                let body = vec![b' '; TOOLS_LIST_RESPONSE_LIMIT + 1];
                Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap()
            }
            "big-json-chunked" => {
                // Chunked JSON response without Content-Length exceeding TOOLS_LIST_RESPONSE_LIMIT.
                let mut chunks = VecDeque::new();
                let chunk = Bytes::from(vec![b' '; 1024 * 1024]);
                for _ in 0..9 {
                    chunks.push_back(chunk.clone());
                }
                Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from_stream(ChunkStream(chunks)))
                    .unwrap()
            }
            "big-sse-line" => {
                // Single SSE data: line exceeding TOOLS_LIST_RESPONSE_LIMIT.
                let mut chunks = VecDeque::new();
                chunks.push_back(Bytes::from_static(b"data: "));
                let chunk = Bytes::from(vec![b'x'; 1024 * 1024]);
                for _ in 0..9 {
                    chunks.push_back(chunk.clone());
                }
                chunks.push_back(Bytes::from_static(b"\n\n"));
                Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from_stream(ChunkStream(chunks)))
                    .unwrap()
            }
            _ => Response::builder().status(400).body(Body::empty()).unwrap(),
        }
    }));
    let upstream_url = spawn(upstream_router).await;

    let mut cfg = config(&central, &upstream_url);
    cfg.routes.get_mut("github").unwrap().allowed_tools = Some(allowed_set(&["list_issues"]));
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    let h = Harness {
        app: app.clone(),
        fake,
    };
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    let gateway_url = spawn(app).await;
    let client = http_client();

    // 1. Oversized JSON with Content-Length returns 502 Bad Gateway.
    let resp = client
        .post(format!("{gateway_url}/github"))
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("mcp-session-id", "big-json-cl")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    // 2. Oversized chunked JSON without Content-Length returns 502 Bad Gateway.
    let resp = client
        .post(format!("{gateway_url}/github"))
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("mcp-session-id", "big-json-chunked")
        .body(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    // 3. Oversized SSE line aborts the response stream with an error.
    let resp = client
        .post(format!("{gateway_url}/github"))
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("mcp-session-id", "big-sse-line")
        .body(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_res = resp.bytes().await;
    assert!(
        body_res.is_err(),
        "oversized SSE line must abort the stream with an error"
    );
}

#[tokio::test]
async fn empty_allowlist_blocks_all_calls_and_filters_to_empty_while_none_passes_through() {
    let fake = Arc::new(Mutex::new(Fake {
        email: "owner@example.com".into(),
        allowed_by: "users".into(),
        ..Default::default()
    }));
    let (central, _) = fakes(fake.clone()).await;

    let upstream_hits = Arc::new(Mutex::new(0usize));
    let uh = upstream_hits.clone();
    let upstream_router = Router::new().fallback(any(move |req: Request| {
        let hits = uh.clone();
        async move {
            *hits.lock().unwrap() += 1;
            let bytes = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
            let req_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let body = if req_json["method"] == "tools/list" {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_json["id"],
                    "result": {
                        "tools": [
                            {"name": "list_issues"},
                            {"name": "delete_repo"}
                        ]
                    }
                })
                .to_string()
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_json["id"],
                    "result": {"ok": true}
                })
                .to_string()
            };
            Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap()
        }
    }));
    let upstream_url = spawn(upstream_router).await;

    let mut cfg = config(&central, &upstream_url);
    cfg.routes.get_mut("github").unwrap().allowed_tools = Some(HashSet::new());
    cfg.routes.get_mut("stitch").unwrap().allowed_tools = None;
    let store = Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl).unwrap();
    let app = router(Arc::new(App {
        cfg,
        store,
        http: http_client(),
    }));
    let h = Harness { app, fake };
    let t = tokens(&h).await;
    let access = t["access_token"].as_str().unwrap();

    let post_rpc = |uri: &str, body: &str| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    // 1. Empty allowlist blocks tools/call before reaching upstream.
    let (st, _, body) = send(
        &h.app,
        post_rpc(
            "/github",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues"}}"#,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"]["code"], -32601);
    assert_eq!(*upstream_hits.lock().unwrap(), 0);

    // 2. Empty allowlist filters tools/list to an empty array (JSON and SSE).
    let (st, _, body) = send(
        &h.app,
        post_rpc(
            "/github",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(list["result"]["tools"].as_array().unwrap().is_empty());
    assert_eq!(*upstream_hits.lock().unwrap(), 1);

    let sse = concat!(
        "event: message\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"list_issues\"}]}}\n\n",
    );
    let filtered_sse =
        String::from_utf8(filter_sse_tools_list(sse.as_bytes(), &HashSet::new())).unwrap();
    assert!(filtered_sse.contains(r#""tools":[]"#));

    // 3. Route with allowed_tools = None passes through both tools/call and tools/list unfiltered.
    let (st, _, body) = send(
        &h.app,
        post_rpc(
            "/stitch",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_repo"}}"#,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ok: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ok["result"]["ok"], true);

    let (st, _, body) = send(
        &h.app,
        post_rpc(
            "/stitch",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 2);
    assert_eq!(*upstream_hits.lock().unwrap(), 3);
}

#[test]
fn filter_tools_value_preserves_order_on_large_catalog() {
    let tools: Vec<serde_json::Value> = (0..2_000)
        .map(|i| json!({"name": format!("tool_{i:04}"), "description": "desc"}))
        .collect();
    let allowed: HashSet<String> = (0..2_000)
        .step_by(4)
        .map(|i| format!("tool_{i:04}"))
        .collect();
    assert_eq!(allowed.len(), 500);

    let mut payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "tools": tools }
    });
    assert!(filter_tools_value(&mut payload, &allowed));

    let kept: Vec<&str> = payload["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    let expected: Vec<String> = (0..2_000)
        .step_by(4)
        .map(|i| format!("tool_{i:04}"))
        .collect();
    assert_eq!(kept.len(), 500);
    assert_eq!(
        kept,
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
}
