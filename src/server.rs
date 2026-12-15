//! HTTP surface: OAuth 2.0 authorization server for one confidential client (the MCP connector),
//! login delegated to Central Auth, and the credential-adding reverse proxy for each route.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use axum::routing::{any, get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;
use url::{Url, form_urlencoded};

use crate::config::{Config, Route};
use crate::store::{CODE_TTL, Code, FLOW_TTL, Flow, Issued, Store, StoreError};
use crate::util::{
    ct_eq, log_line, loggable, now_secs, pkce_challenge, random_token, valid_pkce_value,
};

const FORM_LIMIT: usize = 16 * 1024;
const PROXY_BODY_LIMIT: usize = 8 * 1024 * 1024;
const TOOLS_LIST_RESPONSE_LIMIT: usize = PROXY_BODY_LIMIT;
/// Request headers passed to the upstream MCP server. Everything else (the connector's
/// `Authorization`, cookies, forwarding headers) is dropped.
const FORWARD_REQUEST: &[&str] = &[
    "accept",
    "content-type",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
];
const FORWARD_RESPONSE: &[&str] = &[
    "content-type",
    "mcp-session-id",
    "cache-control",
    "retry-after",
];

pub struct App {
    pub cfg: Config,
    pub store: Store,
    pub http: reqwest::Client,
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        // Never follow a redirect: it could carry a route credential to another host.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("mcp-gateway")
        .build()
        .expect("the HTTP client builds with static settings")
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/.well-known/oauth-protected-resource", get(pr_metadata))
        .route(
            "/.well-known/oauth-protected-resource/{route}",
            get(pr_metadata),
        )
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/callback", get(callback))
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route("/{route}", any(proxy))
        .route("/{route}/{*rest}", any(proxy))
        .fallback(not_found)
        .with_state(app)
}

// ---- small response helpers ----

fn text(status: StatusCode, body: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(format!("{body}\n")))
        .unwrap()
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::PRAGMA, "no-cache")
        .body(Body::from(value.to_string()))
        .unwrap()
}

fn oauth_error(status: StatusCode, code: &str) -> Response {
    json_response(status, json!({ "error": code }))
}

fn redirect(location: &str) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .unwrap()
}

/// `base` with `pairs` appended to its query (keeps a query the base already has).
fn with_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut u = match Url::parse(base) {
        Ok(u) => u,
        Err(_) => return base.to_string(),
    };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in pairs {
            if !v.is_empty() {
                q.append_pair(k, v);
            }
        }
    }
    u.to_string()
}

fn parse_pairs(raw: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// The single value of `key`; a repeated parameter is treated as invalid (RFC 6749 3.1).
fn single<'a>(pairs: &'a [(String, String)], key: &str) -> Result<&'a str, ()> {
    let mut found = pairs.iter().filter(|(k, _)| k == key);
    match (found.next(), found.next()) {
        (None, _) => Ok(""),
        (Some((_, v)), None) => Ok(v.as_str()),
        _ => Err(()),
    }
}

// ---- metadata ----

async fn health(State(app): State<Arc<App>>) -> Response {
    if app.store.writable().await {
        text(StatusCode::OK, "ok")
    } else {
        text(StatusCode::SERVICE_UNAVAILABLE, "store unavailable")
    }
}

async fn as_metadata(State(app): State<Arc<App>>) -> Response {
    let b = &app.cfg.base_url;
    let auth_methods = ["client_secret_basic", "client_secret_post"];
    json_response(
        StatusCode::OK,
        json!({
            "issuer": b,
            "authorization_endpoint": format!("{b}/oauth/authorize"),
            "token_endpoint": format!("{b}/oauth/token"),
            "revocation_endpoint": format!("{b}/oauth/revoke"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": auth_methods,
            "revocation_endpoint_auth_methods_supported": auth_methods,
            "code_challenge_methods_supported": ["S256"],
        }),
    )
}

async fn pr_metadata(State(app): State<Arc<App>>, req: Request) -> Response {
    let b = &app.cfg.base_url;
    let route = req
        .uri()
        .path()
        .strip_prefix("/.well-known/oauth-protected-resource")
        .unwrap_or("")
        .trim_matches('/');
    let resource = if route.is_empty() {
        b.clone()
    } else if app.cfg.routes.contains_key(route) {
        format!("{b}/{route}")
    } else {
        return text(StatusCode::NOT_FOUND, "unknown route");
    };
    json_response(
        StatusCode::OK,
        json!({
            "resource": resource,
            "authorization_servers": [b],
            "bearer_methods_supported": ["header"],
        }),
    )
}

/// RFC 8707 `resource`: empty or the gateway origin means every route; `<base>/<route>[/...]`
/// binds the token to that route. Anything else is refused.
fn parse_resource(cfg: &Config, raw: &str) -> Result<Option<String>, ()> {
    let raw = raw.trim_end_matches('/');
    if raw.is_empty() || raw == cfg.base_url {
        return Ok(None);
    }
    let rest = raw
        .strip_prefix(cfg.base_url.as_str())
        .and_then(|r| r.strip_prefix('/'))
        .ok_or(())?;
    let name = rest.split('/').next().unwrap_or("");
    if cfg.routes.contains_key(name) {
        Ok(Some(name.to_string()))
    } else {
        Err(())
    }
}

// ---- authorization endpoint ----

async fn authorize(State(app): State<Arc<App>>, req: Request) -> Response {
    let q = parse_pairs(req.uri().query().unwrap_or(""));
    let cfg = &app.cfg;
    let get = |k: &str| single(&q, k);
    let (Ok(client_id), Ok(redirect_uri)) = (get("client_id"), get("redirect_uri")) else {
        return text(StatusCode::BAD_REQUEST, "invalid request");
    };
    if !ct_eq(client_id, &cfg.client_id) {
        log_line(format!(
            "authorize refused: unknown client_id=\"{}\"",
            loggable(client_id, 128)
        ));
        return text(StatusCode::BAD_REQUEST, "unknown client");
    }
    if !cfg.redirect_uris.iter().any(|u| u == redirect_uri) {
        // This line is how the connector's real redirect URI is found: add it to OAUTH_REDIRECT_URIS.
        log_line(format!(
            "authorize refused: unregistered redirect_uri=\"{}\" (add it to OAUTH_REDIRECT_URIS to allow it)",
            loggable(redirect_uri, 512)
        ));
        return text(StatusCode::BAD_REQUEST, "redirect_uri is not registered");
    }
    // From here on errors go back to the connector (RFC 6749 4.1.2.1).
    let state = get("state").unwrap_or("");
    let back = |code: &str| {
        redirect(&with_query(
            redirect_uri,
            &[("error", code), ("state", state)],
        ))
    };
    let (Ok(response_type), Ok(state_ok), Ok(challenge), Ok(method), Ok(resource), Ok(scope)) = (
        get("response_type"),
        get("state"),
        get("code_challenge"),
        get("code_challenge_method"),
        get("resource"),
        get("scope"),
    ) else {
        return back("invalid_request");
    };
    if response_type != "code" {
        return back("unsupported_response_type");
    }
    if state_ok.len() > 1024 || scope.len() > 512 {
        return back("invalid_request");
    }
    if method != "S256" || !valid_pkce_value(challenge) {
        return back("invalid_request");
    }
    let code_challenge = challenge.to_string();
    let Ok(resource) = parse_resource(cfg, resource) else {
        return back("invalid_target");
    };

    let verifier = random_token(32);
    let Some(flow_id) = app.store.put_flow(Flow {
        redirect_uri: redirect_uri.to_string(),
        state: state_ok.to_string(),
        code_challenge,
        resource,
        scope: scope.to_string(),
        central_verifier: verifier.clone(),
        expires_at: now_secs() + FLOW_TTL,
    }) else {
        log_line("authorize refused: pending flow capacity reached");
        let mut resp = text(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many pending logins; try again later",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    };
    redirect(&with_query(
        &format!("{}/authorize", cfg.central_auth_url),
        &[
            ("client_id", &cfg.central_client_id),
            ("redirect_uri", &cfg.central_redirect_uri()),
            ("state", &flow_id),
            ("code_challenge", &pkce_challenge(&verifier)),
            ("code_challenge_method", "S256"),
        ],
    ))
}

/// The user fields this gateway reads from Central Auth's `/token` response.
#[derive(Deserialize)]
struct CentralUser {
    #[serde(default)]
    email: String,
    #[serde(default)]
    allowed_by: String,
}

async fn callback(State(app): State<Arc<App>>, req: Request) -> Response {
    let q = parse_pairs(req.uri().query().unwrap_or(""));
    let get = |k: &str| single(&q, k).unwrap_or("");
    let Some(flow) = app.store.take_flow(get("state"), now_secs()) else {
        return text(
            StatusCode::BAD_REQUEST,
            "this login expired or was already used; start the connection again",
        );
    };
    let back = |code: &str| {
        redirect(&with_query(
            &flow.redirect_uri,
            &[("error", code), ("state", &flow.state)],
        ))
    };
    if !get("error").is_empty() || get("code").is_empty() {
        log_line(format!(
            "callback: Central Auth returned error=\"{}\"",
            loggable(get("error"), 64)
        ));
        return back("access_denied");
    }

    let cfg = &app.cfg;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", cfg.central_client_id.as_str()),
        ("redirect_uri", &cfg.central_redirect_uri()),
        ("code", get("code")),
        ("code_verifier", flow.central_verifier.as_str()),
    ];
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let sent = app
        .http
        .post(format!("{}/token", cfg.central_auth_url))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .timeout(Duration::from_secs(15))
        .body(body)
        .send()
        .await;
    let user: CentralUser = match sent {
        Ok(r) if r.status().is_success() => match r
            .bytes()
            .await
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        {
            Ok(u) => u,
            Err(e) => {
                log_line(format!("callback: unreadable Central Auth response: {e}"));
                return back("server_error");
            }
        },
        Ok(r) => {
            log_line(format!(
                "callback: Central Auth /token answered {}",
                r.status()
            ));
            return back(if r.status() == StatusCode::FORBIDDEN {
                "access_denied"
            } else {
                "server_error"
            });
        }
        Err(e) => {
            log_line(format!("callback: Central Auth unreachable: {e}"));
            return back("server_error");
        }
    };
    let email = user.email.to_ascii_lowercase();
    if user.allowed_by != "users" || !cfg.allowed_emails.contains(&email) {
        log_line("callback: login refused (not an allowed user)");
        return back("access_denied");
    }

    let Some(code) = app.store.put_code(Code {
        redirect_uri: flow.redirect_uri.clone(),
        code_challenge: flow.code_challenge.clone(),
        resource: flow.resource.clone(),
        scope: flow.scope.clone(),
        expires_at: now_secs() + CODE_TTL,
    }) else {
        log_line("callback: authorization code capacity reached");
        return back("temporarily_unavailable");
    };
    log_line("callback: owner signed in, code issued");
    redirect(&with_query(
        &flow.redirect_uri,
        &[("code", &code), ("state", &flow.state)],
    ))
}

// ---- token and revocation endpoints ----

/// Client authentication by HTTP Basic (RFC 6749 2.3.1, form-encoded parts) or form fields.
fn client_authenticated(cfg: &Config, headers: &HeaderMap, form: &[(String, String)]) -> bool {
    let decode = |s: &str| {
        form_urlencoded::parse(format!("v={s}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    let (id, secret) = if let Some(basic) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
    {
        let Ok(raw) = STANDARD.decode(basic.trim()) else {
            return false;
        };
        let Ok(raw) = String::from_utf8(raw) else {
            return false;
        };
        let Some((id, secret)) = raw.split_once(':') else {
            return false;
        };
        (decode(id), decode(secret))
    } else {
        let (Ok(id), Ok(secret)) = (single(form, "client_id"), single(form, "client_secret"))
        else {
            return false;
        };
        (id.to_string(), secret.to_string())
    };
    // Evaluate both comparisons so the timing does not tell which part was wrong.
    let id_ok = ct_eq(&id, &cfg.client_id);
    let secret_ok = ct_eq(&secret, &cfg.client_secret);
    id_ok & secret_ok
}

async fn read_form(req: Request) -> Result<(HeaderMap, Vec<(String, String)>), Box<Response>> {
    let (parts, body) = req.into_parts();
    let ct = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.starts_with("application/x-www-form-urlencoded") {
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )));
    }
    let bytes = axum::body::to_bytes(body, FORM_LIMIT).await.map_err(|_| {
        Box::new(oauth_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
        ))
    })?;
    let raw = String::from_utf8(bytes.to_vec())
        .map_err(|_| Box::new(oauth_error(StatusCode::BAD_REQUEST, "invalid_request")))?;
    Ok((parts.headers, parse_pairs(&raw)))
}

fn invalid_client(headers: &HeaderMap) -> Response {
    let mut r = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    if headers.contains_key(header::AUTHORIZATION) {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"mcp-gateway\""),
        );
    }
    r
}

fn issued_response(app: &App, t: Issued) -> Response {
    let mut body = json!({
        "access_token": t.access_token,
        "token_type": "Bearer",
        "expires_in": app.cfg.access_ttl.as_secs(),
        "refresh_token": t.refresh_token,
    });
    if !t.scope.is_empty() {
        body["scope"] = json!(t.scope);
    }
    json_response(StatusCode::OK, body)
}

fn store_failure(e: StoreError) -> Response {
    match e {
        StoreError::InvalidGrant => oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        StoreError::Io(e) => {
            log_line(format!("token store write failed: {e}"));
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

async fn token(State(app): State<Arc<App>>, req: Request) -> Response {
    let (headers, form) = match read_form(req).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if !client_authenticated(&app.cfg, &headers, &form) {
        log_line("token refused: client authentication failed");
        return invalid_client(&headers);
    }
    let get = |k: &str| single(&form, k);
    let Ok(grant_type) = get("grant_type") else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let now = now_secs();
    match grant_type {
        "authorization_code" => {
            let (Ok(code), Ok(redirect_uri), Ok(verifier), Ok(resource)) = (
                get("code"),
                get("redirect_uri"),
                get("code_verifier"),
                get("resource"),
            ) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            let Some(c) = app.store.take_code(code, now) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            if c.redirect_uri != redirect_uri {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            if !valid_pkce_value(verifier) || !ct_eq(&pkce_challenge(verifier), &c.code_challenge) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            if !resource.is_empty() && parse_resource(&app.cfg, resource) != Ok(c.resource.clone())
            {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
            }
            match app.store.issue(c.resource, c.scope, now).await {
                Ok(t) => {
                    log_line("token: issued a new token family");
                    issued_response(&app, t)
                }
                Err(e) => store_failure(e),
            }
        }
        "refresh_token" => {
            let Ok(refresh) = get("refresh_token") else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            match app.store.refresh(refresh, now).await {
                Ok(t) => issued_response(&app, t),
                Err(e) => store_failure(e),
            }
        }
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    }
}

async fn revoke(State(app): State<Arc<App>>, req: Request) -> Response {
    let (headers, form) = match read_form(req).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if !client_authenticated(&app.cfg, &headers, &form) {
        return invalid_client(&headers);
    }
    let Ok(token) = single(&form, "token") else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    match app.store.revoke(token, now_secs()).await {
        Ok(()) => text(StatusCode::OK, ""),
        Err(e) => store_failure(e),
    }
}

// ---- proxy ----

fn unauthorized(app: &App, route: &str, presented: bool) -> Response {
    let meta = format!(
        "{}/.well-known/oauth-protected-resource/{route}",
        app.cfg.base_url
    );
    let challenge = if presented {
        format!("Bearer error=\"invalid_token\", resource_metadata=\"{meta}\"")
    } else {
        format!("Bearer resource_metadata=\"{meta}\"")
    };
    let mut r = text(StatusCode::UNAUTHORIZED, "authorization required");
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

/// `route.upstream` plus the request path below the route, or `None` when the path tries to leave it.
fn upstream_target(route: &Route, rest: &str, query: Option<&str>) -> Option<Url> {
    if rest.contains('\\')
        || rest.split('/').any(|seg| {
            let s = seg.to_ascii_lowercase();
            s == "." || s == ".." || s.contains("%2e") || s.contains("%2f") || s.contains("%5c")
        })
    {
        return None;
    }
    let query = query.filter(|q| !q.is_empty());
    let is_root = rest.is_empty() || rest == "/";
    if is_root && query.is_none() {
        return Some(route.upstream.clone());
    }
    let upstream = route.upstream.as_str();
    let mut target = if is_root {
        upstream.to_string()
    } else {
        format!("{}{rest}", upstream.trim_end_matches('/'))
    };
    if let Some(q) = query {
        target.push('?');
        target.push_str(q);
    }
    // Defense in depth: the parsed target must still be on the upstream host.
    let t = Url::parse(&target).ok()?;
    (t.origin() == route.upstream_origin).then_some(t)
}

async fn proxy(State(app): State<Arc<App>>, req: Request) -> Response {
    let started = Instant::now();
    let path = req.uri().path().to_string();
    let name = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let Some(route) = app.cfg.routes.get(&name) else {
        return not_found_path(&path);
    };

    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(bearer) = bearer.filter(|b| !b.is_empty()) else {
        log_line(format!(
            "proxy {} /{name} -> 401 (no bearer token)",
            req.method()
        ));
        return unauthorized(&app, &name, false);
    };
    let Some(rec) = app.store.access(bearer, now_secs()) else {
        log_line(format!(
            "proxy {} /{name} -> 401 (unknown or expired token)",
            req.method()
        ));
        return unauthorized(&app, &name, true);
    };
    // Every route belongs to the one owner and the one client. The Gemini connector reuses a token
    // across connectors of the same issuer (one bound to /github reaches /stitch), so a route
    // mismatch is logged and allowed instead of answered with 403.
    if let Some(bound) = rec.resource.as_deref().filter(|r| *r != name) {
        log_line(format!("proxy /{name}: accepted a token bound to /{bound}"));
    }

    let method = req.method().clone();
    if !matches!(method, Method::GET | Method::POST | Method::DELETE) {
        return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let rest = &path[1 + name.len()..];
    let Some(target) = upstream_target(route, rest, req.uri().query()) else {
        return text(StatusCode::BAD_REQUEST, "invalid path");
    };

    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, PROXY_BODY_LIMIT).await {
        Ok(b) => b,
        Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let mut filter_tools_list = false;
    if let Some(allowed) = route.allowed_tools.as_ref()
        && method == Method::POST
        && !body.is_empty()
    {
        match check_allowed_tools_request(&body, allowed) {
            AllowlistCheck::Allow {
                filter_tools_list: should_filter,
            } => {
                filter_tools_list = should_filter;
            }
            AllowlistCheck::DisallowedTool { id } => {
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32601,
                        "message": "Tool not allowed by gateway"
                    }
                })
                .to_string();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload))
                    .unwrap_or_else(|_| text(StatusCode::INTERNAL_SERVER_ERROR, "response error"));
            }
            AllowlistCheck::InvalidBody => {
                return text(StatusCode::BAD_REQUEST, "invalid JSON-RPC request");
            }
        }
    }
    let mut out = app.http.request(method.clone(), target);
    for name in FORWARD_REQUEST {
        if let Some(v) = parts.headers.get(*name) {
            out = out.header(*name, v.clone());
        }
    }
    for (k, v) in &route.extra_headers {
        out = out.header(k.as_str(), v.as_str());
    }
    out = out.header(route.header.as_str(), route.value.as_str());
    if !body.is_empty() {
        out = out.body(body);
    }

    let upstream = match out.send().await {
        Ok(r) => r,
        Err(e) => {
            log_line(format!(
                "proxy {method} /{name}: upstream error: {}",
                e.without_url()
            ));
            return text(StatusCode::BAD_GATEWAY, "upstream unreachable");
        }
    };
    let status = upstream.status();
    log_line(format!(
        "proxy {method} /{name} -> {} ({} ms)",
        status.as_u16(),
        started.elapsed().as_millis()
    ));
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        // The upstream rejected the gateway's own credential. Passing its 401 through would make
        // the connector restart OAuth against this gateway, which cannot fix it.
        return text(
            StatusCode::BAD_GATEWAY,
            "upstream rejected the gateway credential for this route",
        );
    }
    let mut resp = Response::builder().status(status.as_u16());
    for name in FORWARD_RESPONSE {
        if let Some(v) = upstream.headers().get(*name) {
            resp = resp.header(*name, v.clone());
        }
    }
    if filter_tools_list
        && status == StatusCode::OK
        && let Some(allowed) = route.allowed_tools.as_ref()
    {
        let content_type = upstream
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if content_type.contains("text/event-stream") {
            let stream = SseToolsFilterStream::new(
                upstream.bytes_stream(),
                allowed.clone(),
                TOOLS_LIST_RESPONSE_LIMIT,
            );
            return resp
                .body(Body::from_stream(stream))
                .unwrap_or_else(|_| text(StatusCode::BAD_GATEWAY, "bad upstream response"));
        }
        let raw = match read_bounded_response(upstream, TOOLS_LIST_RESPONSE_LIMIT).await {
            Ok(b) => b,
            Err(_) => return text(StatusCode::BAD_GATEWAY, "bad upstream response"),
        };
        let filtered = filter_json_tools_list(&raw, allowed);
        return resp
            .body(Body::from(filtered))
            .unwrap_or_else(|_| text(StatusCode::BAD_GATEWAY, "bad upstream response"));
    }
    resp.body(Body::from_stream(upstream.bytes_stream()))
        .unwrap_or_else(|_| text(StatusCode::BAD_GATEWAY, "bad upstream response"))
}

#[derive(Debug, PartialEq)]
enum AllowlistCheck {
    Allow { filter_tools_list: bool },
    DisallowedTool { id: RpcId },
    InvalidBody,
}

#[derive(Debug, Default, PartialEq)]
enum RpcId {
    #[default]
    Null,
    String(String),
    Number(serde_json::Number),
}

impl Serialize for RpcId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::String(s) => serializer.serialize_str(s),
            Self::Number(n) => n.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RpcId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RpcIdVisitor;

        impl<'de> Visitor<'de> for RpcIdVisitor {
            type Value = RpcId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value for JSON-RPC id")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcId::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcId::Null)
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(RpcId::Null)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(RpcId::Number(v.into()))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(RpcId::Number(v.into()))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(serde_json::Number::from_f64(v).map_or(RpcId::Null, RpcId::Number))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RpcId::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(RpcId::String(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RpcId::Null)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(RpcId::Null)
            }
        }

        deserializer.deserialize_any(RpcIdVisitor)
    }
}

#[derive(Default)]
enum RpcMethod {
    #[default]
    Missing,
    Valid(String),
}

impl<'de> Deserialize<'de> for RpcMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RpcMethodVisitor;

        impl Visitor<'_> for RpcMethodVisitor {
            type Value = RpcMethod;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-RPC method string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RpcMethod::Valid(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(RpcMethod::Valid(v))
            }
        }

        deserializer.deserialize_string(RpcMethodVisitor)
    }
}

struct RpcParamName(Option<String>);

impl<'de> Deserialize<'de> for RpcParamName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameVisitor;

        impl<'de> Visitor<'de> for NameVisitor {
            type Value = RpcParamName;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value for params.name")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcParamName(None))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcParamName(None))
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(RpcParamName(None))
            }

            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(RpcParamName(None))
            }

            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(RpcParamName(None))
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(RpcParamName(None))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RpcParamName(Some(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(RpcParamName(Some(v)))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RpcParamName(None))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(RpcParamName(None))
            }
        }

        deserializer.deserialize_any(NameVisitor)
    }
}

#[derive(Default)]
struct RpcParams {
    name: Option<String>,
}

impl<'de> Deserialize<'de> for RpcParams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        enum ParamsField {
            Name,
            Ignore,
        }

        impl<'de> Deserialize<'de> for ParamsField {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = ParamsField;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a params object field name")
                    }

                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        if v == "name" {
                            Ok(ParamsField::Name)
                        } else {
                            Ok(ParamsField::Ignore)
                        }
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct RpcParamsVisitor;

        impl<'de> Visitor<'de> for RpcParamsVisitor {
            type Value = RpcParams;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value for JSON-RPC params")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(RpcParams::default())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RpcParams::default())
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen_name = false;
                let mut name = None;
                while let Some(key) = map.next_key::<ParamsField>()? {
                    match key {
                        ParamsField::Name => {
                            if seen_name {
                                return Err(de::Error::duplicate_field("name"));
                            }
                            seen_name = true;
                            name = map.next_value::<RpcParamName>()?.0;
                        }
                        ParamsField::Ignore => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(RpcParams { name })
            }
        }

        deserializer.deserialize_any(RpcParamsVisitor)
    }
}

#[derive(Deserialize)]
struct RpcRequest {
    #[serde(default)]
    method: RpcMethod,
    #[serde(default)]
    params: RpcParams,
    #[serde(default)]
    id: RpcId,
}

enum RpcPayload {
    Single(RpcRequest),
    Batch(Vec<RpcRequest>),
}

impl<'de> Deserialize<'de> for RpcPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RpcPayloadVisitor;

        impl<'de> Visitor<'de> for RpcPayloadVisitor {
            type Value = RpcPayload;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-RPC request object or non-empty batch array")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                RpcRequest::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(RpcPayload::Single)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<RpcRequest>()? {
                    items.push(item);
                }
                Ok(RpcPayload::Batch(items))
            }
        }

        deserializer.deserialize_any(RpcPayloadVisitor)
    }
}

fn check_allowed_tools_request(body: &[u8], allowed: &HashSet<String>) -> AllowlistCheck {
    if body.starts_with(b"\xef\xbb\xbf") {
        return AllowlistCheck::InvalidBody;
    }
    let Ok(body_str) = std::str::from_utf8(body) else {
        return AllowlistCheck::InvalidBody;
    };
    let Ok(payload) = serde_json::from_str::<RpcPayload>(body_str) else {
        return AllowlistCheck::InvalidBody;
    };
    match payload {
        RpcPayload::Single(req) => check_allowed_tools_object(req, allowed),
        RpcPayload::Batch(items) => {
            if items.is_empty() {
                return AllowlistCheck::InvalidBody;
            }
            let mut filter_tools_list = false;
            for item in items {
                match check_allowed_tools_object(item, allowed) {
                    AllowlistCheck::Allow {
                        filter_tools_list: item_filters,
                    } => {
                        filter_tools_list |= item_filters;
                    }
                    other => return other,
                }
            }
            AllowlistCheck::Allow { filter_tools_list }
        }
    }
}

fn check_allowed_tools_object(item: RpcRequest, allowed: &HashSet<String>) -> AllowlistCheck {
    let rpc_method = match item.method {
        RpcMethod::Missing => None,
        RpcMethod::Valid(ref m) => Some(m.as_str()),
    };
    if rpc_method == Some("tools/call") {
        let tool_name = item.params.name.as_deref().unwrap_or("");
        if !allowed.contains(tool_name) {
            return AllowlistCheck::DisallowedTool { id: item.id };
        }
    } else if rpc_method == Some("tools/list") {
        return AllowlistCheck::Allow {
            filter_tools_list: true,
        };
    }
    AllowlistCheck::Allow {
        filter_tools_list: false,
    }
}

fn filter_tools_value(val: &mut serde_json::Value, allowed: &HashSet<String>) -> bool {
    match val {
        serde_json::Value::Array(items) => {
            let mut modified = false;
            for item in items {
                if filter_tools_value(item, allowed) {
                    modified = true;
                }
            }
            modified
        }
        serde_json::Value::Object(_) => {
            let Some(tools) = val
                .get_mut("result")
                .and_then(|r| r.get_mut("tools"))
                .and_then(|t| t.as_array_mut())
            else {
                return false;
            };
            tools.retain(|tool| {
                tool.get("name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|name| allowed.contains(name))
            });
            true
        }
        _ => false,
    }
}

async fn read_bounded_response(
    mut upstream: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, ()> {
    if let Some(len) = upstream.content_length()
        && len > limit as u64
    {
        return Err(());
    }
    let mut buf = Vec::new();
    while let Some(chunk) = upstream.chunk().await.map_err(|_| ())? {
        if chunk.len() > limit.saturating_sub(buf.len()) {
            return Err(());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn filter_json_tools_list(raw: &[u8], allowed: &HashSet<String>) -> Vec<u8> {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return raw.to_vec();
    };
    if filter_tools_value(&mut val, allowed) {
        serde_json::to_vec(&val).unwrap_or_else(|_| raw.to_vec())
    } else {
        raw.to_vec()
    }
}

fn split_line_ending(chunk: &str) -> (&str, &str) {
    if let Some(s) = chunk.strip_suffix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = chunk.strip_suffix('\n') {
        (s, "\n")
    } else {
        (chunk, "")
    }
}

fn filter_sse_json_payload(payload: &str, allowed: &HashSet<String>) -> Option<String> {
    let mut val = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    if !filter_tools_value(&mut val, allowed) {
        return None;
    }
    serde_json::to_string(&val).ok()
}

fn sse_limit_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "SSE response exceeded buffer limit",
    )
}

struct SseEventLine {
    raw: Bytes,
    eol_start: usize,
    data_start: Option<usize>,
}

struct SseToolsFilter {
    allowed: HashSet<String>,
    limit: usize,
    pending_line: BytesMut,
    event_lines: Vec<SseEventLine>,
    buffered_event_bytes: usize,
    ready: VecDeque<Bytes>,
}

impl SseToolsFilter {
    fn new(allowed: HashSet<String>, limit: usize) -> Self {
        Self {
            allowed,
            limit,
            pending_line: BytesMut::new(),
            event_lines: Vec::new(),
            buffered_event_bytes: 0,
            ready: VecDeque::new(),
        }
    }

    fn check_line_growth(&self, add_len: usize) -> Result<(), io::Error> {
        let next_line_len = self.pending_line.len().saturating_add(add_len);
        if next_line_len > self.limit {
            return Err(sse_limit_error());
        }
        // A line longer than 2 bytes cannot be an event-terminating blank line (\n or \r\n),
        // so enforce the combined event + line cap immediately before allocating.
        if next_line_len > 2 && self.buffered_event_bytes.saturating_add(next_line_len) > self.limit
        {
            return Err(sse_limit_error());
        }
        Ok(())
    }

    fn push_chunk(&mut self, chunk: Bytes) -> Result<(), io::Error> {
        let mut pos = 0;
        while pos < chunk.len() {
            if let Some(rel_nl) = chunk[pos..].iter().position(|&b| b == b'\n') {
                let end = pos + rel_nl + 1;
                let part_len = end - pos;
                self.check_line_growth(part_len)?;
                let line = if self.pending_line.is_empty() {
                    chunk.slice(pos..end)
                } else {
                    self.pending_line.extend_from_slice(&chunk[pos..end]);
                    self.pending_line.split().freeze()
                };
                self.process_line(line)?;
                pos = end;
            } else {
                let rem = &chunk[pos..];
                self.check_line_growth(rem.len())?;
                self.pending_line.extend_from_slice(rem);
                break;
            }
        }
        Ok(())
    }

    fn process_line(&mut self, raw: Bytes) -> Result<(), io::Error> {
        let Ok(text) = std::str::from_utf8(&raw) else {
            if self.event_lines.is_empty() {
                self.ready.push_back(raw);
            } else {
                if self.buffered_event_bytes.saturating_add(raw.len()) > self.limit {
                    return Err(sse_limit_error());
                }
                self.buffered_event_bytes += raw.len();
                self.event_lines.push(SseEventLine {
                    raw,
                    eol_start: 0,
                    data_start: None,
                });
            }
            return Ok(());
        };

        let (line, _eol) = split_line_ending(text);
        if line.is_empty() {
            self.flush_event();
            self.ready.push_back(raw);
            return Ok(());
        }

        let data_start = if let Some(rest) = line.strip_prefix("data:") {
            Some(if rest.starts_with(' ') { 6 } else { 5 })
        } else if line == "data" {
            Some(4)
        } else {
            None
        };

        if data_start.is_none() && self.event_lines.is_empty() {
            self.ready.push_back(raw);
            return Ok(());
        }

        if self.buffered_event_bytes.saturating_add(raw.len()) > self.limit {
            return Err(sse_limit_error());
        }
        let eol_start = line.len();
        self.buffered_event_bytes += raw.len();
        self.event_lines.push(SseEventLine {
            raw,
            eol_start,
            data_start,
        });
        Ok(())
    }

    fn flush_event(&mut self) {
        if self.event_lines.is_empty() {
            return;
        }
        let data_count = self
            .event_lines
            .iter()
            .filter(|l| l.data_start.is_some())
            .count();
        let filtered_json = if data_count == 1 {
            let dl = self
                .event_lines
                .iter()
                .find(|l| l.data_start.is_some())
                .unwrap();
            let start = dl.data_start.unwrap();
            let payload = std::str::from_utf8(&dl.raw[start..dl.eol_start]).unwrap();
            filter_sse_json_payload(payload, &self.allowed)
        } else if data_count > 1 {
            let mut joined = String::with_capacity(self.buffered_event_bytes);
            let mut first = true;
            for l in &self.event_lines {
                if let Some(start) = l.data_start {
                    if !first {
                        joined.push('\n');
                    }
                    first = false;
                    let part = std::str::from_utf8(&l.raw[start..l.eol_start]).unwrap();
                    joined.push_str(part);
                }
            }
            filter_sse_json_payload(&joined, &self.allowed)
        } else {
            None
        };

        if let Some(serialized) = filtered_json {
            let mut out = BytesMut::with_capacity(serialized.len() + 16);
            let mut emitted_data = false;
            for l in self.event_lines.drain(..) {
                if l.data_start.is_some() {
                    if !emitted_data {
                        out.extend_from_slice(b"data: ");
                        out.extend_from_slice(serialized.as_bytes());
                        out.extend_from_slice(&l.raw[l.eol_start..]);
                        emitted_data = true;
                    }
                } else {
                    out.extend_from_slice(&l.raw);
                }
            }
            self.ready.push_back(out.freeze());
        } else {
            for l in self.event_lines.drain(..) {
                self.ready.push_back(l.raw);
            }
        }
        self.buffered_event_bytes = 0;
    }

    fn finish(&mut self) -> Result<(), io::Error> {
        if !self.pending_line.is_empty() {
            let tail = self.pending_line.split().freeze();
            self.process_line(tail)?;
        }
        self.flush_event();
        Ok(())
    }

    fn clear_buffers(&mut self) {
        self.pending_line.clear();
        self.event_lines.clear();
        self.buffered_event_bytes = 0;
        self.ready.clear();
    }

    fn pop_ready(&mut self) -> Option<Bytes> {
        self.ready.pop_front()
    }
}

struct SseToolsFilterStream<S> {
    inner: Pin<Box<S>>,
    filter: SseToolsFilter,
    finished: bool,
}

impl<S> SseToolsFilterStream<S> {
    fn new(inner: S, allowed: HashSet<String>, limit: usize) -> Self {
        Self {
            inner: Box::pin(inner),
            filter: SseToolsFilter::new(allowed, limit),
            finished: false,
        }
    }
}

impl<S, E> Stream for SseToolsFilterStream<S>
where
    S: Stream<Item = Result<Bytes, E>>,
    E: fmt::Display,
{
    type Item = Result<Bytes, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if let Some(chunk) = this.filter.pop_ready() {
                return Poll::Ready(Some(Ok(chunk)));
            }
            if this.finished {
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if let Err(err) = this.filter.push_chunk(chunk) {
                        this.finished = true;
                        this.filter.clear_buffers();
                        return Poll::Ready(Some(Err(err)));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    this.filter.clear_buffers();
                    return Poll::Ready(Some(Err(io::Error::other(err.to_string()))));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    if let Err(err) = this.filter.finish() {
                        this.filter.clear_buffers();
                        return Poll::Ready(Some(Err(err)));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
fn filter_sse_tools_list(raw: &[u8], allowed: &HashSet<String>) -> Vec<u8> {
    let mut filter = SseToolsFilter::new(allowed.clone(), usize::MAX);
    let _ = filter.push_chunk(Bytes::copy_from_slice(raw));
    let _ = filter.finish();
    let mut out = Vec::with_capacity(raw.len());
    while let Some(chunk) = filter.pop_ready() {
        out.extend_from_slice(&chunk);
    }
    out
}

fn not_found_path(path: &str) -> Response {
    log_line(format!("not found: {}", loggable(path, 200)));
    text(StatusCode::NOT_FOUND, "not found")
}

async fn not_found(req: Request) -> Response {
    not_found_path(req.uri().path())
}

#[cfg(test)]
mod tests;
