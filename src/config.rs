//! Runtime configuration: environment variables plus the route table file.
//!
//! Secrets (the OAuth client secret and each route's upstream credential) come only from the
//! environment and are never printed: `Debug` redacts them.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use url::Url;

const DAY: u64 = 24 * 60 * 60;

#[derive(Clone)]
pub struct Config {
    /// Public origin, for example `https://mcp.example.com` (no trailing slash).
    pub base_url: String,
    pub addr: String,
    pub data_dir: String,
    pub client_id: String,
    pub client_secret: String,
    /// Exact redirect URIs the connector may use. Empty means every authorize request is refused
    /// and logged, which is how the first connection attempt reveals the connector's real URI.
    pub redirect_uris: Vec<String>,
    pub central_auth_url: String,
    pub central_client_id: String,
    /// Emails Central Auth must report for the signed-in user (lowercase).
    pub allowed_emails: Vec<String>,
    pub access_ttl: Duration,
    pub refresh_ttl: Duration,
    pub routes: BTreeMap<String, Route>,
}

#[derive(Clone)]
pub struct Route {
    pub upstream: Url,
    pub upstream_origin: url::Origin,
    /// The credential header the gateway adds, for example `Authorization`.
    pub header: String,
    /// Full header value, prefix included (`Bearer <PAT>`).
    pub value: String,
    /// Fixed extra headers sent upstream (non-secret, from the route file).
    pub extra_headers: BTreeMap<String, String>,
    /// Optional whitelist of allowed MCP tool names for this route.
    pub allowed_tools: Option<HashSet<String>>,
}

impl Config {
    pub fn central_redirect_uri(&self) -> String {
        format!("{}/oauth/callback", self.base_url)
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("base_url", &self.base_url)
            .field("addr", &self.addr)
            .field("data_dir", &self.data_dir)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uris", &self.redirect_uris)
            .field("central_auth_url", &self.central_auth_url)
            .field("central_client_id", &self.central_client_id)
            .field("allowed_emails", &self.allowed_emails)
            .field("access_ttl", &self.access_ttl)
            .field("refresh_ttl", &self.refresh_ttl)
            .field("routes", &self.routes.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[derive(Debug)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

/// One `[routes.<name>]` table of the route file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    upstream: String,
    header: String,
    /// Name of the environment variable that holds the credential.
    value_env: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    allowed_tools: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutesFile {
    routes: BTreeMap<String, RouteFile>,
}

/// Parses the route file and resolves each credential through `get`.
pub fn parse_routes(
    text: &str,
    get: &dyn Fn(&str) -> String,
) -> Result<BTreeMap<String, Route>, ConfigError> {
    let file: RoutesFile =
        toml::from_str(text).map_err(|e| ConfigError(format!("route file: {e}")))?;
    let mut out = BTreeMap::new();
    for (name, r) in file.routes {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || matches!(name.as_str(), "oauth" | "healthz")
        {
            return err(format!(
                "route {name:?}: use lowercase letters, digits, and '-'"
            ));
        }
        let upstream = match validate_upstream_url(&r.upstream) {
            Ok(u) => u,
            Err(e) => return err(format!("route {name:?} upstream: {e}")),
        };
        let upstream_origin = upstream.origin();
        if !valid_header_name(&r.header) {
            return err(format!("route {name:?}: invalid header name"));
        }
        for (k, v) in &r.extra_headers {
            if !valid_header_name(k) || v.bytes().any(|b| b.is_ascii_control()) {
                return err(format!("route {name:?}: invalid extra header {k:?}"));
            }
        }
        let secret = get(&r.value_env);
        if secret.is_empty() {
            return err(format!("route {name:?}: {} is not set", r.value_env));
        }
        let value = format!("{}{secret}", r.prefix);
        if value.bytes().any(|b| b.is_ascii_control()) {
            return err(format!(
                "route {name:?}: {} holds a control character",
                r.value_env
            ));
        }
        out.insert(
            name,
            Route {
                upstream,
                upstream_origin,
                header: r.header,
                value,
                extra_headers: r.extra_headers,
                allowed_tools: r.allowed_tools.map(|v| v.into_iter().collect()),
            },
        );
    }
    if out.is_empty() {
        return err("route file defines no routes");
    }
    Ok(out)
}

/// Reads the configuration from the environment (`get`) and the route file text.
pub fn from_env(get: &dyn Fn(&str) -> String, routes_text: &str) -> Result<Config, ConfigError> {
    let trimmed = |k: &str| get(k).trim().to_string();
    let or = |k: &str, d: &str| {
        let v = trimmed(k);
        if v.is_empty() { d.to_string() } else { v }
    };

    let base_url = trimmed("MCP_BASE_URL").trim_end_matches('/').to_string();
    if let Err(e) = validate_https_url(&base_url) {
        return err(format!("MCP_BASE_URL: {e}"));
    }
    let client_id = trimmed("OAUTH_CLIENT_ID");
    if client_id.is_empty() || client_id.len() > 128 {
        return err("OAUTH_CLIENT_ID is required");
    }
    let client_secret = trimmed("OAUTH_CLIENT_SECRET");
    if client_secret.len() < 32 {
        return err("OAUTH_CLIENT_SECRET must be at least 32 characters");
    }
    let redirect_uris = list(&get("OAUTH_REDIRECT_URIS"));
    for u in &redirect_uris {
        if let Err(e) = validate_https_url(u) {
            return err(format!("OAUTH_REDIRECT_URIS {u:?}: {e}"));
        }
    }
    let central_auth_url = or("CENTRAL_AUTH_URL", "https://auth.example.com")
        .trim_end_matches('/')
        .to_string();
    if let Err(e) = validate_https_url(&central_auth_url) {
        return err(format!("CENTRAL_AUTH_URL: {e}"));
    }
    let allowed_emails: Vec<String> = list(&get("MCP_ALLOWED_EMAILS"))
        .into_iter()
        .map(|e| e.to_ascii_lowercase())
        .collect();
    if allowed_emails.is_empty() {
        return err("MCP_ALLOWED_EMAILS is required");
    }
    let days = |k: &str, d: u64| -> Result<u64, ConfigError> {
        let v = or(k, &d.to_string());
        match v.parse::<u64>() {
            Ok(n) if (1..=365).contains(&n) => Ok(n),
            _ => err(format!("{k} must be a whole number of days from 1 to 365")),
        }
    };
    let access_days = days("ACCESS_TTL_DAYS", 30)?;
    let refresh_days = days("REFRESH_TTL_DAYS", 90)?;
    if access_days > refresh_days {
        return err("ACCESS_TTL_DAYS must not exceed REFRESH_TTL_DAYS");
    }

    Ok(Config {
        base_url,
        addr: or("MCP_ADDR", "0.0.0.0:8080"),
        data_dir: or("MCP_DATA_DIR", "/data"),
        client_id,
        client_secret,
        redirect_uris,
        central_auth_url,
        central_client_id: or("CENTRAL_AUTH_CLIENT_ID", "mcp-gateway"),
        allowed_emails,
        access_ttl: Duration::from_secs(access_days * DAY),
        refresh_ttl: Duration::from_secs(refresh_days * DAY),
        routes: parse_routes(routes_text, get)?,
    })
}

fn list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn validate_upstream_url(raw: &str) -> Result<Url, String> {
    let u = Url::parse(raw).map_err(|e| e.to_string())?;
    let host = u.host_str().unwrap_or("");
    let is_internal = host
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_private())
        || host == "vps-bridge";
    if u.scheme() != "https" && !(u.scheme() == "http" && is_internal) {
        return Err("must use https (or http for private/loopback IP)".into());
    }
    if host.is_empty() {
        return Err("must have a host".into());
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err("must not carry credentials or a fragment".into());
    }
    Ok(u)
}

fn validate_https_url(raw: &str) -> Result<(), String> {
    let u = Url::parse(raw).map_err(|e| e.to_string())?;
    if u.scheme() != "https" {
        return Err("must use https".into());
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("must have a host".into());
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err("must not carry credentials or a fragment".into());
    }
    Ok(())
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = r#"
[routes.github]
upstream = "https://api.githubcopilot.com/mcp/"
header = "Authorization"
value_env = "GITHUB_PAT"
prefix = "Bearer "

[routes.stitch]
upstream = "https://stitch.googleapis.com/mcp"
header = "X-Goog-Api-Key"
value_env = "STITCH_API_KEY"
"#;

    fn env(extra: &[(&'static str, &'static str)]) -> impl Fn(&str) -> String {
        let mut vars: Vec<(&str, &str)> = vec![
            ("MCP_BASE_URL", "https://mcp.example/"),
            ("OAUTH_CLIENT_ID", "gemini"),
            (
                "OAUTH_CLIENT_SECRET",
                "fixture-client-secret-not-a-real-one",
            ),
            ("MCP_ALLOWED_EMAILS", "Owner@Example.com"),
            ("GITHUB_PAT", "pat-value"),
            ("STITCH_API_KEY", "stitch-value"),
        ];
        for (k, v) in extra {
            vars.retain(|(x, _)| x != k);
            vars.push((k, v));
        }
        move |k: &str| {
            vars.iter()
                .find(|(x, _)| *x == k)
                .map_or(String::new(), |(_, v)| v.to_string())
        }
    }

    #[test]
    fn defaults_and_routes() {
        let c = from_env(&env(&[]), ROUTES).unwrap();
        assert_eq!(c.base_url, "https://mcp.example");
        assert_eq!(
            c.central_redirect_uri(),
            "https://mcp.example/oauth/callback"
        );
        assert_eq!(c.access_ttl, Duration::from_secs(30 * DAY));
        assert_eq!(c.refresh_ttl, Duration::from_secs(90 * DAY));
        assert!(c.redirect_uris.is_empty());
        assert_eq!(c.allowed_emails, vec!["owner@example.com"]);
        assert_eq!(c.routes["github"].value, "Bearer pat-value");
        assert_eq!(c.routes["stitch"].header, "X-Goog-Api-Key");
        assert_eq!(c.routes["stitch"].value, "stitch-value");
    }

    #[test]
    fn shipped_routes_load_and_enforce_allowed_tools() {
        let shipped = include_str!("../routes.toml");
        let c = from_env(&env(&[]), shipped).unwrap();
        let gh = &c.routes["github"];
        assert_eq!(gh.header, "Authorization");
        assert_eq!(gh.value, "Bearer pat-value");
        assert!(gh.allowed_tools.as_ref().unwrap().contains("list_issues"));
        let st = &c.routes["stitch"];
        assert_eq!(st.header, "X-Goog-Api-Key");
        assert_eq!(st.value, "stitch-value");
        assert!(!format!("{c:?}").contains("pat-value"));
        assert!(!format!("{c:?}").contains("stitch-value"));
    }

    #[test]
    fn allowed_tools_handles_empty_duplicates_and_none() {
        let routes_toml = r#"
[routes.empty]
upstream = "https://empty.example/mcp"
header = "Authorization"
value_env = "GITHUB_PAT"
allowed_tools = []

[routes.dups]
upstream = "https://dups.example/mcp"
header = "Authorization"
value_env = "GITHUB_PAT"
allowed_tools = ["list_issues", "get_commit", "list_issues", "get_commit"]

[routes.passthrough]
upstream = "https://pass.example/mcp"
header = "Authorization"
value_env = "GITHUB_PAT"
"#;
        let routes = parse_routes(routes_toml, &env(&[])).unwrap();

        let empty = routes["empty"].allowed_tools.as_ref();
        assert!(empty.is_some(), "empty allowlist must remain Some(empty)");
        assert!(empty.unwrap().is_empty());

        let dups = routes["dups"].allowed_tools.as_ref().unwrap();
        assert_eq!(dups.len(), 2);
        assert!(dups.contains("list_issues"));
        assert!(dups.contains("get_commit"));

        assert!(routes["passthrough"].allowed_tools.is_none());
    }

    #[test]
    fn debug_redacts_secrets() {
        let c = from_env(&env(&[]), ROUTES).unwrap();
        let shown = format!("{c:?}");
        assert!(!shown.contains("fixture-client-secret"));
        assert!(!shown.contains("pat-value"));
        assert!(!shown.contains("stitch-value"));
    }

    /// (case name, environment overrides, route file)
    type Case = (
        &'static str,
        Vec<(&'static str, &'static str)>,
        &'static str,
    );

    #[test]
    fn rejects_bad_values() {
        let cases: Vec<Case> = vec![
            (
                "http base",
                vec![("MCP_BASE_URL", "http://mcp.example")],
                ROUTES,
            ),
            (
                "short secret",
                vec![("OAUTH_CLIENT_SECRET", "short")],
                ROUTES,
            ),
            ("no emails", vec![("MCP_ALLOWED_EMAILS", " , ")], ROUTES),
            (
                "http redirect",
                vec![("OAUTH_REDIRECT_URIS", "http://x.example/cb")],
                ROUTES,
            ),
            ("ttl order", vec![("ACCESS_TTL_DAYS", "91")], ROUTES),
            ("ttl range", vec![("REFRESH_TTL_DAYS", "0")], ROUTES),
            ("missing credential", vec![("GITHUB_PAT", "")], ROUTES),
            (
                "http upstream",
                vec![],
                "[routes.a]\nupstream = \"http://x.example\"\nheader = \"A\"\nvalue_env = \"GITHUB_PAT\"\n",
            ),
            (
                "reserved name",
                vec![],
                "[routes.oauth]\nupstream = \"https://x.example\"\nheader = \"A\"\nvalue_env = \"GITHUB_PAT\"\n",
            ),
            (
                "unknown key",
                vec![],
                "[routes.a]\nupstream = \"https://x.example\"\nheader = \"A\"\nvalue_env = \"GITHUB_PAT\"\nhost = \"x\"\n",
            ),
            ("no routes", vec![], "routes = {}\n"),
        ];
        for (name, extra, routes) in cases {
            assert!(from_env(&env(&extra), routes).is_err(), "{name}");
        }
    }
}
