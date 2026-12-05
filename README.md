# mcp-oauth-gateway

A lightweight Rust OAuth 2.0 reverse proxy that exposes multiple remote Model Context Protocol (MCP) servers behind a single authenticated entry point (`https://mcp.example.com/<route>`). Built for AI clients that require OAuth client credentials (such as custom web MCP connectors), it authenticates the owner once, injects per-route upstream credentials server-side, and enforces optional per-route MCP tool allowlists while streaming SSE responses.

## Architecture

```text
MCP Client ── OAuth 2.0 (PKCE + client secret) ──▶ mcp-oauth-gateway ── login ──▶ Upstream Identity Provider
                                                       ├─ /github ──▶ https://api.githubcopilot.com/mcp/ (+ Bearer token)
                                                       └─ /stitch ──▶ https://stitch.googleapis.com/mcp  (+ API key)
```

- **OAuth 2.0 Authorization Server (`src/server.rs`)**: Implements RFC 8414 metadata (`/.well-known/oauth-authorization-server`), RFC 9728 protected resource metadata (`/.well-known/oauth-protected-resource`), authorization code flow with PKCE S256, rotating refresh tokens with reuse detection (family revocation), and RFC 7009 revocation.
- **Credential Isolation & Tool Filtering (`src/config.rs`, `src/server.rs`)**: Strips client `Authorization` and cookie headers before forwarding, keeps only MCP headers (`Accept`, `Content-Type`, `Mcp-Session-Id`, `Mcp-Protocol-Version`, `Last-Event-ID`), injects route-specific secrets from environment variables, and filters `tools/list` and `tools/call` against `allowed_tools` when configured.
- **Hashed Token Store (`src/store.rs`)**: Persists issued access and refresh tokens solely as SHA-256 hashes in `/data/tokens.json` (mode `600`). Upstream `401` responses are translated to `502` so connectors do not loop on gateway re-authentication.

## Endpoints

| Path | Purpose |
|---|---|
| `/.well-known/oauth-authorization-server` | RFC 8414 authorization server metadata |
| `/.well-known/oauth-protected-resource[/<route>]` | RFC 9728 protected resource metadata |
| `/oauth/authorize`, `/oauth/callback` | OAuth 2.0 authorization code flow |
| `/oauth/token` | `authorization_code` and `refresh_token` grants |
| `/oauth/revoke` | RFC 7009 token revocation (revokes token family) |
| `/<route>`, `/<route>/...` | Authenticated MCP streaming proxy |
| `/healthz` | Health check (`ok` when token store is writable) |

## Quick Start

### 1. Configure environment and routes

```bash
cp .env.example .env
```

Fill in `.env` with your public HTTPS origin (`MCP_BASE_URL`), OAuth client ID/secret (`OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`), allowed redirect URIs (`OAUTH_REDIRECT_URIS`), identity provider (`CENTRAL_AUTH_URL`, `MCP_ALLOWED_EMAILS`), and the upstream credentials referenced in `routes.toml`.

Add or edit routes in `routes.toml`:

```toml
[routes.github]
upstream = "https://api.githubcopilot.com/mcp/"
header = "Authorization"
value_env = "GITHUB_PAT"
prefix = "Bearer "
allowed_tools = ["list_issues", "issue_read", "get_file_contents"]
```

### 2. Run with Cargo

```bash
set -a && source .env && set +a
cargo run --release
```

### 3. Run with Docker Compose

```bash
docker compose -f deploy/compose.example.yaml up -d --build
```

## Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

MIT — see [LICENSE](LICENSE).
