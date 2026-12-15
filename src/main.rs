//! mcp-gateway: one OAuth-protected entry point for remote MCP servers.
//!
//! The MCP connector (for example the Gemini web custom connector) signs in with a client ID and
//! secret; the human login is delegated to Central Auth and limited to the owner. Each route then
//! forwards to its upstream MCP server with the gateway's own credential for that upstream.

mod config;
mod server;
mod store;
mod util;

use std::sync::Arc;
use std::time::Duration;

fn main() {
    if let Err(e) = run() {
        eprintln!("mcp-gateway: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let get = |k: &str| std::env::var(k).unwrap_or_default();
    let routes_file = match get("MCP_ROUTES_FILE") {
        f if f.trim().is_empty() => "/app/routes.toml".to_string(),
        f => f,
    };
    let routes_text =
        std::fs::read_to_string(&routes_file).map_err(|e| format!("{routes_file}: {e}"))?;
    let cfg = config::from_env(&get, &routes_text).map_err(|e| e.to_string())?;
    let store = store::Store::open(&cfg.data_dir, cfg.access_ttl, cfg.refresh_ttl)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let res = runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&cfg.addr)
            .await
            .map_err(|e| format!("{}: {e}", cfg.addr))?;
        eprintln!(
            "mcp-gateway listening on {} for {} (routes: {}; redirect URIs registered: {})",
            cfg.addr,
            cfg.base_url,
            cfg.routes.keys().cloned().collect::<Vec<_>>().join(", "),
            cfg.redirect_uris.len(),
        );
        let app = server::router(Arc::new(server::App {
            cfg,
            store,
            http: server::http_client(),
        }));
        util::init_logger();
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown())
            .await
            .map_err(|e| e.to_string())
    });
    util::flush_logger(Duration::from_secs(2));
    res
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {},
        _ = tokio::signal::ctrl_c() => {},
    }
}
