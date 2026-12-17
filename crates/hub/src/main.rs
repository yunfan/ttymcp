mod admin;
mod crypto;
mod db;
mod mcp;
mod state;
mod ws;

use crate::crypto::{random_base62, unix_now};
use crate::db::Db;
use crate::state::{HubConfig, HubState};
use axum::Router;
use axum::routing::{get, post};
use std::net::SocketAddr;
use ttymcp_proto::parse_duration_sec;

fn print_usage() {
    eprintln!(
        "ttymcp-hub v{}\n\
         Plain HTTP/WebSocket Hub & MCP Gateway (designed to run behind Caddy/Nginx).\n\n\
         USAGE:\n\
           ttymcp-hub [OPTIONS]\n\n\
         OPTIONS (CLI flags override ENV vars):\n\
           --listen <ADDR>          Listen address [env: TTYMCP_LISTEN] (default: 127.0.0.1:8787)\n\
           --public-url <URL>       External public base URL, e.g. https://tty.example.com [env: TTYMCP_PUBLIC_URL]\n\
           --db <PATH>              SQLite database path [env: TTYMCP_DB] (default: ./ttymcp-hub.db)\n\
           --admin-token <TOKEN>    Admin dashboard/API token [env: TTYMCP_ADMIN_TOKEN] (auto-generated if omitted)\n\
           --client-token <TOKEN>   Optional bootstrap client access token [env: TTYMCP_CLIENT_TOKEN]\n\
           --default-ttl <DUR>      Default short-link TTL, e.g. 1h, 30m [env: TTYMCP_DEFAULT_TTL] (default: 1h)\n\
           --max-ttl <DUR>          Maximum short-link TTL [env: TTYMCP_MAX_TTL] (default: 24h)\n\
           --idle-timeout <DUR>     Default session idle timeout, 0 to disable [env: TTYMCP_IDLE_TIMEOUT] (default: 30m)\n\
           --grace-sec <SEC>        WebSocket reconnect grace seconds [env: TTYMCP_GRACE_SEC] (default: 15)\n\
           -h, --help               Print this help message",
        env!("CARGO_PKG_VERSION")
    );
}

struct ParsedArgs {
    config: HubConfig,
    bootstrap_client_token: Option<String>,
    generated_admin: bool,
}

fn parse_args() -> Result<ParsedArgs, String> {
    let mut listen = std::env::var("TTYMCP_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let mut public_url = std::env::var("TTYMCP_PUBLIC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut db_path = std::env::var("TTYMCP_DB").unwrap_or_else(|_| "./ttymcp-hub.db".into());
    let mut admin_token = std::env::var("TTYMCP_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut bootstrap_client_token = std::env::var("TTYMCP_CLIENT_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut default_ttl_sec = std::env::var("TTYMCP_DEFAULT_TTL")
        .ok()
        .map(|s| parse_duration_sec(&s))
        .transpose()?
        .unwrap_or(3600);
    let mut max_ttl_sec = std::env::var("TTYMCP_MAX_TTL")
        .ok()
        .map(|s| parse_duration_sec(&s))
        .transpose()?
        .unwrap_or(86400);
    let mut default_idle_sec = std::env::var("TTYMCP_IDLE_TIMEOUT")
        .ok()
        .map(|s| parse_duration_sec(&s))
        .transpose()?
        .unwrap_or(1800);
    let mut grace_sec: u64 = std::env::var("TTYMCP_GRACE_SEC")
        .ok()
        .map(|s| s.parse::<u64>().map_err(|_| format!("invalid grace-sec: '{s}'")))
        .transpose()?
        .unwrap_or(15);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--listen" => listen = args.next().ok_or("missing value for --listen")?,
            "--public-url" => {
                public_url = Some(args.next().ok_or("missing value for --public-url")?)
            }
            "--db" => db_path = args.next().ok_or("missing value for --db")?,
            "--admin-token" => {
                admin_token = Some(args.next().ok_or("missing value for --admin-token")?)
            }
            "--client-token" => {
                bootstrap_client_token =
                    Some(args.next().ok_or("missing value for --client-token")?)
            }
            "--default-ttl" => {
                let v = args.next().ok_or("missing value for --default-ttl")?;
                default_ttl_sec = parse_duration_sec(&v)?;
            }
            "--max-ttl" => {
                let v = args.next().ok_or("missing value for --max-ttl")?;
                max_ttl_sec = parse_duration_sec(&v)?;
            }
            "--idle-timeout" => {
                let v = args.next().ok_or("missing value for --idle-timeout")?;
                default_idle_sec = parse_duration_sec(&v)?;
            }
            "--grace-sec" => {
                let v = args.next().ok_or("missing value for --grace-sec")?;
                grace_sec = v
                    .parse()
                    .map_err(|_| format!("invalid --grace-sec: '{v}'"))?;
            }
            other => return Err(format!("unknown argument: '{other}' (use --help)")),
        }
    }

    let generated_admin = admin_token.is_none();
    let admin_token = admin_token.unwrap_or_else(|| format!("adm_{}", random_base62(28)));

    Ok(ParsedArgs {
        config: HubConfig {
            listen,
            public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
            db_path,
            admin_token,
            default_ttl_sec,
            max_ttl_sec,
            default_idle_sec,
            grace_sec,
        },
        bootstrap_client_token,
        generated_admin,
    })
}

#[tokio::main]
async fn main() {
    let parsed = match parse_args() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

    let now = unix_now();
    let db = match Db::open(&parsed.config.db_path, now) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Fatal DB error: {e}");
            std::process::exit(1);
        }
    };

    if let Some(ref raw_client_tok) = parsed.bootstrap_client_token
        && let Err(e) = db.ensure_bootstrap_token(raw_client_tok, now)
    {
        eprintln!("Failed to initialize bootstrap client token: {e}");
        std::process::exit(1);
    }

    let listen_addr = parsed.config.listen.clone();
    let admin_tok_display = if parsed.generated_admin {
        Some(parsed.config.admin_token.clone())
    } else {
        None
    };

    let state = HubState::new(parsed.config, db);
    state.spawn_reaper();

    let shutdown_state = std::sync::Arc::clone(&state);
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/ws", get(ws::ws_handler))
        // MCP Streamable HTTP + Legacy SSE endpoints
        .route(
            "/mcp/{short_id}",
            post(mcp::mcp_post_handler)
                .get(mcp::mcp_get_handler)
                .delete(mcp::mcp_delete_handler)
                .options(mcp::mcp_options_handler),
        )
        .route(
            "/mcp/{short_id}/sse",
            get(mcp::mcp_sse_handler).options(mcp::mcp_options_handler),
        )
        .route(
            "/mcp/{short_id}/message",
            post(mcp::mcp_sse_message_handler).options(mcp::mcp_options_handler),
        )
        // Admin UI & API
        .route("/admin", get(admin::admin_page_handler))
        .route("/api/admin/login", post(admin::admin_login_handler))
        .route("/api/admin/logout", post(admin::admin_logout_handler))
        .route("/api/admin/overview", get(admin::admin_overview_handler))
        .route(
            "/api/admin/sessions/{short_id}/revoke",
            post(admin::admin_revoke_session_handler),
        )
        .route("/api/admin/tokens", post(admin::admin_create_token_handler))
        .route(
            "/api/admin/tokens/{id}/revoke",
            post(admin::admin_revoke_token_handler),
        )
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind(&listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {listen_addr}: {e}");
            std::process::exit(1);
        }
    };

    eprintln!("[ttymcp-hub] listening on http://{listen_addr}");
    eprintln!("[ttymcp-hub] admin dashboard: http://{listen_addr}/admin");
    if let Some(gen_tok) = admin_tok_display {
        eprintln!("[ttymcp-hub] generated temporary admin token: {gen_tok}");
    }

    let serve_fut = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(shutdown_state));

    if let Err(e) = serve_fut.await {
        eprintln!("[ttymcp-hub] server error: {e}");
        std::process::exit(1);
    }
}

async fn shutdown_signal(state: std::sync::Arc<HubState>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    eprintln!("\n[ttymcp-hub] shutting down, closing active tunnels...");
    state.shutdown_all();
}
