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
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use ttymcp_proto::parse_duration_sec;

fn print_usage() {
    eprintln!(
        "ttymcp-hub v{}\n\
         Plain HTTP/WebSocket Hub & MCP Gateway (designed to run behind Caddy/Nginx).\n\n\
         USAGE:\n\
           ttymcp-hub [OPTIONS]\n\n\
         OPTIONS (CLI flags > --env-file > OS ENV > ./hub.env):\n\
           -c, --env-file <PATH>    Load KEY=VALUE config file (auto-loads ./hub.env if present)\n\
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
    loaded_env_file: Option<String>,
}

fn parse_dotenv_file(path: &Path) -> Result<HashMap<String, String>, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read env file '{}': {e}", path.display()))?;
    let mut map = HashMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "invalid line {} in '{}': expected KEY=VALUE",
                idx + 1,
                path.display()
            ));
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        } else if let Some((before_comment, _)) = val.split_once(" #") {
            val = before_comment.trim();
        }
        map.insert(key.to_string(), val.to_string());
    }
    Ok(map)
}

fn parse_args() -> Result<ParsedArgs, String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    // First pass: check `-h`/`--help` and explicit `-c`/`--env-file`/`--config`
    let mut explicit_env_path: Option<String> = None;
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-c" | "--env-file" | "--config" => {
                let p = raw_args
                    .get(i + 1)
                    .ok_or("missing path for --env-file")?
                    .clone();
                explicit_env_path = Some(p);
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    let (file_map, loaded_env_file, explicit_file) = if let Some(ref p) = explicit_env_path {
        let map = parse_dotenv_file(Path::new(p))?;
        (map, Some(p.clone()), true)
    } else if Path::new("./hub.env").is_file() {
        let map = parse_dotenv_file(Path::new("./hub.env"))?;
        (map, Some("./hub.env".into()), false)
    } else {
        (HashMap::new(), None, false)
    };

    let get_var = |key: &str| -> Option<String> {
        if explicit_file {
            file_map
                .get(key)
                .cloned()
                .or_else(|| std::env::var(key).ok())
        } else {
            std::env::var(key)
                .ok()
                .or_else(|| file_map.get(key).cloned())
        }
        .filter(|s| !s.trim().is_empty())
    };

    let mut listen = get_var("TTYMCP_LISTEN").unwrap_or_else(|| "127.0.0.1:8787".into());
    let mut public_url = get_var("TTYMCP_PUBLIC_URL");
    let mut db_path = get_var("TTYMCP_DB").unwrap_or_else(|| "./ttymcp-hub.db".into());
    let mut admin_token = get_var("TTYMCP_ADMIN_TOKEN");
    let mut bootstrap_client_token = get_var("TTYMCP_CLIENT_TOKEN");
    let mut default_ttl_sec = get_var("TTYMCP_DEFAULT_TTL")
        .map(|s| parse_duration_sec(&s))
        .transpose()?
        .unwrap_or(3600);
    let mut max_ttl_sec = get_var("TTYMCP_MAX_TTL")
        .map(|s| parse_duration_sec(&s))
        .transpose()?
        .unwrap_or(86400);
    let mut default_idle_sec = get_var("TTYMCP_IDLE_TIMEOUT")
        .map(|s| parse_duration_sec(&s))
        .transpose()?
        .unwrap_or(1800);
    let mut grace_sec: u64 = get_var("TTYMCP_GRACE_SEC")
        .map(|s| s.parse::<u64>().map_err(|_| format!("invalid grace-sec: '{s}'")))
        .transpose()?
        .unwrap_or(15);

    let mut args = raw_args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--env-file" | "--config" => {
                let _ = args.next();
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
        loaded_env_file,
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

    if let Some(ref env_file) = parsed.loaded_env_file {
        eprintln!("[ttymcp-hub] loaded config file: {env_file}");
    }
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
