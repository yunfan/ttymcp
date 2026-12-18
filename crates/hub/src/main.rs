mod admin;
mod crypto;
mod db;
mod mcp;
mod once;
mod state;
mod ws;

use crate::crypto::{random_base62, unix_now};
use crate::db::Db;
use crate::state::{HubConfig, HubState, RuntimePolicy, html_escape};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use ttymcp_proto::{format_duration_human, parse_duration_sec};

fn print_usage() {
    eprintln!(
        "ttymcp-hub v{}\n\
         Plain HTTP/WebSocket Hub & MCP Gateway (designed to run behind Caddy/Nginx).\n\n\
         USAGE:\n\
           ttymcp-hub [OPTIONS]\n\n\
         OPTIONS (CLI flags > SQLite saved admin settings > --env-file / OS ENV > ./hub.env):\n\
           -c, --env-file <PATH>    Load KEY=VALUE config file (auto-loads ./hub.env if present)\n\
           --listen <ADDR>          Listen address [env: TTYMCP_LISTEN] (default: 127.0.0.1:8787)\n\
           --public-url <URL>       External public base URL, e.g. https://tty.example.com [env: TTYMCP_PUBLIC_URL]\n\
           --db <PATH>              SQLite database path [env: TTYMCP_DB] (default: ./ttymcp-hub.db)\n\
           --admin-token <TOKEN>    Admin dashboard/API token [env: TTYMCP_ADMIN_TOKEN] (auto-generated if omitted)\n\
           --client-token <TOKEN>   Optional bootstrap client opening token [env: TTYMCP_CLIENT_TOKEN]\n\
           --allow-anonymous [BOOL] Allow opening sessions without opening token [env: TTYMCP_ALLOW_ANONYMOUS]\n\
                                    (MCP endpoint access ALWAYS requires session access password)\n\
           --default-ttl <DUR>      Initial default session timeout, e.g. 1h [env: TTYMCP_DEFAULT_TTL] (default: 1h)\n\
           --max-ttl <DUR>          Initial max session timeout limit [env: TTYMCP_MAX_TTL] (default: 24h)\n\
           --idle-timeout <DUR>     Initial max idle timeout limit, 0 to disable [env: TTYMCP_IDLE_TIMEOUT] (default: 30m)\n\
           --grace-sec <SEC>        WebSocket reconnect grace seconds [env: TTYMCP_GRACE_SEC] (default: 15)\n\
           -h, --help               Print this help message",
        env!("CARGO_PKG_VERSION")
    );
}

struct ParsedArgs {
    config: HubConfig,
    bootstrap_client_token: Option<String>,
    cli_allow_anon: Option<bool>,
    env_allow_anon: Option<bool>,
    cli_default_ttl: Option<u64>,
    env_default_ttl: Option<u64>,
    cli_max_ttl: Option<u64>,
    env_max_ttl: Option<u64>,
    cli_max_idle: Option<u64>,
    env_max_idle: Option<u64>,
    generated_admin: bool,
    loaded_env_file: Option<String>,
}

fn parse_bool_str(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!("invalid boolean value: '{other}' (expected true/false)")),
    }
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
    let env_allow_anon = get_var("TTYMCP_ALLOW_ANONYMOUS")
        .map(|s| parse_bool_str(&s))
        .transpose()?;
    let env_default_ttl = get_var("TTYMCP_DEFAULT_TTL")
        .map(|s| parse_duration_sec(&s))
        .transpose()?;
    let env_max_ttl = get_var("TTYMCP_MAX_TTL")
        .map(|s| parse_duration_sec(&s))
        .transpose()?;
    let env_max_idle = get_var("TTYMCP_IDLE_TIMEOUT")
        .map(|s| parse_duration_sec(&s))
        .transpose()?;
    let mut grace_sec: u64 = get_var("TTYMCP_GRACE_SEC")
        .map(|s| s.parse::<u64>().map_err(|_| format!("invalid grace-sec: '{s}'")))
        .transpose()?
        .unwrap_or(15);

    let mut cli_allow_anon = None;
    let mut cli_default_ttl = None;
    let mut cli_max_ttl = None;
    let mut cli_max_idle = None;

    let mut args = raw_args.into_iter().peekable();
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
            "--allow-anonymous" => {
                if let Some(next) = args.peek()
                    && !next.starts_with('-')
                {
                    let v = args.next().unwrap();
                    cli_allow_anon = Some(parse_bool_str(&v)?);
                } else {
                    cli_allow_anon = Some(true);
                }
            }
            "--no-allow-anonymous" => {
                cli_allow_anon = Some(false);
            }
            "--default-ttl" => {
                let v = args.next().ok_or("missing value for --default-ttl")?;
                cli_default_ttl = Some(parse_duration_sec(&v)?);
            }
            "--max-ttl" => {
                let v = args.next().ok_or("missing value for --max-ttl")?;
                cli_max_ttl = Some(parse_duration_sec(&v)?);
            }
            "--idle-timeout" => {
                let v = args.next().ok_or("missing value for --idle-timeout")?;
                cli_max_idle = Some(parse_duration_sec(&v)?);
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
            grace_sec,
        },
        bootstrap_client_token,
        cli_allow_anon,
        env_allow_anon,
        cli_default_ttl,
        env_default_ttl,
        cli_max_ttl,
        env_max_ttl,
        cli_max_idle,
        env_max_idle,
        generated_admin,
        loaded_env_file,
    })
}

fn resolve_policy(parsed: &ParsedArgs, db: &Db) -> Result<RuntimePolicy, String> {
    // CLI flag > SQLite persisted admin setting > env/hub.env > built-in default
    let allow_anonymous = if let Some(v) = parsed.cli_allow_anon {
        db.set_bool_setting("allow_anonymous", v)?;
        v
    } else if let Some(saved) = db.get_bool_setting("allow_anonymous")? {
        saved
    } else {
        parsed.env_allow_anon.unwrap_or(false)
    };

    let max_ttl_sec = if let Some(v) = parsed.cli_max_ttl {
        db.set_u64_setting("max_ttl_sec", v)?;
        v
    } else if let Some(saved) = db.get_u64_setting("max_ttl_sec")? {
        saved
    } else {
        parsed.env_max_ttl.unwrap_or(86400)
    }
    .max(30);

    let default_ttl_sec = if let Some(v) = parsed.cli_default_ttl {
        db.set_u64_setting("default_ttl_sec", v)?;
        v
    } else if let Some(saved) = db.get_u64_setting("default_ttl_sec")? {
        saved
    } else {
        parsed.env_default_ttl.unwrap_or(3600)
    }
    .clamp(30, max_ttl_sec);

    let max_idle_sec = if let Some(v) = parsed.cli_max_idle {
        db.set_u64_setting("max_idle_sec", v)?;
        v
    } else if let Some(saved) = db.get_u64_setting("max_idle_sec")? {
        saved
    } else {
        parsed.env_max_idle.unwrap_or(1800)
    };

    Ok(RuntimePolicy {
        allow_anonymous,
        default_ttl_sec,
        max_ttl_sec,
        max_idle_sec,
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

    let policy = match resolve_policy(&parsed, &db) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to resolve runtime policy: {e}");
            std::process::exit(1);
        }
    };
    let allow_anonymous = policy.allow_anonymous;

    let listen_addr = parsed.config.listen.clone();
    let admin_tok_display = if parsed.generated_admin {
        Some(parsed.config.admin_token.clone())
    } else {
        None
    };

    let state = HubState::new(parsed.config, db, policy);
    state.spawn_reaper();

    let shutdown_state = Arc::clone(&state);
    let mcp_root = || {
        get(mcp::mcp_missing_id_handler)
            .post(mcp::mcp_missing_id_handler)
            .delete(mcp::mcp_missing_id_handler)
            .options(mcp::mcp_options_handler)
    };
    let mcp_1 = || {
        post(mcp::mcp_post_1_handler)
            .get(mcp::mcp_get_1_handler)
            .delete(mcp::mcp_delete_1_handler)
            .options(mcp::mcp_options_handler)
    };
    let mcp_2 = || {
        post(mcp::mcp_post_2_handler)
            .get(mcp::mcp_get_2_handler)
            .delete(mcp::mcp_delete_2_handler)
            .options(mcp::mcp_options_handler)
    };
    let mcp_prefixed_sse =
        || get(mcp::mcp_prefixed_sse_handler).options(mcp::mcp_options_handler);
    let mcp_prefixed_msg =
        || post(mcp::mcp_prefixed_message_handler).options(mcp::mcp_options_handler);
    let once_route = || get(once::once_get_handler).post(once::once_post_handler);

    let app = Router::new()
        .route("/", get(root_handler))
        .route("/favicon.ico", get(favicon_handler))
        .route("/healthz", get(|| async { "ok" }))
        .route("/healthz/", get(|| async { "ok" }))
        .route("/ws", get(ws::ws_handler))
        .route("/ws/", get(ws::ws_handler))
        // Burn-after-reading one-time credential delivery link
        .route("/once/{once_token}", once_route())
        .route("/once/{once_token}/", once_route())
        // MCP Streamable HTTP + Legacy SSE (mandatory access password + custom `/mcp/<prefix>/<short_id>`)
        .route("/mcp", mcp_root())
        .route("/mcp/", mcp_root())
        .route("/mcp/{short_id}", mcp_1())
        .route("/mcp/{short_id}/", mcp_1())
        .route("/mcp/{seg1}/{seg2}", mcp_2())
        .route("/mcp/{seg1}/{seg2}/", mcp_2())
        .route("/mcp/{prefix}/{short_id}/sse", mcp_prefixed_sse())
        .route("/mcp/{prefix}/{short_id}/sse/", mcp_prefixed_sse())
        .route("/mcp/{prefix}/{short_id}/message", mcp_prefixed_msg())
        .route("/mcp/{prefix}/{short_id}/message/", mcp_prefixed_msg())
        // Admin UI & API
        .route("/admin", get(admin::admin_page_handler))
        .route("/admin/", get(admin::admin_page_handler))
        .route("/api/admin/login", post(admin::admin_login_handler))
        .route("/api/admin/logout", post(admin::admin_logout_handler))
        .route("/api/admin/overview", get(admin::admin_overview_handler))
        .route(
            "/api/admin/settings",
            post(admin::admin_update_settings_handler),
        )
        .route(
            "/api/admin/sessions/{short_id}/revoke",
            post(admin::admin_revoke_session_handler),
        )
        .route("/api/admin/tokens", post(admin::admin_create_token_handler))
        .route(
            "/api/admin/tokens/{id}/prefix",
            post(admin::admin_update_token_prefix_handler),
        )
        .route(
            "/api/admin/tokens/{id}/revoke",
            post(admin::admin_revoke_token_handler),
        )
        .fallback(|| async { (StatusCode::NOT_FOUND, "404 Not Found (ttymcp-hub)\n") })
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
    eprintln!(
        "[ttymcp-hub] opening mode: {} (MCP endpoint access ALWAYS password-protected)",
        if allow_anonymous {
            "anonymous opening allowed"
        } else {
            "opening token required"
        }
    );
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

async fn shutdown_signal(state: Arc<HubState>) {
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

async fn root_handler(State(state): State<Arc<HubState>>, headers: HeaderMap) -> Response {
    if mcp::is_browser_html_nav(&headers) {
        render_root_usage_html(&state, &headers)
    } else {
        render_root_usage_text(&state, &headers)
    }
}

pub fn render_root_usage_text(state: &HubState, headers: &HeaderMap) -> Response {
    let (public_base, ws_url) = state.resolve_urls(headers);
    let anon = state.is_anonymous_allowed();
    let def_ttl = format_duration_human(state.default_ttl_sec());
    let max_ttl = format_duration_human(state.max_ttl_sec());
    let max_idle = if state.max_idle_sec() == 0 {
        "不限".into()
    } else {
        format_duration_human(state.max_idle_sec())
    };
    let mode_line = if anon {
        "开启模式: 允许用户匿名开启接口（访问该 MCP 接口仍强制要求会话访问 Token / 一次性链接）"
    } else {
        "开启模式: 需开启 Token (tk_...) 方可开启接口（访问 MCP 接口同样强制要求会话访问 Token）"
    };
    let share_cmd = if anon {
        format!(
            "# 匿名直接开启共享（可提交 --timeout 与 --idle-timeout，不能超过后台上限）：\n\
             ttymcp --hub {ws_url} --timeout {def_ttl} --note \"环境说明\" --resource ./README.md"
        )
    } else {
        format!(
            "export TTYMCP_HUB=\"{ws_url}\"\n\
             export TTYMCP_TOKEN=\"tk_<开启Token>\"\n\
             ttymcp --timeout {def_ttl} --note \"环境说明\" --resource ./README.md"
        )
    };

    let once_tpl = format!("{public_base}/once/<once_token>");
    let agent_prompt = format!(
        "请访问一次性短链接 {once_tpl} 获取本地共享终端的 MCP 接入信息（仅可读取一次，读取后即焚），并根据其输出的内容连接和访问该 MCP 接口。"
    );

    let text = format!(
        "ttymcp-hub v{} — 本地 TTY 临时共享与受保护 MCP 协议网关\n\
         ========================================================================\n\
         {mode_line}\n\
         超时限制: 默认 {def_ttl} | 最大总超时 {max_ttl} | 最大空闲超时 {max_idle}\n\
         管理后台: {public_base}/admin\n\n\
         [1] 本地端开启共享 (默认保持本地双向可输入，输入 exit 或按 Ctrl-] 退出)\n\
         {share_cmd}\n\
         开启后终端将输出：机制一句话简介、MCP 入口、访问 Token(密码)、一次性短链接，以及一段可直接发给 Agent 的提示词。\n\n\
         [2] 发给 Code Agent 的接入提示词\n\
         直接将本地终端底部生成的提示词发给 Claude Code / Codex / Cursor 等 Agent：\n\n\
         {agent_prompt}\n\n\
         （Agent 访问该一次性链接后即可拿到 MCP 入口、Bearer 访问 Token 与操作指引，同时该一次性链接立即销毁。）\n",
        env!("CARGO_PKG_VERSION")
    );
    (StatusCode::OK, text).into_response()
}

pub fn render_root_usage_html(state: &HubState, headers: &HeaderMap) -> Response {
    let (public_base, ws_url) = state.resolve_urls(headers);
    let anon = state.is_anonymous_allowed();
    let def_ttl = format_duration_human(state.default_ttl_sec());
    let max_ttl = format_duration_human(state.max_ttl_sec());
    let max_idle = if state.max_idle_sec() == 0 {
        "不限制".into()
    } else {
        format_duration_human(state.max_idle_sec())
    };
    let admin_url = format!("{public_base}/admin");
    let mcp_pref_tpl = format!("{public_base}/mcp/<前缀>/<short_id>");
    let once_tpl = format!("{public_base}/once/<once_token>");

    let e_base = html_escape(&public_base);
    let e_ws = html_escape(&ws_url);
    let e_admin = html_escape(&admin_url);
    let e_mcp_pref = html_escape(&mcp_pref_tpl);
    let e_once_tpl = html_escape(&once_tpl);
    let e_def_ttl = html_escape(&def_ttl);
    let e_max_ttl = html_escape(&max_ttl);
    let e_max_idle = html_escape(&max_idle);
    let ver = env!("CARGO_PKG_VERSION");

    let (mode_badge, step1_html) = if anon {
        let cmd_anon = format!(
            "ttymcp --hub {ws_url} --timeout {def_ttl} --note \"环境说明\" --resource ./README.md"
        );
        let cmd_tok = format!(
            "export TTYMCP_HUB=\"{ws_url}\"\nexport TTYMCP_TOKEN=\"tk_<开启Token>\"\nttymcp --timeout {def_ttl}"
        );
        let e_cmd_anon = html_escape(&cmd_anon);
        let e_cmd_tok = html_escape(&cmd_tok);
        (
            "<span class=\"badge b-ok\">允许匿名开启（访问强制密码）</span>",
            format!(
                "<h2>1. 本地开启终端共享（本地保持可输入，自动生成访问密码与一次性链接）</h2>\
                 <p>当前服务端允许用户直接匿名开启共享。可通过 <code>--timeout</code>（或 <code>--ttl</code>）和 <code>--idle-timeout</code> 提交超时参数（<strong>不得超过后台上限：总超时 ≤ {e_max_ttl}，空闲 ≤ {e_max_idle}</strong>）：</p>\
                 <pre><code>{e_cmd_anon}</code><button onclick=\"cp(this)\" data-v=\"{e_cmd_anon}\">复制</button></pre>\
                 <p class=\"muted\">若持有带定制前缀（<code>{e_mcp_pref}</code>）的开启 Token，也可配置后启动：</p>\
                 <pre><code>{e_cmd_tok}</code><button onclick=\"cp(this)\" data-v=\"{e_cmd_tok}\">复制</button></pre>"
            ),
        )
    } else {
        let cmd_env = format!(
            "export TTYMCP_HUB=\"{ws_url}\"\nexport TTYMCP_TOKEN=\"tk_<开启Token>\"\n\n# 开启共享（超时不可超过后台上限：总超时 ≤ {max_ttl}，空闲 ≤ {max_idle}）：\nttymcp --timeout {def_ttl} --note \"环境说明\" --resource ./README.md"
        );
        let e_cmd_env = html_escape(&cmd_env);
        (
            "<span class=\"badge b-info\">需开启 Token（访问强制密码）</span>",
            format!(
                "<h2>1. 本地开启终端共享（本地保持可输入，自动生成访问密码与一次性链接）</h2>\
                 <p>先在 <a href=\"{e_admin}\">管理后台 (/admin)</a> 获取开启 Token（<code>tk_...</code>，可定制专属前缀 <code>{e_mcp_pref}</code>），再在本地终端运行（<strong>总超时上限 {e_max_ttl}，空闲上限 {e_max_idle}</strong>）：</p>\
                 <pre><code>{e_cmd_env}</code><button onclick=\"cp(this)\" data-v=\"{e_cmd_env}\">复制</button></pre>"
            ),
        )
    };

    let agent_prompt = format!(
        "请访问一次性短链接 {once_tpl} 获取本地共享终端的 MCP 接入信息（仅可读取一次，读取后即焚），并根据其输出的内容连接和访问该 MCP 接口。"
    );
    let replay_cmd = "ttymcp records\nttymcp replay latest --speed 2.0 --show-markers";
    let e_agent_prompt = html_escape(&agent_prompt);
    let e_replay = html_escape(replay_cmd);

    let html = format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>ttymcp Hub 使用指南</title>\
         <style>\
           :root{{--bg:#0f172a;--panel:#1e293b;--border:#334155;--text:#f1f5f9;--muted:#94a3b8;--accent:#38bdf8}}\
           *{{box-sizing:border-box}}\
           body{{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);padding:28px 16px;font-size:14px;line-height:1.6}}\
           .wrap{{max-width:860px;margin:0 auto}}\
           header{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:20px;padding-bottom:14px;border-bottom:1px solid var(--border)}}\
           h1{{margin:0;font-size:20px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}}\
           .dot{{width:9px;height:9px;border-radius:50%;background:#22c55e;display:inline-block}}\
           h2{{margin:0 0 10px;font-size:15px;color:var(--accent)}}\
           p{{margin:6px 0 10px;color:#cbd5e1}}\
           .card{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:18px 22px;margin-bottom:16px}}\
           .muted{{color:var(--muted);font-size:12px}}\
           a{{color:var(--accent);text-decoration:none}}\
           a.btn{{background:#1d4ed8;border:1px solid #2563eb;color:#fff;padding:7px 14px;border-radius:6px;font-size:13px;font-weight:500}}\
           a.btn:hover{{opacity:.92}}\
           code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#0b1120;padding:2px 6px;border-radius:4px;font-size:12px}}\
           pre{{position:relative;background:#0b1120;border:1px solid var(--border);border-radius:6px;padding:12px 66px 12px 14px;overflow-x:auto;margin:8px 0}}\
           pre code{{background:none;padding:0;line-height:1.55}}\
           pre button{{position:absolute;top:8px;right:8px;background:#0f766e;color:#fff;border:1px solid #14b8a6;border-radius:5px;padding:3px 9px;font-size:12px;cursor:pointer}}\
           .badge{{padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600}}\
           .b-ok{{background:rgba(34,197,94,.16);color:#4ade80}}\
           .b-info{{background:rgba(56,189,248,.16);color:#38bdf8}}\
           ul{{margin:8px 0 0;padding-left:18px;color:#cbd5e1;font-size:13px}}\
           li{{margin:4px 0}}\
         </style></head><body><div class=\"wrap\">\
         <header>\
           <div>\
             <h1><span class=\"dot\"></span> ttymcp-hub <span class=\"muted\">v{ver}</span> {mode_badge}</h1>\
             <div class=\"muted\" style=\"margin-top:4px\">Hub: <code>{e_base}</code> &nbsp;|&nbsp; WS: <code>{e_ws}</code> &nbsp;|&nbsp; 默认超时: <code>{e_def_ttl}</code> (上限 <code>{e_max_ttl}</code> / 空闲上限 <code>{e_max_idle}</code>)</div>\
           </div>\
           <a class=\"btn\" href=\"{e_admin}\">进入管理后台 (/admin)</a>\
         </header>\
         <div class=\"card\">{step1_html}</div>\
         <div class=\"card\">\
           <h2>2. 复制提示词交给 Code Agent 自动提取凭据并接入</h2>\
           <p>本地 <code>ttymcp</code> 开启后会输出 <strong>MCP 入口、访问 Token、机制一句话简介、一次性链接（<code>{e_once_tpl}</code>）</strong>，并在底部直接生成一段<strong>给 Code Agent 的提示词</strong>：</p>\
           <pre><code>{e_agent_prompt}</code><button onclick=\"cp(this)\" data-v=\"{e_agent_prompt}\">复制</button></pre>\
           <div class=\"muted\">把终端里生成的真实提示词粘贴给 Claude Code / Codex / Cursor 等 Agent 后，Agent 访问该一次性链接即可一步拿到 MCP 入口、Bearer 访问 Token 与接入说明（同时该一次性链接立即销毁，防止凭据二次泄露）。</div>\
         </div>\
         <div class=\"card\">\
           <h2>3. 本地双向协同输入与全程录像回放</h2>\
           <ul>\
             <li><strong>本地与 Agent 同步可输入</strong>：共享期间本地终端可正常输入命令与操作（<code>Ctrl-C</code> 正常中断 Shell 内子任务）；在 Shell 内执行 <code>exit</code> 或随时按 <code>Ctrl-]</code> 即可结束共享并立即销毁远端 MCP 接口。</li>\
             <li><strong>asciicast (<code>.cast</code>) 本地回放</strong>：全程自动录制在 <code>~/.local/share/ttymcp/records/</code>，随时回放：</li>\
           </ul>\
           <pre><code>{e_replay}</code><button onclick=\"cp(this)\" data-v=\"{e_replay}\">复制</button></pre>\
         </div>\
         </div>\
         <script>function cp(b){{navigator.clipboard.writeText(b.getAttribute('data-v')).then(()=>{{const t=b.textContent;b.textContent='已复制';setTimeout(()=>b.textContent=t,1200)}})}}</script>\
         </body></html>"
    );

    Html(html).into_response()
}

async fn favicon_handler() -> impl IntoResponse {
    (
        StatusCode::NO_CONTENT,
        [(header::CACHE_CONTROL, "public, max-age=86400")],
    )
}
