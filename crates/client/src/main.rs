mod pty;
mod recorder;
mod ws_client;

use crate::pty::PtyEngine;
use crate::recorder::{
    CastRecorder, cmd_list_records, cmd_replay, default_records_dir, make_default_record_path,
    resolve_record_target,
};
use crate::ws_client::{WsConn, connect_and_register, is_timeout_err, parse_ws_url};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tungstenite::Message;
use ttymcp_proto::{
    ClientMsg, HubMsg, MECHANISM_INTRO, ResourceDecl, RpcOp, RpcResult, format_duration_human,
    parse_duration_sec, resolve_special_key,
};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static WINCH_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

extern "C" fn on_winch_signal(_sig: libc::c_int) {
    WINCH_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_term_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // Do not set SA_RESTART so blocking reads wake up promptly
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());

        let mut sa_w: libc::sigaction = std::mem::zeroed();
        sa_w.sa_sigaction = on_winch_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa_w.sa_mask);
        sa_w.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGWINCH, &sa_w, std::ptr::null_mut());
    }
}

struct RawTerminalGuard {
    fd: i32,
    orig: libc::termios,
    active: bool,
}

impl RawTerminalGuard {
    fn enter_stdin_raw() -> Option<Self> {
        let fd = libc::STDIN_FILENO;
        unsafe {
            if libc::isatty(fd) != 1 {
                return None;
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return None;
            }
            let mut raw = orig;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self {
                fd,
                orig,
                active: true,
            })
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
            self.active = false;
        }
    }
}

fn print_usage() {
    eprintln!(
        "ttymcp v{} — Expose local PTY over WebSocket Hub as a password-protected MCP Endpoint.\n\n\
USAGE:\n  \
  ttymcp [share] --hub <WS_URL> [--token <OPEN_TOKEN>] [OPTIONS]\n  \
  ttymcp records [--dir <DIR>]\n  \
  ttymcp replay [FILE_OR_ID|latest] [--speed <X>] [--max-idle <SEC>] [--cat] [--show-markers]\n\n\
SHARE OPTIONS:\n  \
  --hub <WS_URL>           Hub URL, e.g. wss://tty.example.com/ws [env: TTYMCP_HUB]\n  \
  --token <OPEN_TOKEN>     Opening token [env: TTYMCP_TOKEN] (optional when hub allows anonymous opening)\n  \
  -t, --timeout, --ttl <D> Requested session timeout, e.g. 30m, 2h (must not exceed hub admin limit)\n  \
  --idle-timeout <DUR>     Requested idle timeout, e.g. 20m (must not exceed hub admin limit)\n  \
  --password <SECRET>      Optional custom MCP access password (auto-generated if omitted)\n  \
  --shell <PATH>           Shell executable (default: $SHELL or /bin/sh)\n  \
  --cwd <DIR>              Initial working directory (default: current directory)\n  \
  --note <TEXT>            Context instructions exposed to Code Agent via MCP\n  \
  --note-file <PATH>       Read context instructions from file\n  \
  --resource <[NAME=]PATH> Expose read-only file as MCP resource `tty://files/<NAME>` (repeatable)\n  \
  --record <PATH>          Custom asciicast (.cast) output path\n  \
  --no-record              Disable local session recording\n  \
  --readonly               Disable local keyboard input (watch-only; Ctrl-C revokes immediately)\n  \
                           Default is Interactive Co-op Mode: type normally, exit shell or press Ctrl-] to stop.\n  \
  -h, --help               Show this help",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Clone)]
struct LocalResource {
    decl: ResourceDecl,
    path: PathBuf,
}

struct ShareOpts {
    hub_url: String,
    token: Option<String>,
    ttl_sec: Option<u64>,
    idle_timeout_sec: Option<u64>,
    access_token: Option<String>,
    shell: String,
    cwd: PathBuf,
    note: Option<String>,
    resources: Vec<LocalResource>,
    record_path: Option<PathBuf>,
    no_record: bool,
    readonly: bool,
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }

    let res = match raw_args.first().map(String::as_str) {
        Some("records") | Some("list") => run_records_cmd(&raw_args[1..]),
        Some("replay") | Some("play") => run_replay_cmd(&raw_args[1..]),
        Some("share") => run_share_cmd(&raw_args[1..]),
        _ => run_share_cmd(&raw_args),
    };

    if let Err(e) = res {
        eprintln!("[ttymcp] Error: {e}");
        std::process::exit(1);
    }
}

fn run_records_cmd(args: &[String]) -> Result<(), String> {
    let mut dir = default_records_dir();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => {
                dir = PathBuf::from(it.next().ok_or("missing value for --dir")?);
            }
            other => return Err(format!("unknown option for records: '{other}'")),
        }
    }
    cmd_list_records(&dir)
}

fn run_replay_cmd(args: &[String]) -> Result<(), String> {
    let mut dir = default_records_dir();
    let mut target: Option<String> = None;
    let mut speed = 1.0f64;
    let mut max_idle = 2.0f64;
    let mut cat_only = false;
    let mut show_markers = false;

    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => dir = PathBuf::from(it.next().ok_or("missing value for --dir")?),
            "--speed" | "-s" => {
                let v = it.next().ok_or("missing value for --speed")?;
                speed = v.parse().map_err(|_| format!("invalid --speed: '{v}'"))?;
            }
            "--max-idle" => {
                let v = it.next().ok_or("missing value for --max-idle")?;
                max_idle = v
                    .parse()
                    .map_err(|_| format!("invalid --max-idle: '{v}'"))?;
            }
            "--cat" => cat_only = true,
            "--show-markers" | "-m" => show_markers = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option for replay: '{other}'"));
            }
            pos => target = Some(pos.to_string()),
        }
    }

    let tgt = target.as_deref().unwrap_or("latest");
    let resolved = resolve_record_target(&dir, tgt)?;
    cmd_replay(&resolved, speed, max_idle, cat_only, show_markers)
}

fn detect_default_shell() -> String {
    if let Ok(s) = std::env::var("SHELL")
        && !s.trim().is_empty()
    {
        return s;
    }
    // Android Termux sets PREFIX=/data/data/com.termux/files/usr (no /bin/sh on unrooted Android)
    if let Ok(prefix) = std::env::var("PREFIX") {
        let p = prefix.trim_end_matches('/');
        for cand in [format!("{p}/bin/bash"), format!("{p}/bin/sh")] {
            if Path::new(&cand).is_file() {
                return cand;
            }
        }
    }
    for cand in ["/bin/bash", "/bin/sh", "/system/bin/sh"] {
        if Path::new(cand).is_file() {
            return cand.to_string();
        }
    }
    "/bin/sh".into()
}

fn parse_share_opts(args: &[String]) -> Result<ShareOpts, String> {
    let mut hub_url = std::env::var("TTYMCP_HUB").ok();
    let mut token = std::env::var("TTYMCP_TOKEN").ok();
    let mut ttl_sec = None;
    let mut idle_timeout_sec = None;
    let mut access_token = None;
    let mut shell = detect_default_shell();
    let mut cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut notes: Vec<String> = Vec::new();
    let mut resources: Vec<LocalResource> = Vec::new();
    let mut record_path = None;
    let mut no_record = false;
    let mut readonly = false;

    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--hub" => hub_url = Some(it.next().ok_or("missing value for --hub")?.clone()),
            "--token" => token = Some(it.next().ok_or("missing value for --token")?.clone()),
            "-t" | "--timeout" | "--ttl" => {
                let v = it.next().ok_or("missing value for --timeout/--ttl")?;
                ttl_sec = Some(parse_duration_sec(v)?);
            }
            "--idle-timeout" | "--idle" => {
                let v = it.next().ok_or("missing value for --idle-timeout")?;
                idle_timeout_sec = Some(parse_duration_sec(v)?);
            }
            "--password" | "--access-token" => {
                access_token = Some(
                    it.next()
                        .ok_or("missing value for --password/--access-token")?
                        .clone(),
                );
            }
            "--shell" => shell = it.next().ok_or("missing value for --shell")?.clone(),
            "--cwd" => cwd = PathBuf::from(it.next().ok_or("missing value for --cwd")?),
            "--note" => notes.push(it.next().ok_or("missing value for --note")?.clone()),
            "--note-file" => {
                let p = it.next().ok_or("missing value for --note-file")?;
                let content =
                    fs::read_to_string(p).map_err(|e| format!("read --note-file '{p}': {e}"))?;
                notes.push(content);
            }
            "--resource" => {
                let spec = it.next().ok_or("missing value for --resource")?;
                resources.push(parse_resource_spec(spec, resources.len() + 1)?);
            }
            "--record" => {
                record_path = Some(PathBuf::from(
                    it.next().ok_or("missing value for --record")?,
                ));
            }
            "--no-record" => no_record = true,
            "--readonly" | "--watch" => readonly = true,
            "-i" | "--interactive" => readonly = false,
            other => return Err(format!("unknown argument: '{other}' (use --help)")),
        }
    }

    let hub_url =
        hub_url.ok_or("missing --hub <WS_URL> (or set TTYMCP_HUB environment variable)")?;
    let token = token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    if !cwd.is_dir() {
        return Err(format!("--cwd '{}' is not a valid directory", cwd.display()));
    }
    let cwd = fs::canonicalize(&cwd).unwrap_or(cwd);

    // Deduplicate resource names check
    let mut seen = HashMap::new();
    for r in &resources {
        if seen.insert(r.decl.name.clone(), true).is_some() {
            return Err(format!("duplicate resource name '{}'", r.decl.name));
        }
    }

    let note = if notes.is_empty() {
        None
    } else {
        Some(notes.join("\n\n"))
    };

    Ok(ShareOpts {
        hub_url,
        token,
        ttl_sec,
        idle_timeout_sec,
        access_token: access_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        shell,
        cwd,
        note,
        resources,
        record_path,
        no_record,
        readonly,
    })
}

fn parse_resource_spec(spec: &str, idx: usize) -> Result<LocalResource, String> {
    let (explicit_name, path_str) = match spec.split_once('=') {
        Some((n, p)) if !n.trim().is_empty() && !p.trim().is_empty() => (Some(n.trim()), p.trim()),
        _ => (None, spec.trim()),
    };

    let path = PathBuf::from(path_str);
    let meta = fs::metadata(&path)
        .map_err(|e| format!("cannot access --resource '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("--resource '{}' is not a regular file", path.display()));
    }
    let canonical = fs::canonicalize(&path).unwrap_or(path);
    let filename = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("resource")
        .to_string();

    let raw_name = explicit_name.unwrap_or(&filename);
    let safe_name: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let name = if safe_name.is_empty() {
        format!("doc_{idx}")
    } else {
        safe_name
    };

    let mime_type = guess_mime(&canonical).to_string();

    Ok(LocalResource {
        decl: ResourceDecl {
            name,
            title: filename,
            description: None,
            mime_type,
            size_bytes: Some(meta.len()),
        },
        path: canonical,
    })
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("md" | "markdown") => "text/markdown",
        Some("json") => "application/json",
        Some("toml" | "yaml" | "yml" | "ini" | "conf") => "text/plain",
        Some("rs" | "zig" | "go" | "py" | "js" | "ts" | "sh" | "c" | "h" | "cpp") => "text/plain",
        Some("html" | "htm") => "text/html",
        _ => "text/plain",
    }
}

fn run_share_cmd(args: &[String]) -> Result<(), String> {
    let opts = parse_share_opts(args)?;
    let ws_url = parse_ws_url(&opts.hub_url)?;

    install_signal_handlers();

    let (cols, rows) = detect_terminal_size();
    let hostname = detect_hostname();
    let username = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "user".into());
    let os_info = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let cwd_str = opts.cwd.to_string_lossy().into_owned();
    let res_decls: Vec<ResourceDecl> = opts.resources.iter().map(|r| r.decl.clone()).collect();

    let reg_msg = ClientMsg::Register {
        hostname: hostname.clone(),
        username: username.clone(),
        os: os_info.clone(),
        shell: opts.shell.clone(),
        cwd: cwd_str.clone(),
        cols,
        rows,
        ttl_sec: opts.ttl_sec,
        idle_timeout_sec: opts.idle_timeout_sec,
        access_token: opts.access_token.clone(),
        note: opts.note.clone(),
        resources: res_decls.clone(),
        resume_short_id: None,
        resume_secret: None,
    };

    let (mut ws, reply) = connect_and_register(&ws_url, opts.token.as_deref(), &reg_msg)?;
    let HubMsg::Registered {
        short_id,
        mcp_url,
        sse_url,
        access_token,
        once_url,
        intro,
        expires_at,
        idle_timeout_sec,
        resume_secret,
        ..
    } = reply
    else {
        return Err("unexpected register response from hub".into());
    };

    // Initialize local .cast recorder BEFORE spawning PTY so even initial shell prompt is recorded
    let recorder = if opts.no_record {
        None
    } else {
        let rec_path = opts
            .record_path
            .clone()
            .unwrap_or_else(|| make_default_record_path(&default_records_dir(), &short_id));
        let title = format!("ttymcp {short_id} ({cwd_str})");
        Some(Arc::new(CastRecorder::create(
            rec_path,
            cols,
            rows,
            &opts.shell,
            &title,
        )?))
    };

    let intro_text = if intro.trim().is_empty() {
        MECHANISM_INTRO
    } else {
        intro.as_str()
    };
    let ttl_rem = (expires_at - unix_now_sec()).max(0) as u64;
    let idle_str = if idle_timeout_sec == 0 {
        "不限".into()
    } else {
        format_duration_human(idle_timeout_sec)
    };
    let exit_hint = if !opts.readonly {
        "双向可输入（本地正常敲命令；输入 exit 或按 Ctrl-] 结束共享并销毁接口）"
    } else {
        "只读观看模式（按 Ctrl-C 立即断开并销毁接口）"
    };

    // Print connection credentials BEFORE entering raw mode or spawning PTY so layout stays crisp
    eprintln!("========================================================================");
    eprintln!(" ttymcp 终端共享已开启");
    eprintln!(" 机制简介   : {intro_text}");
    eprintln!(" MCP 入口   : {mcp_url}");
    eprintln!(" 兼容 SSE   : {sse_url}");
    eprintln!(" 访问 Token : {access_token}  (HTTP Header: Authorization: Bearer {access_token})");
    if let Some(ref once) = once_url {
        eprintln!(" 一次性链接 : {once}  (访问方提取一次即焚)");
    }
    eprintln!(
        " 超时设置   : 总超时 ~{} | 空闲超时 {}",
        format_duration_human(ttl_rem),
        idle_str
    );
    if let Some(ref rec) = recorder {
        eprintln!(" 本地录像   : {}", rec.path().display());
    }
    eprintln!(" 本地操作   : {exit_hint}");
    if let Some(ref once) = once_url {
        eprintln!("------------------------------------------------------------------------");
        eprintln!(" [发给 Code Agent 的提示词]");
        eprintln!();
        eprintln!(
            "请访问一次性短链接 {once} 获取本地共享终端的 MCP 接入信息（仅可读取一次，读取后即焚），并根据其输出的内容连接和访问该 MCP 接口。"
        );
        eprintln!();
    }
    eprintln!("========================================================================");

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let _raw_guard = if !opts.readonly {
        RawTerminalGuard::enter_stdin_raw()
    } else {
        None
    };

    let pty = PtyEngine::spawn(
        &opts.shell,
        Some(&opts.cwd),
        cols,
        rows,
        recorder.clone(),
        Arc::clone(&shutdown_flag),
    )?;

    if _raw_guard.is_some() {
        spawn_interactive_stdin_forwarder(Arc::clone(&pty), Arc::clone(&shutdown_flag));
    }

    let res_map: Arc<HashMap<String, LocalResource>> = Arc::new(
        opts.resources
            .iter()
            .map(|r| (r.decl.name.clone(), r.clone()))
            .collect(),
    );

    let (out_tx, out_rx) = mpsc::channel::<ClientMsg>();
    let mut server_closed_reason: Option<String> = None;

    // Main WebSocket & reconnect loop
    'outer: loop {
        let loop_outcome = pump_ws(
            &mut ws,
            &out_tx,
            &out_rx,
            &pty,
            &res_map,
            &shutdown_flag,
        );

        match loop_outcome {
            WsLoopExit::LocalShutdown => {
                let reason = if pty.status().0 {
                    "client_closed"
                } else {
                    "pty_exited"
                };
                if let Ok(json) = serde_json::to_string(&ClientMsg::Close {
                    reason: reason.to_string(),
                }) {
                    let _ = ws.send(Message::Text(json.into()));
                }
                let _ = ws.close(None);
                let _ = ws.flush();
                break 'outer;
            }
            WsLoopExit::HubClosed(reason) => {
                server_closed_reason = Some(reason);
                let _ = ws.close(None);
                break 'outer;
            }
            WsLoopExit::TransportDropped(_err) => {
                if SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
                    || shutdown_flag.load(Ordering::SeqCst)
                {
                    break 'outer;
                }
                // Attempt quick auto-reconnect within 12s grace window
                let deadline = Instant::now() + Duration::from_secs(12);
                let mut reconnected = false;
                while Instant::now() < deadline {
                    if SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
                        || shutdown_flag.load(Ordering::SeqCst)
                    {
                        break 'outer;
                    }
                    std::thread::sleep(Duration::from_millis(800));
                    let (cur_cols, cur_rows) = detect_terminal_size();
                    let resume_msg = ClientMsg::Register {
                        hostname: hostname.clone(),
                        username: username.clone(),
                        os: os_info.clone(),
                        shell: opts.shell.clone(),
                        cwd: cwd_str.clone(),
                        cols: cur_cols,
                        rows: cur_rows,
                        ttl_sec: opts.ttl_sec,
                        idle_timeout_sec: opts.idle_timeout_sec,
                        access_token: opts.access_token.clone(),
                        note: opts.note.clone(),
                        resources: res_decls.clone(),
                        resume_short_id: Some(short_id.clone()),
                        resume_secret: Some(resume_secret.clone()),
                    };
                    if let Ok((new_ws, HubMsg::Registered { resumed: true, .. })) =
                        connect_and_register(&ws_url, opts.token.as_deref(), &resume_msg)
                    {
                        ws = new_ws;
                        reconnected = true;
                        break;
                    }
                }
                if !reconnected {
                    server_closed_reason =
                        Some("WebSocket connection lost and reconnect window elapsed".into());
                    break 'outer;
                }
            }
        }
    }

    drop(_raw_guard);
    pty.shutdown();

    eprintln!("\n================================================================");
    if let Some(reason) = server_closed_reason {
        eprintln!(" [ttymcp] Session ended by hub: {reason}");
    } else {
        eprintln!(" [ttymcp] Session closed & short link invalidated.");
    }
    if let Some(ref rec) = recorder {
        eprintln!(" [ttymcp] Replay command: ttymcp replay {}", rec.path().display());
    }
    eprintln!("================================================================");

    Ok(())
}

enum WsLoopExit {
    LocalShutdown,
    HubClosed(String),
    TransportDropped(String),
}

fn pump_ws(
    ws: &mut WsConn,
    out_tx: &mpsc::Sender<ClientMsg>,
    out_rx: &mpsc::Receiver<ClientMsg>,
    pty: &Arc<PtyEngine>,
    res_map: &Arc<HashMap<String, LocalResource>>,
    shutdown_flag: &Arc<AtomicBool>,
) -> WsLoopExit {
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return WsLoopExit::LocalShutdown;
        }

        if WINCH_REQUESTED.swap(false, Ordering::SeqCst) {
            let (c, r) = detect_terminal_size();
            let _ = pty.resize(c, r);
        }

        // Drain outbound RPC responses
        while let Ok(msg) = out_rx.try_recv() {
            if let Ok(txt) = serde_json::to_string(&msg)
                && let Err(e) = ws.send(Message::Text(txt.into()))
            {
                return WsLoopExit::TransportDropped(e.to_string());
            }
        }

        match ws.read() {
            Ok(Message::Text(txt)) => {
                let Ok(hub_msg) = serde_json::from_str::<HubMsg>(&txt) else {
                    continue;
                };
                match hub_msg {
                    HubMsg::RpcReq { req_id, op } => {
                        let tx = out_tx.clone();
                        let pty_c = Arc::clone(pty);
                        let res_c = Arc::clone(res_map);
                        std::thread::spawn(move || {
                            let result = execute_rpc(&pty_c, &res_c, op);
                            let _ = tx.send(ClientMsg::RpcResp { req_id, result });
                        });
                    }
                    HubMsg::SessionClosed { reason } => {
                        return WsLoopExit::HubClosed(reason);
                    }
                    HubMsg::Error { code, message } => {
                        return WsLoopExit::HubClosed(format!("{code}: {message}"));
                    }
                    HubMsg::Registered { .. } => {}
                }
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                let _ = ws.flush();
            }
            Ok(Message::Close(_)) => {
                return WsLoopExit::HubClosed("connection closed by hub".into());
            }
            Ok(Message::Binary(_)) | Ok(Message::Frame(_)) => {}
            Err(e) if is_timeout_err(&e) => {
                // Normal 50ms poll tick
            }
            Err(e) => {
                return WsLoopExit::TransportDropped(e.to_string());
            }
        }
    }
}

fn execute_rpc(
    pty: &PtyEngine,
    res_map: &HashMap<String, LocalResource>,
    op: RpcOp,
) -> RpcResult {
    match op {
        RpcOp::TtySend {
            input,
            key,
            wait_ms,
            idle_ms,
            until,
            max_bytes,
            strip_ansi,
        } => {
            let mut bytes = Vec::with_capacity(input.len() + 8);
            bytes.extend_from_slice(input.as_bytes());
            if let Some(ref k) = key {
                match resolve_special_key(k) {
                    Ok(seq) => bytes.extend_from_slice(seq),
                    Err(msg) => return RpcResult::Error { message: msg },
                }
            }
            let preview: String = input
                .chars()
                .take(60)
                .map(|c| if c == '\n' || c == '\r' { '↵' } else { c })
                .collect();
            let marker = match key {
                Some(ref k) if !preview.is_empty() => format!("tty_send({preview} + <{k}>)"),
                Some(ref k) => format!("tty_send(<{k}>)"),
                None => format!("tty_send({preview})"),
            };

            match pty.send_and_wait(
                &bytes,
                &marker,
                wait_ms,
                idle_ms,
                until.as_deref(),
                max_bytes,
                strip_ansi,
            ) {
                Ok(o) => RpcResult::TtyOutput {
                    output: o.output,
                    from_cursor: o.from_cursor,
                    next_cursor: o.next_cursor,
                    dropped_bytes: o.dropped_bytes,
                    truncated: o.truncated,
                    matched_until: o.matched_until,
                    pty_alive: o.pty_alive,
                    exit_code: o.exit_code,
                },
                Err(message) => RpcResult::Error { message },
            }
        }
        RpcOp::TtyRead {
            cursor,
            tail_bytes,
            wait_ms,
            idle_ms,
            until,
            max_bytes,
            strip_ansi,
        } => {
            let o = pty.read_and_wait(
                cursor,
                tail_bytes,
                wait_ms,
                idle_ms,
                until.as_deref(),
                max_bytes,
                strip_ansi,
            );
            RpcResult::TtyOutput {
                output: o.output,
                from_cursor: o.from_cursor,
                next_cursor: o.next_cursor,
                dropped_bytes: o.dropped_bytes,
                truncated: o.truncated,
                matched_until: o.matched_until,
                pty_alive: o.pty_alive,
                exit_code: o.exit_code,
            }
        }
        RpcOp::TtyStatus => {
            let (pty_alive, exit_code, cols, rows, earliest_cursor, next_cursor) = pty.status();
            RpcResult::Status {
                pty_alive,
                exit_code,
                cols,
                rows,
                earliest_cursor,
                next_cursor,
            }
        }
        RpcOp::TtyResize { cols, rows } => match pty.resize(cols, rows) {
            Ok(()) => {
                let (pty_alive, exit_code, cols, rows, earliest_cursor, next_cursor) = pty.status();
                RpcResult::Status {
                    pty_alive,
                    exit_code,
                    cols,
                    rows,
                    earliest_cursor,
                    next_cursor,
                }
            }
            Err(message) => RpcResult::Error { message },
        },
        RpcOp::ReadResource { name } => {
            let Some(res) = res_map.get(&name) else {
                return RpcResult::Error {
                    message: format!("resource '{name}' is not whitelisted on this client"),
                };
            };
            const MAX_RES_BYTES: usize = 256 * 1024;
            match fs::read(&res.path) {
                Ok(raw) => {
                    let truncated = raw.len() > MAX_RES_BYTES;
                    let slice = if truncated {
                        &raw[..MAX_RES_BYTES]
                    } else {
                        &raw[..]
                    };
                    let mut text = String::from_utf8_lossy(slice).into_owned();
                    if truncated {
                        text.push_str("\n\n[ttymcp: resource file truncated at 256 KiB]");
                    }
                    RpcResult::ResourceContent {
                        mime_type: res.decl.mime_type.clone(),
                        text,
                    }
                }
                Err(e) => RpcResult::Error {
                    message: format!("failed to read resource '{}': {e}", res.decl.title),
                },
            }
        }
    }
}

fn spawn_interactive_stdin_forwarder(pty: Arc<PtyEngine>, shutdown_flag: Arc<AtomicBool>) {
    std::thread::Builder::new()
        .name("stdin-fwd".into())
        .spawn(move || {
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            let mut buf = [0u8; 256];
            while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed)
                && !shutdown_flag.load(Ordering::Relaxed)
            {
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                    let n = unsafe {
                        libc::read(
                            libc::STDIN_FILENO,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                    let slice = &buf[..n as usize];
                    // 0x1D is Ctrl-] (standard escape shortcut to leave shared session)
                    if let Some(pos) = slice.iter().position(|&b| b == 0x1d) {
                        if pos > 0 {
                            let _ = pty.write_raw(&slice[..pos], false);
                        }
                        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
                        break;
                    }
                    let _ = pty.write_raw(slice, false);
                }
            }
        })
        .ok();
}

fn detect_terminal_size() -> (u16, u16) {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        for &fd in &[libc::STDOUT_FILENO, libc::STDIN_FILENO, libc::STDERR_FILENO] {
            if libc::isatty(fd) == 1 && libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) == 0 {
                let cols = if ws.ws_col > 0 { ws.ws_col } else { 120 };
                let rows = if ws.ws_row > 0 { ws.ws_row } else { 36 };
                return (cols, rows);
            }
        }
    }
    (120, 36)
}

fn detect_hostname() -> String {
    let mut buf = [0u8; 256];
    unsafe {
        if libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if len > 0 {
                return String::from_utf8_lossy(&buf[..len]).into_owned();
            }
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into())
}

fn unix_now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
