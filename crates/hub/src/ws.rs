use crate::crypto::{ct_eq, random_base62, unix_now};
use crate::db::{NewSessionRow, VerifiedToken};
use crate::state::{HubState, HubWsCmd, LiveSession};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use ttymcp_proto::{ClientMsg, HubMsg, MECHANISM_INTRO, format_duration_human};

#[derive(Debug, Default, Deserialize)]
pub struct WsQuery {
    pub token: Option<String>,
}

pub async fn ws_handler(
    State(state): State<Arc<HubState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let raw_token = extract_bearer(&headers)
        .or(query.token.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let now = unix_now();
    let verified = match raw_token {
        Some(tok) => match state.db.verify_client_token(tok, now) {
            Ok(v) => v,
            Err(msg) => return (StatusCode::UNAUTHORIZED, msg).into_response(),
        },
        None => {
            if !state.is_anonymous_allowed() {
                return (
                    StatusCode::UNAUTHORIZED,
                    "anonymous opening is disabled; opening token required (--token or TTYMCP_TOKEN)",
                )
                    .into_response();
            }
            VerifiedToken {
                id: 0,
                name: "anonymous".into(),
                max_ttl_sec: None,
                custom_prefix: None,
            }
        }
    };

    let client_ip = extract_client_ip(&headers, peer_addr);
    let public_base = state.resolve_public_base(&headers);

    ws.on_upgrade(move |socket| handle_socket(state, socket, verified, client_ip, public_base))
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let val = headers.get("authorization")?.to_str().ok()?;
    val.strip_prefix("Bearer ")
        .or_else(|| val.strip_prefix("bearer "))
        .map(str::trim)
}

fn extract_client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty())
    {
        return first.to_string();
    }
    if let Some(xri) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xri.to_string();
    }
    peer.ip().to_string()
}

async fn handle_socket(
    state: Arc<HubState>,
    mut socket: WebSocket,
    verified: VerifiedToken,
    client_ip: String,
    public_base: String,
) {
    // Step 1: Wait up to 10s for ClientMsg::Register
    let reg_msg = match tokio::time::timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => match serde_json::from_str::<ClientMsg>(&text) {
            Ok(m) => m,
            Err(e) => {
                let _ = send_hub_msg(
                    &mut socket,
                    &HubMsg::Error {
                        code: "bad_register".into(),
                        message: format!("invalid register payload: {e}"),
                    },
                )
                .await;
                return;
            }
        },
        _ => return,
    };

    let ClientMsg::Register {
        hostname,
        username,
        os,
        shell,
        cwd,
        cols,
        rows,
        ttl_sec,
        idle_timeout_sec,
        access_token: req_access_token,
        note,
        resources,
        resume_short_id,
        resume_secret,
    } = reg_msg
    else {
        let _ = send_hub_msg(
            &mut socket,
            &HubMsg::Error {
                code: "expected_register".into(),
                message: "first message must be register".into(),
            },
        )
        .await;
        return;
    };

    let (ws_tx, mut ws_rx) = mpsc::channel::<HubWsCmd>(64);
    let now = unix_now();

    // Step 2: Check if resuming an existing session within grace window
    let (session, my_seq, resumed) = if let (Some(rid), Some(rsec)) =
        (resume_short_id.as_deref(), resume_secret.as_deref())
        && let Some(existing) = state.get_live(rid)
        && existing.token_id == verified.id
        && ct_eq(existing.resume_secret.as_bytes(), rsec.as_bytes())
        && existing.is_expired(now).is_none()
    {
        let seq = existing.conn_seq.fetch_add(1, Ordering::SeqCst) + 1;
        *existing.ws_tx.lock().unwrap() = Some(ws_tx);
        *existing.dims.lock().unwrap() = (cols, rows);
        existing.disconnected_since.store(0, Ordering::SeqCst);
        existing.touch(now);
        state.db.set_session_status(&existing.short_id, "active");
        state.db.update_session_dims(&existing.short_id, cols, rows);
        (existing, seq, true)
    } else {
        // Strictly enforce admin-configured timeout limits (rejecting any request that exceeds them!)
        let global_max_ttl = state.max_ttl_sec();
        let max_allowed_ttl = match verified.max_ttl_sec {
            Some(tok_max) => global_max_ttl.min(tok_max),
            None => global_max_ttl,
        }
        .max(30);

        let effective_ttl = match ttl_sec {
            Some(req_ttl) => {
                if req_ttl < 30 {
                    let _ = send_hub_msg(
                        &mut socket,
                        &HubMsg::Error {
                            code: "invalid_timeout".into(),
                            message: "超时时间不能小于 30s".into(),
                        },
                    )
                    .await;
                    return;
                }
                if req_ttl > max_allowed_ttl {
                    let _ = send_hub_msg(
                        &mut socket,
                        &HubMsg::Error {
                            code: "timeout_exceeded".into(),
                            message: format!(
                                "提交的超时时间 ({}) 超过管理后台限制 ({})",
                                format_duration_human(req_ttl),
                                format_duration_human(max_allowed_ttl)
                            ),
                        },
                    )
                    .await;
                    return;
                }
                req_ttl
            }
            None => state.default_ttl_sec().min(max_allowed_ttl).max(30),
        };

        let max_allowed_idle = state.max_idle_sec();
        let effective_idle = match idle_timeout_sec {
            Some(req_idle) => {
                if max_allowed_idle > 0 && (req_idle == 0 || req_idle > max_allowed_idle) {
                    let req_desc = if req_idle == 0 {
                        "不限(0)".into()
                    } else {
                        format_duration_human(req_idle)
                    };
                    let _ = send_hub_msg(
                        &mut socket,
                        &HubMsg::Error {
                            code: "idle_timeout_exceeded".into(),
                            message: format!(
                                "提交的空闲超时 ({}) 超过管理后台限制 ({})",
                                req_desc,
                                format_duration_human(max_allowed_idle)
                            ),
                        },
                    )
                    .await;
                    return;
                }
                if req_idle > 0 && req_idle < 30 {
                    let _ = send_hub_msg(
                        &mut socket,
                        &HubMsg::Error {
                            code: "invalid_idle_timeout".into(),
                            message: "空闲超时时间不能小于 30s".into(),
                        },
                    )
                    .await;
                    return;
                }
                if req_idle == 0 {
                    0
                } else {
                    req_idle.min(effective_ttl)
                }
            }
            None => {
                if max_allowed_idle == 0 {
                    0
                } else {
                    max_allowed_idle.min(effective_ttl)
                }
            }
        };

        let mcp_access_token = match req_access_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(custom) => {
                if custom.len() < 6 || custom.len() > 128 {
                    let _ = send_hub_msg(
                        &mut socket,
                        &HubMsg::Error {
                            code: "invalid_access_token".into(),
                            message: "自定义访问密码长度需在 6~128 字符之间".into(),
                        },
                    )
                    .await;
                    return;
                }
                custom
            }
            None => format!("at_{}", random_base62(24)),
        };

        // Mint a new 16-char Base62 short_id and 28-char burn-after-reading once_token
        let mut short_id = random_base62(16);
        while state.get_live(&short_id).is_some() {
            short_id = random_base62(16);
        }
        let once_token = random_base62(28);
        let secret = random_base62(32);
        let expires_at = now + effective_ttl as i64;
        let path_prefix = verified.custom_prefix.clone();

        if let Err(e) = state.db.insert_session(&NewSessionRow {
            short_id: &short_id,
            path_prefix: path_prefix.as_deref(),
            token_id: verified.id,
            token_name: &verified.name,
            client_ip: &client_ip,
            hostname: &hostname,
            username: &username,
            os: &os,
            shell: &shell,
            cwd: &cwd,
            cols,
            rows,
            note: note.as_deref(),
            resources: &resources,
            now,
            expires_at,
            idle_timeout_sec: effective_idle,
        }) {
            let _ = send_hub_msg(
                &mut socket,
                &HubMsg::Error {
                    code: "db_error".into(),
                    message: e,
                },
            )
            .await;
            return;
        }

        let live = Arc::new(LiveSession {
            short_id: short_id.clone(),
            path_prefix,
            token_id: verified.id,
            access_token: mcp_access_token,
            once_token: once_token.clone(),
            once_consumed: AtomicBool::new(false),
            resume_secret: secret,
            hostname,
            username,
            os,
            shell,
            cwd,
            dims: Mutex::new((cols, rows)),
            note,
            resources,
            created_at: now,
            expires_at,
            idle_timeout_sec: effective_idle,
            last_active_at: AtomicI64::new(now),
            disconnected_since: AtomicI64::new(0),
            conn_seq: AtomicU64::new(1),
            ws_tx: Mutex::new(Some(ws_tx)),
            next_req_id: AtomicU64::new(1),
            pending_rpcs: Mutex::new(HashMap::new()),
            sse_clients: Mutex::new(HashMap::new()),
        });
        state
            .sessions
            .write()
            .unwrap()
            .insert(short_id.clone(), Arc::clone(&live));
        state.register_once_token(once_token, short_id);
        (live, 1u64, false)
    };

    let mcp_path = session.mcp_path();
    let mcp_url = format!("{public_base}{mcp_path}");
    let sse_url = format!("{public_base}{mcp_path}/sse");
    let once_url = if !session.once_consumed.load(Ordering::Relaxed) {
        Some(format!("{public_base}/once/{}", session.once_token))
    } else {
        None
    };

    if send_hub_msg(
        &mut socket,
        &HubMsg::Registered {
            short_id: session.short_id.clone(),
            mcp_url,
            sse_url,
            access_token: session.access_token.clone(),
            once_url,
            intro: MECHANISM_INTRO.to_string(),
            expires_at: session.expires_at,
            idle_timeout_sec: session.idle_timeout_sec,
            resume_secret: session.resume_secret.clone(),
            resumed,
        },
    )
    .await
    .is_err()
    {
        cleanup_ws_drop(&state, &session, my_seq);
        return;
    }

    // Step 3: Event loop with 20-second Ping keepalive (prevents Nginx/Caddy 60s idle timeout)
    let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
    ping_interval.tick().await;
    let mut last_inbound = tokio::time::Instant::now();
    let mut permanent_close_reason: Option<String> = None;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if last_inbound.elapsed() > Duration::from_secs(65) {
                    break;
                }
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            cmd = ws_rx.recv() => {
                match cmd {
                    Some(HubWsCmd::Msg(msg)) => {
                        if send_hub_msg(&mut socket, &msg).await.is_err() {
                            break;
                        }
                    }
                    Some(HubWsCmd::Close(reason)) => {
                        let _ = send_hub_msg(&mut socket, &HubMsg::SessionClosed { reason: reason.clone() }).await;
                        let _ = socket.send(Message::Close(None)).await;
                        permanent_close_reason = Some(reason);
                        break;
                    }
                    None => break,
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Text(text))) => {
                        last_inbound = tokio::time::Instant::now();
                        if let Ok(msg) = serde_json::from_str::<ClientMsg>(&text) {
                            match msg {
                                ClientMsg::RpcResp { req_id, result } => {
                                    session.complete_rpc(req_id, result);
                                }
                                ClientMsg::Close { reason } => {
                                    let r = if reason.trim().is_empty() {
                                        "client_closed".to_string()
                                    } else {
                                        reason
                                    };
                                    permanent_close_reason = Some(r);
                                    let _ = socket.send(Message::Close(None)).await;
                                    break;
                                }
                                ClientMsg::Register { .. } => {}
                            }
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Ping(_))) => {
                        last_inbound = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Close(_))) => {
                        permanent_close_reason = Some("client_closed".to_string());
                        break;
                    }
                    Some(Ok(Message::Binary(_))) => {
                        last_inbound = tokio::time::Instant::now();
                    }
                    Some(Err(_)) | None => {
                        break;
                    }
                }
            }
        }
    }

    if let Some(reason) = permanent_close_reason {
        state.terminate_session(&session.short_id, &reason);
    } else {
        cleanup_ws_drop(&state, &session, my_seq);
    }
}

fn cleanup_ws_drop(state: &HubState, session: &Arc<LiveSession>, my_seq: u64) {
    if session.conn_seq.load(Ordering::SeqCst) != my_seq {
        return;
    }
    if state.config.grace_sec == 0 {
        state.terminate_session(&session.short_id, "ws_dropped");
        return;
    }
    *session.ws_tx.lock().unwrap() = None;
    session.disconnected_since.store(unix_now(), Ordering::SeqCst);
    session.fail_all_pending("TTY WebSocket temporarily disconnected");
    state.db.set_session_status(&session.short_id, "grace");
}

async fn send_hub_msg(socket: &mut WebSocket, msg: &HubMsg) -> Result<(), ()> {
    let text = serde_json::to_string(msg).map_err(|_| ())?;
    socket
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| ())
}
