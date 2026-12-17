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
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use ttymcp_proto::{ClientMsg, HubMsg};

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
    let raw_token = extract_bearer(&headers).or(query.token.as_deref());
    let Some(raw_token) = raw_token else {
        return (StatusCode::UNAUTHORIZED, "missing Authorization Bearer token").into_response();
    };

    let now = unix_now();
    let verified = match state.db.verify_client_token(raw_token, now) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::UNAUTHORIZED, msg).into_response(),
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
        // Mint a new 16-char Base62 short_id
        let mut short_id = random_base62(16);
        while state.get_live(&short_id).is_some() {
            short_id = random_base62(16);
        }
        let secret = random_base62(32);

        let mut max_allowed_ttl = state.config.max_ttl_sec;
        if let Some(tok_max) = verified.max_ttl_sec {
            max_allowed_ttl = max_allowed_ttl.min(tok_max);
        }
        let effective_ttl = ttl_sec
            .unwrap_or(state.config.default_ttl_sec)
            .clamp(30, max_allowed_ttl.max(30));
        let expires_at = now + effective_ttl as i64;
        let effective_idle = idle_timeout_sec
            .unwrap_or(state.config.default_idle_sec)
            .min(effective_ttl);

        if let Err(e) = state.db.insert_session(&NewSessionRow {
            short_id: &short_id,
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
            token_id: verified.id,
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
            .insert(short_id, Arc::clone(&live));
        (live, 1u64, false)
    };

    let mcp_url = format!("{public_base}/mcp/{}", session.short_id);
    let sse_url = format!("{public_base}/mcp/{}/sse", session.short_id);

    if send_hub_msg(
        &mut socket,
        &HubMsg::Registered {
            short_id: session.short_id.clone(),
            mcp_url,
            sse_url,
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
                        // Clean WS close frame without explicit Close message -> treat as intentional close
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
    // Only mark disconnected if a newer resumed connection has not already replaced us.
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
