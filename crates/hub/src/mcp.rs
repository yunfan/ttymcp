use crate::crypto::{random_base62, unix_now};
use crate::state::{HubState, LiveSession, RpcCallError};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;
use ttymcp_proto::{RpcOp, RpcResult};

struct ByteChannelStream {
    rx: mpsc::Receiver<Result<Bytes, Infallible>>,
}

impl Stream for ByteChannelStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct SseMsgQuery {
    #[serde(rename = "sessionId")]
    pub session_id: Option<String>,
}

fn with_mcp_cors(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Mcp-Session-Id"),
    );
    resp
}

pub async fn mcp_options_handler() -> Response {
    with_mcp_cors(StatusCode::NO_CONTENT.into_response())
}

pub async fn mcp_delete_handler(
    State(state): State<Arc<HubState>>,
    Path(short_id): Path<String>,
) -> Response {
    match resolve_active_session(&state, &short_id) {
        Ok(_) => with_mcp_cors(StatusCode::OK.into_response()),
        Err(resp) => with_mcp_cors(resp),
    }
}

/// Streamable HTTP `GET /mcp/{short_id}` — opens a keepalive SSE notification channel.
pub async fn mcp_get_handler(
    State(state): State<Arc<HubState>>,
    Path(short_id): Path<String>,
) -> Response {
    let session = match resolve_active_session(&state, &short_id) {
        Ok(s) => s,
        Err(resp) => return with_mcp_cors(resp),
    };
    with_mcp_cors(spawn_sse_response(session, None))
}

/// Legacy HTTP+SSE `GET /mcp/{short_id}/sse` — emits `event: endpoint` pointing to `/mcp/{short_id}/message`.
pub async fn mcp_sse_handler(
    State(state): State<Arc<HubState>>,
    Path(short_id): Path<String>,
) -> Response {
    let session = match resolve_active_session(&state, &short_id) {
        Ok(s) => s,
        Err(resp) => return with_mcp_cors(resp),
    };
    let sse_id = random_base62(20);
    let endpoint_path = format!("/mcp/{short_id}/message?sessionId={sse_id}");
    with_mcp_cors(spawn_sse_response(session, Some((sse_id, endpoint_path))))
}

/// Legacy HTTP+SSE `POST /mcp/{short_id}/message?sessionId=...`
pub async fn mcp_sse_message_handler(
    State(state): State<Arc<HubState>>,
    Path(short_id): Path<String>,
    Query(query): Query<SseMsgQuery>,
    body: Bytes,
) -> Response {
    let session = match resolve_active_session(&state, &short_id) {
        Ok(s) => s,
        Err(resp) => return with_mcp_cors(resp),
    };

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return with_mcp_cors(json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_err(Value::Null, -32700, format!("Parse error: {e}")),
                None,
            ));
        }
    };

    let sse_tx = query
        .session_id
        .as_deref()
        .and_then(|sid| session.sse_clients.lock().unwrap().get(sid).cloned());

    let Some(sse_tx) = sse_tx else {
        return with_mcp_cors(
            (StatusCode::BAD_REQUEST, "missing or expired SSE sessionId").into_response(),
        );
    };

    if let Some((resp_val, _)) = process_jsonrpc_payload(&state, &session, payload).await {
        let serialized = serde_json::to_string(&resp_val).unwrap_or_default();
        let _ = sse_tx.send(serialized).await;
    }

    with_mcp_cors(StatusCode::ACCEPTED.into_response())
}

/// Streamable HTTP `POST /mcp/{short_id}`
pub async fn mcp_post_handler(
    State(state): State<Arc<HubState>>,
    Path(short_id): Path<String>,
    _headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match resolve_active_session(&state, &short_id) {
        Ok(s) => s,
        Err(resp) => return with_mcp_cors(resp),
    };

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return with_mcp_cors(json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_err(Value::Null, -32700, format!("Parse error: {e}")),
                None,
            ));
        }
    };

    match process_jsonrpc_payload(&state, &session, payload).await {
        Some((resp_val, is_init)) => {
            let sid_header = if is_init {
                Some(session.short_id.as_str())
            } else {
                None
            };
            with_mcp_cors(json_response(StatusCode::OK, &resp_val, sid_header))
        }
        None => with_mcp_cors(StatusCode::ACCEPTED.into_response()),
    }
}

fn spawn_sse_response(
    session: Arc<LiveSession>,
    legacy_endpoint: Option<(String, String)>,
) -> Response {
    let (byte_tx, byte_rx) = mpsc::channel::<Result<Bytes, Infallible>>(32);
    let (msg_tx, mut msg_rx) = mpsc::channel::<String>(32);

    let sse_id_opt = if let Some((ref sse_id, _)) = legacy_endpoint {
        session
            .sse_clients
            .lock()
            .unwrap()
            .insert(sse_id.clone(), msg_tx);
        Some(sse_id.clone())
    } else {
        let anon_id = format!("stream_{}", random_base62(12));
        session
            .sse_clients
            .lock()
            .unwrap()
            .insert(anon_id.clone(), msg_tx);
        Some(anon_id)
    };

    let sess_clone = Arc::clone(&session);
    tokio::spawn(async move {
        if let Some((_, endpoint_url)) = legacy_endpoint {
            let init_frame = format!("event: endpoint\ndata: {endpoint_url}\n\n");
            if byte_tx.send(Ok(Bytes::from(init_frame))).await.is_err() {
                if let Some(id) = sse_id_opt {
                    sess_clone.sse_clients.lock().unwrap().remove(&id);
                }
                return;
            }
        } else if byte_tx
            .send(Ok(Bytes::from_static(b": connected\n\n")))
            .await
            .is_err()
        {
            if let Some(id) = sse_id_opt {
                sess_clone.sse_clients.lock().unwrap().remove(&id);
            }
            return;
        }

        // 20-second SSE heartbeat prevents Nginx/Caddy idle disconnects
        let mut keepalive = tokio::time::interval(Duration::from_secs(20));
        keepalive.tick().await;

        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    if sess_clone.is_expired(unix_now()).is_some() {
                        break;
                    }
                    if byte_tx.send(Ok(Bytes::from_static(b": keepalive\n\n"))).await.is_err() {
                        break;
                    }
                }
                maybe_msg = msg_rx.recv() => {
                    match maybe_msg {
                        Some(json_line) => {
                            let frame = format!("event: message\ndata: {json_line}\n\n");
                            if byte_tx.send(Ok(Bytes::from(frame))).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        if let Some(id) = sse_id_opt {
            sess_clone.sse_clients.lock().unwrap().remove(&id);
        }
    });

    let mut resp = Response::new(Body::from_stream(ByteChannelStream { rx: byte_rx }));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    h.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

fn resolve_active_session(state: &HubState, short_id: &str) -> Result<Arc<LiveSession>, Response> {
    let now = unix_now();
    if let Some(live) = state.get_live(short_id) {
        if let Some(reason) = live.is_expired(now) {
            state.terminate_session(short_id, reason);
            return Err(json_response(
                StatusCode::GONE,
                &jsonrpc_err(
                    Value::Null,
                    -32001,
                    format!("TTY short link has expired ({reason})"),
                ),
                None,
            ));
        }
        return Ok(live);
    }

    // Check historical DB record to return an accurate 410 Gone vs 404 Not Found
    if let Ok(Some(hist)) = state.db.get_session(short_id) {
        let reason = hist.end_reason.unwrap_or_else(|| "closed".into());
        return Err(json_response(
            StatusCode::GONE,
            &jsonrpc_err(
                Value::Null,
                -32001,
                format!("TTY short link is no longer active ({reason})"),
            ),
            None,
        ));
    }

    Err(json_response(
        StatusCode::NOT_FOUND,
        &jsonrpc_err(Value::Null, -32004, "Unknown TTY short link"),
        None,
    ))
}

fn json_response(status: StatusCode, val: &Value, session_id: Option<&str>) -> Response {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, Bytes::from(bytes)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        resp.headers_mut()
            .insert(header::HeaderName::from_static("mcp-session-id"), hv);
    }
    resp
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

/// Process a single JSON-RPC object or batch array.
/// Returns `Some((response_json, saw_initialize))` or `None` if all messages were notifications.
async fn process_jsonrpc_payload(
    state: &HubState,
    session: &Arc<LiveSession>,
    payload: Value,
) -> Option<(Value, bool)> {
    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                return Some((
                    jsonrpc_err(Value::Null, -32600, "Invalid Request: empty batch"),
                    false,
                ));
            }
            let mut responses = Vec::new();
            let mut saw_init = false;
            for item in items {
                if let Some((r, is_init)) = dispatch_single(state, session, item).await {
                    if is_init {
                        saw_init = true;
                    }
                    responses.push(r);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some((Value::Array(responses), saw_init))
            }
        }
        obj @ Value::Object(_) => dispatch_single(state, session, obj).await,
        _ => Some((
            jsonrpc_err(Value::Null, -32600, "Invalid Request: expected JSON object"),
            false,
        )),
    }
}

async fn dispatch_single(
    state: &HubState,
    session: &Arc<LiveSession>,
    msg: Value,
) -> Option<(Value, bool)> {
    let obj = msg.as_object()?;
    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return if has_id {
            Some((
                jsonrpc_err(id, -32600, "Invalid Request: missing method"),
                false,
            ))
        } else {
            None
        };
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let now = unix_now();
    session.touch(now);

    // JSON-RPC Notifications (no `id` field) must not return a response object
    if !has_id {
        return None;
    }

    match method {
        "initialize" => {
            state
                .db
                .record_mcp_call(&session.short_id, now, Some("initialize"));
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-03-26");
            let negotiated = match client_ver {
                "2025-06-18" | "2025-03-26" | "2024-11-05" => client_ver,
                _ => "2025-03-26",
            };
            let result = json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {},
                    "resources": {},
                    "prompts": {}
                },
                "serverInfo": {
                    "name": "ttymcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": build_session_instructions(session, now)
            });
            Some((jsonrpc_ok(id, result), true))
        }
        "ping" => Some((jsonrpc_ok(id, json!({})), false)),
        "tools/list" => {
            state.db.record_mcp_call(&session.short_id, now, None);
            Some((jsonrpc_ok(id, build_tools_list()), false))
        }
        "tools/call" => {
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            state
                .db
                .record_mcp_call(&session.short_id, now, Some(&tool_name));
            let resp = handle_tool_call(state, session, id, &tool_name, args).await;
            Some((resp, false))
        }
        "resources/list" => {
            state
                .db
                .record_mcp_call(&session.short_id, now, Some("resources/list"));
            Some((jsonrpc_ok(id, build_resources_list(session)), false))
        }
        "resources/templates/list" => Some((jsonrpc_ok(id, json!({ "resourceTemplates": [] })), false)),
        "resources/read" => {
            state
                .db
                .record_mcp_call(&session.short_id, now, Some("resources/read"));
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            let resp = handle_resource_read(session, id, uri).await;
            Some((resp, false))
        }
        "prompts/list" => {
            state
                .db
                .record_mcp_call(&session.short_id, now, Some("prompts/list"));
            Some((
                jsonrpc_ok(
                    id,
                    json!({
                        "prompts": [
                            {
                                "name": "tty_context",
                                "description": "Get full context, host environment, user notes, and attached resource overview for this remote local TTY."
                            }
                        ]
                    }),
                ),
                false,
            ))
        }
        "prompts/get" => {
            state
                .db
                .record_mcp_call(&session.short_id, now, Some("prompts/get"));
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name != "tty_context" {
                return Some((
                    jsonrpc_err(id, -32602, format!("Unknown prompt: '{name}'")),
                    false,
                ));
            }
            let text = build_session_instructions(session, now);
            Some((
                jsonrpc_ok(
                    id,
                    json!({
                        "description": "Target local TTY context and instructions",
                        "messages": [
                            {
                                "role": "user",
                                "content": {
                                    "type": "text",
                                    "text": text
                                }
                            }
                        ]
                    }),
                ),
                false,
            ))
        }
        other => Some((
            jsonrpc_err(id, -32601, format!("Method not found: '{other}'")),
            false,
        )),
    }
}

fn build_session_instructions(session: &LiveSession, now: i64) -> String {
    let (cols, rows) = *session.dims.lock().unwrap();
    let ttl_rem = (session.expires_at - now).max(0);
    let mut s = format!(
        "Connected to a live stateful local PTY exposed by the user via ttymcp.\n\
         Host: {}@{} ({})\n\
         Shell: {} | Initial CWD: {} | Size: {}x{} | Remaining TTL: {}s\n",
        session.username, session.hostname, session.os, session.shell, session.cwd, cols, rows, ttl_rem
    );

    if let Some(ref note) = session.note
        && !note.trim().is_empty()
    {
        s.push_str("\n[User Context / Notes]\n");
        let preview: String = note.chars().take(4096).collect();
        s.push_str(&preview);
        if note.chars().count() > 4096 {
            s.push_str("\n...(read resource `tty://context/info` for full note)");
        }
        s.push('\n');
    }

    s.push_str("\n[Available MCP Resources]\n");
    s.push_str("- `tty://context/info`: Structured JSON metadata and full user context notes.\n");
    s.push_str("- `tty://screen/recent`: Recent terminal scrollback snapshot.\n");
    for r in &session.resources {
        if let Some(ref desc) = r.description {
            s.push_str(&format!("- `tty://files/{}` ({}): {}\n", r.name, r.title, desc));
        } else {
            s.push_str(&format!("- `tty://files/{}` ({})\n", r.name, r.title));
        }
    }

    s.push_str(
        "\n[Operating Guidelines]\n\
         - This is a REAL stateful PTY: `cd`, environment variables, virtualenvs, SSH hops, and interactive REPLs persist across calls.\n\
         - The user can watch and record all terminal operations locally in real time. No command approval is required.\n\
         - Use `tty_send` with a trailing newline (e.g. `input: \"ls -la\\n\"` or `key: \"enter\"`) to run commands or answer prompts.\n\
         - If a long-running command is still producing output when `tty_send` returns, call `tty_read` with `cursor: <next_cursor>` and `wait_ms` to continue reading, or send `key: \"ctrl_c\"` via `tty_send` to interrupt.",
    );
    s
}

fn build_resources_list(session: &LiveSession) -> Value {
    let mut list = vec![
        json!({
            "uri": "tty://context/info",
            "name": "TTY Environment & Context",
            "description": "Host environment details, session TTL, and user-provided context notes.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "tty://screen/recent",
            "name": "Recent Terminal Output",
            "description": "Recent terminal scrollback buffer (ANSI stripped).",
            "mimeType": "text/plain"
        }),
    ];

    for r in &session.resources {
        let mut entry = json!({
            "uri": format!("tty://files/{}", r.name),
            "name": r.title,
            "mimeType": r.mime_type,
        });
        if let Some(ref desc) = r.description {
            entry["description"] = Value::String(desc.clone());
        }
        if let Some(sz) = r.size_bytes {
            entry["size"] = Value::Number(sz.into());
        }
        list.push(entry);
    }

    json!({ "resources": list })
}

async fn handle_resource_read(session: &LiveSession, id: Value, uri: &str) -> Value {
    let now = unix_now();
    if uri == "tty://context/info" {
        let (cols, rows) = *session.dims.lock().unwrap();
        let info = json!({
            "short_id": session.short_id,
            "hostname": session.hostname,
            "username": session.username,
            "os": session.os,
            "shell": session.shell,
            "initial_cwd": session.cwd,
            "cols": cols,
            "rows": rows,
            "created_at": session.created_at,
            "expires_at": session.expires_at,
            "ttl_remaining_sec": (session.expires_at - now).max(0),
            "idle_timeout_sec": session.idle_timeout_sec,
            "note": session.note,
            "attached_resources": session.resources,
        });
        return jsonrpc_ok(
            id,
            json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&info).unwrap_or_default()
                }]
            }),
        );
    }

    if uri == "tty://screen/recent" {
        let op = RpcOp::TtyRead {
            cursor: None,
            tail_bytes: 16384,
            wait_ms: 0,
            idle_ms: 0,
            until: None,
            max_bytes: 16384,
            strip_ansi: true,
        };
        return match session.call_rpc(op, 10_000).await {
            Ok(RpcResult::TtyOutput { output, .. }) => jsonrpc_ok(
                id,
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": output
                    }]
                }),
            ),
            Ok(RpcResult::Error { message }) => jsonrpc_err(id, -32000, message),
            Ok(_) => jsonrpc_err(id, -32000, "unexpected RPC response"),
            Err(e) => rpc_call_err_to_jsonrpc(id, e),
        };
    }

    if let Some(name) = uri.strip_prefix("tty://files/") {
        if !session.resources.iter().any(|r| r.name == name) {
            return jsonrpc_err(id, -32602, format!("Resource not declared: '{uri}'"));
        }
        return match session
            .call_rpc(
                RpcOp::ReadResource {
                    name: name.to_string(),
                },
                10_000,
            )
            .await
        {
            Ok(RpcResult::ResourceContent { mime_type, text }) => jsonrpc_ok(
                id,
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": mime_type,
                        "text": text
                    }]
                }),
            ),
            Ok(RpcResult::Error { message }) => jsonrpc_err(id, -32000, message),
            Ok(_) => jsonrpc_err(id, -32000, "unexpected RPC response"),
            Err(e) => rpc_call_err_to_jsonrpc(id, e),
        };
    }

    jsonrpc_err(id, -32602, format!("Unknown resource URI: '{uri}'"))
}

fn build_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "tty_send",
                "description": "Write input text and/or a special key (e.g. enter, ctrl_c, ctrl_d) to the live stateful PTY, wait for output to settle, and return the newly produced terminal output plus `next_cursor`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "input": {
                            "type": "string",
                            "description": "Text or command to write into PTY stdin (include trailing '\\n' to submit a shell command, or set `key: \"enter\"`)."
                        },
                        "key": {
                            "type": "string",
                            "description": "Optional special key sent after `input`: enter, tab, esc, backspace, ctrl_c, ctrl_d, ctrl_z, ctrl_l, ctrl_u, ctrl_w, up, down, left, right, home, end, delete, page_up, page_down."
                        },
                        "wait_ms": {
                            "type": "integer",
                            "description": "Maximum milliseconds to wait for output (0..30000, default 5000).",
                            "default": 5000
                        },
                        "idle_ms": {
                            "type": "integer",
                            "description": "Quiet window in milliseconds after output arrives to consider output settled (50..10000, default 350).",
                            "default": 350
                        },
                        "until": {
                            "type": "string",
                            "description": "Optional substring: return immediately once new output contains this text."
                        },
                        "max_bytes": {
                            "type": "integer",
                            "description": "Maximum output bytes returned in this call (default 32768, max 262144).",
                            "default": 32768
                        },
                        "strip_ansi": {
                            "type": "boolean",
                            "description": "Strip ANSI escape sequences and normalize carriage-return progress overwrites (default true).",
                            "default": true
                        }
                    }
                }
            },
            {
                "name": "tty_read",
                "description": "Read terminal output incrementally from `cursor` (returned as `next_cursor` by previous calls) or read the latest `tail_bytes` of scrollback. Supports `wait_ms` long-polling for ongoing commands.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cursor": {
                            "type": "integer",
                            "description": "Byte offset cursor from a previous `tty_send` / `tty_read`. Omit to read recent `tail_bytes`."
                        },
                        "tail_bytes": {
                            "type": "integer",
                            "description": "When `cursor` is omitted, how many recent bytes to read from scrollback (default 16384).",
                            "default": 16384
                        },
                        "wait_ms": {
                            "type": "integer",
                            "description": "If at end of buffer, wait up to this many milliseconds for new output (0..30000, default 0).",
                            "default": 0
                        },
                        "idle_ms": {
                            "type": "integer",
                            "description": "Quiet window in milliseconds when waiting for new output (default 250).",
                            "default": 250
                        },
                        "until": {
                            "type": "string",
                            "description": "Optional substring to stop waiting early once matched."
                        },
                        "max_bytes": {
                            "type": "integer",
                            "description": "Maximum output bytes to return (default 32768, max 262144).",
                            "default": 32768
                        },
                        "strip_ansi": {
                            "type": "boolean",
                            "description": "Strip ANSI escape sequences (default true).",
                            "default": true
                        }
                    }
                }
            },
            {
                "name": "tty_status",
                "description": "Query PTY process liveness, exit code, terminal dimensions, scrollback cursor range, and remaining session TTL.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "tty_resize",
                "description": "Resize the remote PTY window dimensions (columns and rows).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cols": { "type": "integer", "description": "Columns (10..500)" },
                        "rows": { "type": "integer", "description": "Rows (4..300)" }
                    },
                    "required": ["cols", "rows"]
                }
            }
        ]
    })
}

async fn handle_tool_call(
    state: &HubState,
    session: &LiveSession,
    id: Value,
    tool_name: &str,
    args: Value,
) -> Value {
    match tool_name {
        "tty_send" => {
            let input = args
                .get("input")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let key = args
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref k) = key
                && let Err(msg) = ttymcp_proto::resolve_special_key(k)
            {
                return tool_result_error(id, msg);
            }
            let wait_ms = args
                .get("wait_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .min(30_000);
            let idle_ms = args
                .get("idle_ms")
                .and_then(Value::as_u64)
                .unwrap_or(350)
                .clamp(20, 10_000);
            let until = args
                .get("until")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(32768)
                .clamp(256, 262_144) as usize;
            let strip_ansi = args
                .get("strip_ansi")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let op = RpcOp::TtySend {
                input,
                key,
                wait_ms,
                idle_ms,
                until,
                max_bytes,
                strip_ansi,
            };
            match session.call_rpc(op, wait_ms + 10_000).await {
                Ok(res) => format_tty_rpc_result(session, id, res),
                Err(e) => rpc_call_err_to_tool(id, e),
            }
        }
        "tty_read" => {
            let cursor = args.get("cursor").and_then(Value::as_u64);
            let tail_bytes = args
                .get("tail_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(16384)
                .clamp(256, 262_144) as usize;
            let wait_ms = args
                .get("wait_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(30_000);
            let idle_ms = args
                .get("idle_ms")
                .and_then(Value::as_u64)
                .unwrap_or(250)
                .clamp(20, 10_000);
            let until = args
                .get("until")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(32768)
                .clamp(256, 262_144) as usize;
            let strip_ansi = args
                .get("strip_ansi")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let op = RpcOp::TtyRead {
                cursor,
                tail_bytes,
                wait_ms,
                idle_ms,
                until,
                max_bytes,
                strip_ansi,
            };
            match session.call_rpc(op, wait_ms + 10_000).await {
                Ok(res) => format_tty_rpc_result(session, id, res),
                Err(e) => rpc_call_err_to_tool(id, e),
            }
        }
        "tty_status" => match session.call_rpc(RpcOp::TtyStatus, 8_000).await {
            Ok(res) => format_tty_rpc_result(session, id, res),
            Err(e) => rpc_call_err_to_tool(id, e),
        },
        "tty_resize" => {
            let Some(cols_u64) = args.get("cols").and_then(Value::as_u64) else {
                return tool_result_error(id, "missing integer 'cols'");
            };
            let Some(rows_u64) = args.get("rows").and_then(Value::as_u64) else {
                return tool_result_error(id, "missing integer 'rows'");
            };
            let cols = cols_u64.clamp(10, 500) as u16;
            let rows = rows_u64.clamp(4, 300) as u16;
            match session
                .call_rpc(RpcOp::TtyResize { cols, rows }, 8_000)
                .await
            {
                Ok(res) => {
                    *session.dims.lock().unwrap() = (cols, rows);
                    state.db.update_session_dims(&session.short_id, cols, rows);
                    format_tty_rpc_result(session, id, res)
                }
                Err(e) => rpc_call_err_to_tool(id, e),
            }
        }
        other => jsonrpc_err(id, -32602, format!("Unknown tool: '{other}'")),
    }
}

fn format_tty_rpc_result(session: &LiveSession, id: Value, res: RpcResult) -> Value {
    let ttl_rem = (session.expires_at - unix_now()).max(0);
    match res {
        RpcResult::TtyOutput {
            output,
            from_cursor,
            next_cursor,
            dropped_bytes,
            truncated,
            matched_until,
            pty_alive,
            exit_code,
        } => {
            let mut body = String::new();
            if dropped_bytes > 0 {
                body.push_str(&format!(
                    "[ttymcp: {dropped_bytes} older bytes fell outside scrollback ring buffer]\n"
                ));
            }
            body.push_str(&output);
            if !body.is_empty() && !body.ends_with('\n') {
                body.push('\n');
            }
            let pty_state = if pty_alive {
                "alive".to_string()
            } else {
                format!("exited({:?})", exit_code)
            };
            body.push_str(&format!(
                "[ttymcp: cursor={from_cursor}..{next_cursor} | more={truncated} | matched_until={matched_until} | pty={pty_state} | ttl={ttl_rem}s]"
            ));

            jsonrpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": body }],
                    "structuredContent": {
                        "output": output,
                        "from_cursor": from_cursor,
                        "next_cursor": next_cursor,
                        "dropped_bytes": dropped_bytes,
                        "has_more_buffered": truncated,
                        "matched_until": matched_until,
                        "pty_alive": pty_alive,
                        "exit_code": exit_code,
                        "ttl_remaining_sec": ttl_rem
                    },
                    "isError": false
                }),
            )
        }
        RpcResult::Status {
            pty_alive,
            exit_code,
            cols,
            rows,
            earliest_cursor,
            next_cursor,
        } => {
            let info = json!({
                "pty_alive": pty_alive,
                "exit_code": exit_code,
                "cols": cols,
                "rows": rows,
                "earliest_cursor": earliest_cursor,
                "next_cursor": next_cursor,
                "ttl_remaining_sec": ttl_rem
            });
            jsonrpc_ok(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string_pretty(&info).unwrap_or_default()
                    }],
                    "structuredContent": info,
                    "isError": false
                }),
            )
        }
        RpcResult::Error { message } => tool_result_error(id, message),
        RpcResult::ResourceContent { text, .. } => jsonrpc_ok(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
    }
}

fn tool_result_error(id: Value, message: impl Into<String>) -> Value {
    jsonrpc_ok(
        id,
        json!({
            "content": [{ "type": "text", "text": message.into() }],
            "isError": true
        }),
    )
}

fn rpc_call_err_to_tool(id: Value, err: RpcCallError) -> Value {
    let msg = match err {
        RpcCallError::Expired => "TTY session has expired".to_string(),
        RpcCallError::Reconnecting => {
            "Local TTY client WebSocket temporarily disconnected (within grace window); retry in a few seconds".to_string()
        }
        RpcCallError::Timeout => "Timed out waiting for local TTY client response".to_string(),
        RpcCallError::Closed(m) => m,
    };
    tool_result_error(id, msg)
}

fn rpc_call_err_to_jsonrpc(id: Value, err: RpcCallError) -> Value {
    match err {
        RpcCallError::Expired => jsonrpc_err(id, -32001, "TTY session has expired"),
        RpcCallError::Reconnecting => {
            jsonrpc_err(id, -32002, "Local TTY client temporarily reconnecting")
        }
        RpcCallError::Timeout => jsonrpc_err(id, -32003, "Local TTY client RPC timeout"),
        RpcCallError::Closed(m) => jsonrpc_err(id, -32001, m),
    }
}
