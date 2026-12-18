use crate::crypto::unix_now;
use crate::state::{HubState, LiveSession, html_escape};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use serde_json::json;
use std::sync::Arc;
use ttymcp_proto::{MECHANISM_INTRO, format_duration_human};

fn with_no_store(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("text/html"))
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json") && !s.contains("text/html"))
}

fn is_prefetch_or_preview_bot(headers: &HeaderMap) -> bool {
    for h_name in ["sec-purpose", "purpose", "x-purpose", "x-moz"] {
        if let Some(val) = headers.get(h_name).and_then(|v| v.to_str().ok()) {
            let low = val.to_ascii_lowercase();
            if low.contains("prefetch") || low.contains("preview") {
                return true;
            }
        }
    }
    let Some(ua) = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let low = ua.to_ascii_lowercase();
    [
        "lark",
        "feishu",
        "slackbot",
        "telegrambot",
        "whatsapp",
        "discordbot",
        "facebookexternalhit",
        "twitterbot",
        "micromessenger",
        "dingtalk",
        "skypeuripreview",
        "linkedinbot",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

/// `GET` / `HEAD` `/once/{once_token}`:
/// - `HEAD`, browser speculative prefetch, and chat link-preview bots do NOT consume the token.
/// - Real visits (Code Agent `WebFetch` / `curl` / browser direct open) atomically consume & return
///   the full MCP endpoint, Bearer token, and usage guide in one step, then immediately burn the link.
pub async fn once_get_handler(
    method: Method,
    State(state): State<Arc<HubState>>,
    Path(once_token): Path<String>,
    headers: HeaderMap,
) -> Response {
    if method == Method::HEAD || is_prefetch_or_preview_bot(&headers) {
        let status = if state.peek_once_token(&once_token).is_some() {
            StatusCode::OK
        } else {
            StatusCode::GONE
        };
        if method == Method::HEAD {
            return with_no_store(status.into_response());
        }
        return with_no_store(
            (
                status,
                "ttymcp one-time credential link (open directly to consume)",
            )
                .into_response(),
        );
    }

    consume_and_respond(&state, &once_token, &headers)
}

/// `POST /once/{once_token}` — atomically consumes the one-time token and reveals credentials once.
pub async fn once_post_handler(
    State(state): State<Arc<HubState>>,
    Path(once_token): Path<String>,
    headers: HeaderMap,
) -> Response {
    consume_and_respond(&state, &once_token, &headers)
}

fn consume_and_respond(state: &HubState, once_token: &str, headers: &HeaderMap) -> Response {
    let (public_base, _) = state.resolve_urls(headers);
    let Some(sess) = state.consume_once_token(once_token) else {
        if wants_html(headers) {
            return with_no_store(render_once_gone_html(&public_base));
        }
        if wants_json(headers) {
            return with_no_store(
                (
                    StatusCode::GONE,
                    Json(json!({
                        "error": "one_time_link_consumed_or_expired",
                        "message": "该一次性链接已被提取并销毁，或对应的终端共享已结束。"
                    })),
                )
                    .into_response(),
            );
        }
        return with_no_store(
            (
                StatusCode::GONE,
                "410 Gone: 该一次性链接已被读取并销毁，或对应的终端共享已结束。\n",
            )
                .into_response(),
        );
    };

    let now = unix_now();
    let ttl_rem = (sess.expires_at - now).max(0) as u64;
    let mcp_path = sess.mcp_path();
    let mcp_url = format!("{public_base}{mcp_path}");
    let sse_url = format!("{mcp_url}/sse");
    let mcp_url_with_token = format!("{mcp_url}?token={}", sess.access_token);
    let claude_cmd = format!(
        "claude mcp add --transport http local-tty {mcp_url} --header \"Authorization: Bearer {}\"",
        sess.access_token
    );
    let mcp_json_obj = json!({
        "mcpServers": {
            "local-tty": {
                "url": mcp_url,
                "headers": {
                    "Authorization": format!("Bearer {}", sess.access_token)
                }
            }
        }
    });
    let mcp_json_pretty = serde_json::to_string_pretty(&mcp_json_obj).unwrap_or_default();

    if wants_json(headers) {
        return with_no_store(
            Json(json!({
                "intro": MECHANISM_INTRO,
                "mcp_url": mcp_url,
                "sse_url": sse_url,
                "mcp_url_with_token": mcp_url_with_token,
                "access_token": sess.access_token,
                "authorization_header": format!("Bearer {}", sess.access_token),
                "host": format!("{}@{}", sess.username, sess.hostname),
                "os": sess.os,
                "cwd": sess.cwd,
                "ttl_remaining_sec": ttl_rem,
                "idle_timeout_sec": sess.idle_timeout_sec,
                "note": sess.note,
                "mcp_tools": ["tty_send", "tty_read", "tty_status", "tty_resize"],
                "mcp_resources": ["tty://context/info", "tty://screen/recent"],
                "claude_cmd": claude_cmd,
                "mcp_servers": mcp_json_obj,
            }))
            .into_response(),
        );
    }

    if wants_html(headers) {
        return with_no_store(render_once_revealed_html(
            &public_base,
            &sess,
            ttl_rem,
            &mcp_url,
            &sse_url,
            &mcp_url_with_token,
            &claude_cmd,
            &mcp_json_pretty,
        ));
    }

    let note_line = sess
        .note
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|n| format!("分享者说明 : {n}\n"))
        .unwrap_or_default();
    let text = format!(
        "ttymcp 一次性终端访问凭据（本链接现已销毁，请立即保存或用于当前会话）\n\
         ========================================================================\n\
         机制简介   : {MECHANISM_INTRO}\n\
         MCP 入口   : {mcp_url}\n\
         访问 Token : {}  (请求头 Authorization: Bearer {})\n\
         免头单链接 : {mcp_url_with_token}\n\
         兼容 SSE   : {sse_url}\n\
         目标终端   : {}@{} ({}) | 初始目录: {} | 剩余有效期: {}\n\
         {note_line}\
         ------------------------------------------------------------------------\n\
         [Code Agent 接入指引]\n\
         1. 若支持注册 Streamable HTTP MCP Server，请使用上方 MCP 入口并携带请求头:\n\
            Authorization: Bearer {}\n\
            - Claude Code 命令: {claude_cmd}\n\
            - mcpServers JSON : {{\"mcpServers\":{{\"local-tty\":{{\"url\":\"{mcp_url}\",\"headers\":{{\"Authorization\":\"Bearer {}\"}}}}}}}}\n\
         2. 若在当前对话中不便重启挂载 MCP Server，可直接向 {mcp_url} 发送携带\n\
            `Authorization: Bearer {}` 与 `Content-Type: application/json` 的标准 MCP JSON-RPC 2.0 POST 请求：\n\
            - 先调用 `initialize` 与 `resources/list` 获取主机上下文与挂载文件说明；\n\
            - 再通过 `tools/call` 调用 `tty_send`（执行命令/按键并等待输出）、`tty_read`（按游标增量读取）、`tty_status`、`tty_resize`。\n",
        sess.access_token,
        sess.access_token,
        sess.username,
        sess.hostname,
        sess.os,
        sess.cwd,
        format_duration_human(ttl_rem),
        sess.access_token,
        sess.access_token,
        sess.access_token,
    );
    with_no_store((StatusCode::OK, text).into_response())
}

fn render_once_gone_html(public_base: &str) -> Response {
    let e_home = html_escape(&format!("{public_base}/"));
    let html = format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>一次性链接已失效 — ttymcp</title>\
         <style>\
           body{{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}}\
           .card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:26px 30px;max-width:500px;width:100%}}\
           h1{{margin:0 0 10px;font-size:18px;color:#f87171}}\
           p{{margin:8px 0 16px;color:#cbd5e1;font-size:14px;line-height:1.6}}\
           a{{color:#38bdf8;text-decoration:none;font-size:13px}}\
         </style></head><body><div class=\"card\">\
         <h1>该一次性链接已失效 (410 Gone)</h1>\
         <p>此一次性分享链接已被读取并自动销毁，或对应的终端共享会话已关闭/超时。如需再次获取接入凭据，请联系终端分享者。</p>\
         <a href=\"{e_home}\">← 返回 ttymcp 用法首页</a>\
         </div></body></html>"
    );
    (StatusCode::GONE, Html(html)).into_response()
}

#[allow(clippy::too_many_arguments)]
fn render_once_revealed_html(
    public_base: &str,
    sess: &LiveSession,
    ttl_rem: u64,
    mcp_url: &str,
    sse_url: &str,
    mcp_url_with_token: &str,
    claude_cmd: &str,
    mcp_json_pretty: &str,
) -> Response {
    let e_intro = html_escape(MECHANISM_INTRO);
    let e_mcp = html_escape(mcp_url);
    let e_sse = html_escape(sse_url);
    let e_mcp_q = html_escape(mcp_url_with_token);
    let e_tok = html_escape(&sess.access_token);
    let e_claude = html_escape(claude_cmd);
    let e_json = html_escape(mcp_json_pretty);
    let e_host = html_escape(&format!(
        "{}@{} ({}) | 目录: {}",
        sess.username, sess.hostname, sess.os, sess.cwd
    ));
    let e_ttl = html_escape(&format_duration_human(ttl_rem));
    let e_home = html_escape(&format!("{public_base}/"));
    let note_block = sess
        .note
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|n| format!("<p><strong>分享者说明：</strong>{}</p>", html_escape(n)))
        .unwrap_or_default();

    let html = format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>ttymcp 终端 MCP 接入凭据</title>\
         <style>\
           body{{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0f172a;color:#f1f5f9;padding:28px 16px;font-size:14px;line-height:1.6}}\
           .card{{max-width:780px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:10px;padding:24px 28px}}\
           .warn{{background:rgba(245,158,11,.14);border:1px solid rgba(245,158,11,.4);color:#fbbf24;padding:10px 14px;border-radius:6px;font-size:13px;margin-bottom:16px}}\
           h1{{margin:0 0 8px;font-size:19px}}\
           h3{{margin:16px 0 6px;font-size:14px;color:#38bdf8}}\
           p{{margin:6px 0;color:#cbd5e1}}\
           .muted{{color:#94a3b8;font-size:12px}}\
           code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#0b1120;padding:2px 6px;border-radius:4px;font-size:12px}}\
           pre{{position:relative;background:#0b1120;border:1px solid #334155;border-radius:6px;padding:11px 66px 11px 13px;overflow-x:auto;margin:6px 0}}\
           pre code{{background:none;padding:0}}\
           pre button{{position:absolute;top:8px;right:8px;background:#0f766e;color:#fff;border:1px solid #14b8a6;border-radius:5px;padding:3px 9px;font-size:12px;cursor:pointer}}\
           .nav{{margin-top:18px;padding-top:12px;border-top:1px solid #334155;font-size:13px}}\
           .nav a{{color:#38bdf8;text-decoration:none}}\
         </style></head><body><div class=\"card\">\
         <div class=\"warn\"><strong>阅后即焚提示：</strong>本一次性链接已被本次请求消耗并立即销毁，刷新页面将返回 410 Gone，请立即使用或保存下方 MCP 凭据。</div>\
         <h1>ttymcp 终端 MCP 接入信息</h1>\
         <p>{e_intro}</p>\
         <p class=\"muted\">目标终端：<code>{e_host}</code> &nbsp;|&nbsp; 剩余有效期：<strong>{e_ttl}</strong></p>\
         {note_block}\
         <h3>MCP 入口（Streamable HTTP）</h3>\
         <pre><code>{e_mcp}</code><button onclick=\"cp(this)\" data-v=\"{e_mcp}\">复制</button></pre>\
         <h3>访问 Token（HTTP Header: <code>Authorization: Bearer {e_tok}</code>）</h3>\
         <pre><code>{e_tok}</code><button onclick=\"cp(this)\" data-v=\"{e_tok}\">复制</button></pre>\
         <h3>MCP 客户端接入配置（或直接向入口发送带 Bearer Token 的 JSON-RPC 2.0 POST 请求调用 <code>initialize</code> / <code>tty_send</code> / <code>tty_read</code>）</h3>\
         <pre><code>{e_claude}</code><button onclick=\"cp(this)\" data-v=\"{e_claude}\">复制</button></pre>\
         <pre><code>{e_json}</code><button onclick=\"cp(this)\" data-v=\"{e_json}\">复制</button></pre>\
         <p class=\"muted\">免自定义 Header 单链接：<code>{e_mcp_q}</code> &nbsp;|&nbsp; 旧版 SSE 端点：<code>{e_sse}</code></p>\
         <div class=\"nav\"><a href=\"{e_home}\">查看 ttymcp 完整用法首页 →</a></div>\
         </div>\
         <script>function cp(b){{navigator.clipboard.writeText(b.getAttribute('data-v')).then(()=>{{const t=b.textContent;b.textContent='已复制';setTimeout(()=>b.textContent=t,1200)}})}}</script>\
         </body></html>"
    );
    Html(html).into_response()
}
