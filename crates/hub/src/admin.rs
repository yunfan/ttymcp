use crate::crypto::unix_now;
use crate::state::HubState;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use ttymcp_proto::parse_duration_sec;

const ADMIN_HTML: &str = include_str!("admin.html");
const COOKIE_NAME: &str = "ttymcp_admin";

#[derive(Debug, Deserialize)]
pub struct LoginReq {
    pub token: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct OverviewQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTokenReq {
    pub name: String,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub max_session_ttl: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokeTokenReq {
    #[serde(default = "default_true")]
    pub kick_sessions: bool,
}

fn default_true() -> bool {
    true
}

pub async fn admin_page_handler() -> Html<&'static str> {
    Html(ADMIN_HTML)
}

pub async fn admin_login_handler(
    State(state): State<Arc<HubState>>,
    Json(req): Json<LoginReq>,
) -> Response {
    let Some(cookie_val) = state.create_admin_cookie(&req.token) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid admin token" })),
        )
            .into_response();
    };

    let cookie = format!(
        "{COOKIE_NAME}={cookie_val}; Path=/; Max-Age=86400; HttpOnly; SameSite=Strict"
    );
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn admin_logout_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(c) = extract_admin_cookie(&headers) {
        state.remove_admin_cookie(c);
    }
    let clear = format!("{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn admin_overview_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Query(query): Query<OverviewQuery>,
) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let public_base = state.resolve_public_base(&headers);
    let ws_base = if let Some(rest) = public_base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = public_base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("ws://{public_base}")
    };

    let active = match state.db.list_active_sessions() {
        Ok(v) => v,
        Err(e) => return server_err(e),
    };
    let (history, history_total) = match state.db.list_history_sessions(limit, offset) {
        Ok(v) => v,
        Err(e) => return server_err(e),
    };
    let tokens = match state.db.list_tokens() {
        Ok(v) => v,
        Err(e) => return server_err(e),
    };

    Json(json!({
        "now": unix_now(),
        "public_base": public_base,
        "ws_url": format!("{ws_base}/ws"),
        "default_ttl_sec": state.config.default_ttl_sec,
        "max_ttl_sec": state.config.max_ttl_sec,
        "default_idle_sec": state.config.default_idle_sec,
        "active_sessions": active,
        "history_sessions": history,
        "history_total": history_total,
        "tokens": tokens,
    }))
    .into_response()
}

pub async fn admin_revoke_session_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Path(short_id): Path<String>,
) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }
    let existed = state.terminate_session(&short_id, "admin_revoked");
    Json(json!({ "ok": true, "terminated_live": existed })).into_response()
}

pub async fn admin_create_token_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenReq>,
) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }

    let ttl_sec = match parse_optional_dur(req.ttl.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    };
    let max_ttl_sec = match parse_optional_dur(req.max_session_ttl.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    };

    match state
        .db
        .create_token(&req.name, ttl_sec, max_ttl_sec, unix_now())
    {
        Ok((view, raw_token)) => Json(json!({
            "token_info": view,
            "raw_token": raw_token,
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

pub async fn admin_revoke_token_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Path(token_id): Path<i64>,
    body: Option<Json<RevokeTokenReq>>,
) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }
    let kick = body.map(|Json(b)| b.kick_sessions).unwrap_or(true);
    match state.db.revoke_token(token_id, unix_now()) {
        Ok(revoked) => {
            let kicked = if kick {
                state.terminate_sessions_by_token(token_id, "token_revoked")
            } else {
                0
            };
            Json(json!({
                "ok": true,
                "revoked": revoked,
                "kicked_sessions": kicked,
            }))
            .into_response()
        }
        Err(e) => server_err(e),
    }
}

fn parse_optional_dur(opt: Option<&str>) -> Result<Option<u64>, String> {
    let Some(s) = opt.map(str::trim).filter(|s| !s.is_empty() && *s != "0" && *s != "never") else {
        return Ok(None);
    };
    parse_duration_sec(s).map(Some)
}

fn check_auth(state: &HubState, headers: &HeaderMap) -> bool {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        });
    let cookie = extract_admin_cookie(headers);
    state.verify_admin_auth(bearer, cookie)
}

fn extract_admin_cookie(headers: &HeaderMap) -> Option<&str> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        for part in s.split(';') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix(COOKIE_NAME)
                && let Some(v) = rest.strip_prefix('=')
            {
                return Some(v.trim());
            }
        }
    }
    None
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "Unauthorized" })),
    )
        .into_response()
}

fn server_err(msg: String) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": msg })),
    )
        .into_response()
}
