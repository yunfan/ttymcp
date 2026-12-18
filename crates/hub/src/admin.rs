use crate::crypto::unix_now;
use crate::state::HubState;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use ttymcp_proto::{format_duration_human, parse_duration_sec};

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

#[derive(Debug, Default, Deserialize)]
pub struct UpdateSettingsReq {
    #[serde(default)]
    pub allow_anonymous: Option<bool>,
    #[serde(default)]
    pub kick_anonymous: bool,
    #[serde(default)]
    pub default_ttl: Option<String>,
    #[serde(default)]
    pub max_ttl: Option<String>,
    #[serde(default)]
    pub max_idle: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTokenReq {
    pub name: String,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub max_session_ttl: Option<String>,
    #[serde(default)]
    pub custom_prefix: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateTokenPrefixReq {
    #[serde(default)]
    pub custom_prefix: Option<String>,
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
    let (public_base, ws_url) = state.resolve_urls(&headers);

    let active = match state.db.list_active_sessions() {
        Ok(v) => v,
        Err(e) => return server_err(e),
    };
    let anon_active = active.iter().filter(|s| s.token_id == 0).count();

    let (history, history_total) = match state.db.list_history_sessions(limit, offset) {
        Ok(v) => v,
        Err(e) => return server_err(e),
    };
    let tokens = match state.db.list_tokens() {
        Ok(v) => v,
        Err(e) => return server_err(e),
    };

    let def_ttl = state.default_ttl_sec();
    let max_ttl = state.max_ttl_sec();
    let max_idle = state.max_idle_sec();

    Json(json!({
        "now": unix_now(),
        "public_base": public_base,
        "ws_url": ws_url,
        "allow_anonymous": state.is_anonymous_allowed(),
        "anonymous_active_sessions": anon_active,
        "default_ttl_sec": def_ttl,
        "max_ttl_sec": max_ttl,
        "max_idle_sec": max_idle,
        "default_ttl_human": format_duration_human(def_ttl),
        "max_ttl_human": format_duration_human(max_ttl),
        "max_idle_human": if max_idle == 0 { "0".into() } else { format_duration_human(max_idle) },
        "active_sessions": active,
        "history_sessions": history,
        "history_total": history_total,
        "tokens": tokens,
    }))
    .into_response()
}

pub async fn admin_update_settings_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateSettingsReq>,
) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }

    let mut kicked = 0usize;
    if let Some(allow_anon) = req.allow_anonymous {
        if let Err(e) = state.set_anonymous_allowed(allow_anon) {
            return server_err(e);
        }
        if !allow_anon && req.kick_anonymous {
            kicked = state.terminate_sessions_by_token(0, "anonymous_disabled");
        }
    }

    if req.default_ttl.is_some() || req.max_ttl.is_some() || req.max_idle.is_some() {
        let next_def = match req.default_ttl.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => match parse_duration_sec(s) {
                Ok(v) => v,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("默认超时格式错误: {e}") }))).into_response();
                }
            },
            None => state.default_ttl_sec(),
        };
        let next_max = match req.max_ttl.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => match parse_duration_sec(s) {
                Ok(v) => v,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("最大超时格式错误: {e}") }))).into_response();
                }
            },
            None => state.max_ttl_sec(),
        };
        let next_idle = match req.max_idle.as_deref().map(str::trim) {
            Some("" | "0" | "never" | "none") => 0,
            Some(s) => match parse_duration_sec(s) {
                Ok(v) => v,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("空闲超时格式错误: {e}") }))).into_response();
                }
            },
            None => state.max_idle_sec(),
        };

        if let Err(e) = state.update_timeout_limits(next_def, next_max, next_idle) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }

    Json(json!({
        "ok": true,
        "allow_anonymous": state.is_anonymous_allowed(),
        "default_ttl_sec": state.default_ttl_sec(),
        "max_ttl_sec": state.max_ttl_sec(),
        "max_idle_sec": state.max_idle_sec(),
        "kicked_sessions": kicked,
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

    match state.db.create_token(
        &req.name,
        ttl_sec,
        max_ttl_sec,
        req.custom_prefix.as_deref(),
        unix_now(),
    ) {
        Ok((view, raw_token)) => Json(json!({
            "token_info": view,
            "raw_token": raw_token,
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

pub async fn admin_update_token_prefix_handler(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    Path(token_id): Path<i64>,
    Json(req): Json<UpdateTokenPrefixReq>,
) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }
    match state
        .db
        .update_token_prefix(token_id, req.custom_prefix.as_deref())
    {
        Ok(norm) => Json(json!({
            "ok": true,
            "custom_prefix": norm,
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
    let Some(s) = opt
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0" && *s != "never")
    else {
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
