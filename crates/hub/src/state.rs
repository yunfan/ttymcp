use crate::crypto::{ct_eq, random_base62, unix_now};
use crate::db::Db;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use ttymcp_proto::{HubMsg, ResourceDecl, RpcOp, RpcResult};

#[derive(Debug, Clone)]
pub struct HubConfig {
    pub listen: String,
    pub public_url: Option<String>,
    pub db_path: String,
    pub admin_token: String,
    pub grace_sec: u64,
}

#[derive(Debug)]
pub enum HubWsCmd {
    Msg(HubMsg),
    Close(String),
}

#[derive(Debug)]
pub enum RpcCallError {
    Expired,
    Reconnecting,
    Timeout,
    Closed(String),
}

pub fn session_mcp_path(path_prefix: Option<&str>, short_id: &str) -> String {
    match path_prefix.filter(|p| !p.is_empty()) {
        Some(p) => format!("/mcp/{p}/{short_id}"),
        None => format!("/mcp/{short_id}"),
    }
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub struct LiveSession {
    pub short_id: String,
    pub path_prefix: Option<String>,
    pub token_id: i64,
    /// Mandatory secret password/Bearer token required to call `/mcp/...` on this session.
    pub access_token: String,
    /// Burn-after-reading token for `/once/<once_token>` credential handoff.
    pub once_token: String,
    pub once_consumed: AtomicBool,
    pub resume_secret: String,
    pub hostname: String,
    pub username: String,
    pub os: String,
    pub shell: String,
    pub cwd: String,
    pub dims: Mutex<(u16, u16)>,
    pub note: Option<String>,
    pub resources: Vec<ResourceDecl>,
    pub created_at: i64,
    pub expires_at: i64,
    pub idle_timeout_sec: u64,
    pub last_active_at: AtomicI64,
    /// `0` when WS is online; UNIX timestamp when WS dropped and awaiting reconnect within `grace_sec`.
    pub disconnected_since: AtomicI64,
    pub conn_seq: AtomicU64,
    pub ws_tx: Mutex<Option<mpsc::Sender<HubWsCmd>>>,
    pub(crate) next_req_id: AtomicU64,
    pub(crate) pending_rpcs: Mutex<HashMap<u64, oneshot::Sender<RpcResult>>>,
    pub sse_clients: Mutex<HashMap<String, mpsc::Sender<String>>>,
}

impl LiveSession {
    pub fn mcp_path(&self) -> String {
        session_mcp_path(self.path_prefix.as_deref(), &self.short_id)
    }

    pub fn verify_mcp_access_token(&self, candidate: Option<&str>) -> bool {
        let Some(c) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        ct_eq(c.as_bytes(), self.access_token.as_bytes())
    }

    pub fn touch(&self, now: i64) {
        self.last_active_at.store(now, Ordering::Relaxed);
    }

    pub fn is_expired(&self, now: i64) -> Option<&'static str> {
        if now >= self.expires_at {
            return Some("ttl_expired");
        }
        if self.idle_timeout_sec > 0 {
            let last = self.last_active_at.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= self.idle_timeout_sec as i64 {
                return Some("idle_expired");
            }
        }
        None
    }

    pub fn complete_rpc(&self, req_id: u64, result: RpcResult) {
        if let Some(tx) = self.pending_rpcs.lock().unwrap().remove(&req_id) {
            let _ = tx.send(result);
        }
    }

    pub fn fail_all_pending(&self, reason: &str) {
        let mut pending = self.pending_rpcs.lock().unwrap();
        for (_, tx) in pending.drain() {
            let _ = tx.send(RpcResult::Error {
                message: reason.to_string(),
            });
        }
    }

    pub async fn call_rpc(&self, op: RpcOp, timeout_ms: u64) -> Result<RpcResult, RpcCallError> {
        let now = unix_now();
        if self.is_expired(now).is_some() {
            return Err(RpcCallError::Expired);
        }

        let ws_sender = self.ws_tx.lock().unwrap().clone();
        let Some(ws_sender) = ws_sender else {
            return Err(RpcCallError::Reconnecting);
        };

        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending_rpcs.lock().unwrap().insert(req_id, tx);

        if ws_sender
            .send(HubWsCmd::Msg(HubMsg::RpcReq { req_id, op }))
            .await
            .is_err()
        {
            self.pending_rpcs.lock().unwrap().remove(&req_id);
            return Err(RpcCallError::Reconnecting);
        }

        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => Err(RpcCallError::Closed(
                "TTY session closed during request".into(),
            )),
            Err(_) => {
                self.pending_rpcs.lock().unwrap().remove(&req_id);
                Err(RpcCallError::Timeout)
            }
        }
    }
}

pub struct RuntimePolicy {
    pub allow_anonymous: bool,
    pub default_ttl_sec: u64,
    pub max_ttl_sec: u64,
    pub max_idle_sec: u64,
}

pub struct HubState {
    pub config: HubConfig,
    pub db: Db,
    pub sessions: RwLock<HashMap<String, Arc<LiveSession>>>,
    once_index: RwLock<HashMap<String, String>>,
    allow_anonymous: AtomicBool,
    default_ttl_sec: AtomicU64,
    max_ttl_sec: AtomicU64,
    max_idle_sec: AtomicU64,
    admin_cookies: Mutex<HashMap<String, i64>>,
}

impl HubState {
    pub fn new(config: HubConfig, db: Db, policy: RuntimePolicy) -> Arc<Self> {
        Arc::new(Self {
            config,
            db,
            sessions: RwLock::new(HashMap::new()),
            once_index: RwLock::new(HashMap::new()),
            allow_anonymous: AtomicBool::new(policy.allow_anonymous),
            default_ttl_sec: AtomicU64::new(policy.default_ttl_sec),
            max_ttl_sec: AtomicU64::new(policy.max_ttl_sec),
            max_idle_sec: AtomicU64::new(policy.max_idle_sec),
            admin_cookies: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_anonymous_allowed(&self) -> bool {
        self.allow_anonymous.load(Ordering::Relaxed)
    }

    pub fn default_ttl_sec(&self) -> u64 {
        self.default_ttl_sec.load(Ordering::Relaxed)
    }

    pub fn max_ttl_sec(&self) -> u64 {
        self.max_ttl_sec.load(Ordering::Relaxed)
    }

    pub fn max_idle_sec(&self) -> u64 {
        self.max_idle_sec.load(Ordering::Relaxed)
    }

    pub fn set_anonymous_allowed(&self, allow: bool) -> Result<(), String> {
        self.db.set_bool_setting("allow_anonymous", allow)?;
        self.allow_anonymous.store(allow, Ordering::SeqCst);
        Ok(())
    }

    pub fn update_timeout_limits(
        &self,
        default_ttl_sec: u64,
        max_ttl_sec: u64,
        max_idle_sec: u64,
    ) -> Result<(), String> {
        if max_ttl_sec < 30 {
            return Err("最大总超时限制不能小于 30 秒".into());
        }
        if default_ttl_sec < 30 {
            return Err("默认总超时不能小于 30 秒".into());
        }
        if default_ttl_sec > max_ttl_sec {
            return Err("默认总超时不能大于最大总超时限制".into());
        }
        if max_idle_sec > 0 && max_idle_sec < 30 {
            return Err("最大空闲超时限制需为 0（不限）或不少于 30 秒".into());
        }
        self.db.set_u64_setting("default_ttl_sec", default_ttl_sec)?;
        self.db.set_u64_setting("max_ttl_sec", max_ttl_sec)?;
        self.db.set_u64_setting("max_idle_sec", max_idle_sec)?;
        self.default_ttl_sec.store(default_ttl_sec, Ordering::SeqCst);
        self.max_ttl_sec.store(max_ttl_sec, Ordering::SeqCst);
        self.max_idle_sec.store(max_idle_sec, Ordering::SeqCst);
        Ok(())
    }

    pub fn register_once_token(&self, once_token: String, short_id: String) {
        self.once_index.write().unwrap().insert(once_token, short_id);
    }

    /// Check whether a one-time link is still valid WITHOUT consuming it (used for HEAD & browser GET button).
    pub fn peek_once_token(&self, once_token: &str) -> Option<Arc<LiveSession>> {
        let short_id = self.once_index.read().unwrap().get(once_token).cloned()?;
        let live = self.get_live(&short_id)?;
        let now = unix_now();
        if let Some(reason) = live.is_expired(now) {
            self.terminate_session(&short_id, reason);
            return None;
        }
        if live.once_consumed.load(Ordering::SeqCst) {
            return None;
        }
        Some(live)
    }

    /// Atomically consume a one-time link (burn-after-reading). Returns `Some(session)` for the FIRST caller only.
    pub fn consume_once_token(&self, once_token: &str) -> Option<Arc<LiveSession>> {
        let short_id = self.once_index.write().unwrap().remove(once_token)?;
        let live = self.get_live(&short_id)?;
        let now = unix_now();
        if let Some(reason) = live.is_expired(now) {
            self.terminate_session(&short_id, reason);
            return None;
        }
        if live.once_consumed.swap(true, Ordering::SeqCst) {
            return None;
        }
        Some(live)
    }

    pub fn get_live(&self, short_id: &str) -> Option<Arc<LiveSession>> {
        self.sessions.read().unwrap().get(short_id).cloned()
    }

    pub fn terminate_session(&self, short_id: &str, reason: &str) -> bool {
        let removed = self.sessions.write().unwrap().remove(short_id);
        self.db.close_session(short_id, reason, unix_now());
        if let Some(sess) = removed {
            self.once_index.write().unwrap().remove(&sess.once_token);
            let ws_tx = sess.ws_tx.lock().unwrap().take();
            if let Some(tx) = ws_tx {
                let reason_owned = reason.to_string();
                let _ = tx.try_send(HubWsCmd::Close(reason_owned));
            }
            sess.fail_all_pending(&format!("TTY session closed ({reason})"));
            sess.sse_clients.lock().unwrap().clear();
            true
        } else {
            false
        }
    }

    pub fn terminate_sessions_by_token(&self, token_id: i64, reason: &str) -> usize {
        let ids: Vec<String> = self
            .sessions
            .read()
            .unwrap()
            .values()
            .filter(|s| s.token_id == token_id)
            .map(|s| s.short_id.clone())
            .collect();
        let mut count = 0;
        for id in ids {
            if self.terminate_session(&id, reason) {
                count += 1;
            }
        }
        count
    }

    /// Gracefully close all active WebSocket and SSE streams during daemon stop/restart
    /// so `systemctl stop` / `systemctl restart` finishes immediately without waiting for TimeoutStopSec.
    pub fn shutdown_all(&self) {
        let ids: Vec<String> = self.sessions.read().unwrap().keys().cloned().collect();
        for id in ids {
            self.terminate_session(&id, "hub_restarted");
        }
    }

    pub fn create_admin_cookie(&self, raw_admin_token: &str) -> Option<String> {
        if !ct_eq(
            raw_admin_token.trim().as_bytes(),
            self.config.admin_token.as_bytes(),
        ) {
            return None;
        }
        let cookie_val = random_base62(36);
        let expires = unix_now() + 86400;
        self.admin_cookies
            .lock()
            .unwrap()
            .insert(cookie_val.clone(), expires);
        Some(cookie_val)
    }

    pub fn remove_admin_cookie(&self, cookie_val: &str) {
        self.admin_cookies.lock().unwrap().remove(cookie_val);
    }

    pub fn verify_admin_auth(&self, bearer: Option<&str>, cookie_val: Option<&str>) -> bool {
        if let Some(b) = bearer
            && ct_eq(b.trim().as_bytes(), self.config.admin_token.as_bytes())
        {
            return true;
        }
        if let Some(c) = cookie_val {
            let now = unix_now();
            let mut map = self.admin_cookies.lock().unwrap();
            if let Some(&exp) = map.get(c) {
                if now < exp {
                    return true;
                }
                map.remove(c);
            }
        }
        false
    }

    /// Resolve external base URL (`https://hub.example.com`) using explicit `--public-url` first,
    /// falling back to `X-Forwarded-Proto` + `X-Forwarded-Host` / `Host`.
    pub fn resolve_public_base(&self, headers: &axum::http::HeaderMap) -> String {
        if let Some(ref url) = self.config.public_url {
            return url.trim_end_matches('/').to_string();
        }
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("http");
        let host = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get("host"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.listen);
        format!("{proto}://{host}")
    }

    /// Resolve `(public_base, ws_url)` where `ws_url` ends with `/ws`.
    pub fn resolve_urls(&self, headers: &axum::http::HeaderMap) -> (String, String) {
        let public_base = self.resolve_public_base(headers);
        let ws_base = if let Some(rest) = public_base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = public_base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("ws://{public_base}")
        };
        (public_base, format!("{ws_base}/ws"))
    }

    /// Extract optional subpath prefix from `public_url` (e.g. `https://example.com/ttymcp` -> `"/ttymcp"`).
    pub fn public_subpath(&self) -> String {
        let Some(ref u) = self.config.public_url else {
            return String::new();
        };
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))
            .unwrap_or(u);
        match rest.find('/') {
            Some(idx) => rest[idx..].trim_end_matches('/').to_string(),
            None => String::new(),
        }
    }

    /// Background reaper enforcing Hard TTL, Idle Timeout, WS Reconnect Grace Expiry, and Cookie cleanup.
    pub fn spawn_reaper(self: &Arc<Self>) {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                ticker.tick().await;
                let now = unix_now();
                let mut to_close: Vec<(String, &'static str)> = Vec::new();

                {
                    let map = state.sessions.read().unwrap();
                    for sess in map.values() {
                        if let Some(reason) = sess.is_expired(now) {
                            to_close.push((sess.short_id.clone(), reason));
                            continue;
                        }
                        let disc = sess.disconnected_since.load(Ordering::Relaxed);
                        if disc > 0 && now.saturating_sub(disc) > state.config.grace_sec as i64 {
                            to_close.push((sess.short_id.clone(), "ws_dropped"));
                        }
                    }
                }

                for (short_id, reason) in to_close {
                    state.terminate_session(&short_id, reason);
                }

                state
                    .admin_cookies
                    .lock()
                    .unwrap()
                    .retain(|_, &mut exp| now < exp);
            }
        });
    }
}
