use crate::crypto::{ct_eq, random_base62, unix_now};
use crate::db::Db;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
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
    pub default_ttl_sec: u64,
    pub max_ttl_sec: u64,
    pub default_idle_sec: u64,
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

pub struct LiveSession {
    pub short_id: String,
    pub token_id: i64,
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

pub struct HubState {
    pub config: HubConfig,
    pub db: Db,
    pub sessions: RwLock<HashMap<String, Arc<LiveSession>>>,
    admin_cookies: Mutex<HashMap<String, i64>>,
}

impl HubState {
    pub fn new(config: HubConfig, db: Db) -> Arc<Self> {
        Arc::new(Self {
            config,
            db,
            sessions: RwLock::new(HashMap::new()),
            admin_cookies: Mutex::new(HashMap::new()),
        })
    }

    pub fn get_live(&self, short_id: &str) -> Option<Arc<LiveSession>> {
        self.sessions.read().unwrap().get(short_id).cloned()
    }

    pub fn terminate_session(&self, short_id: &str, reason: &str) -> bool {
        let removed = self.sessions.write().unwrap().remove(short_id);
        self.db.close_session(short_id, reason, unix_now());
        if let Some(sess) = removed {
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
