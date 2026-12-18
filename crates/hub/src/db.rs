use crate::crypto::{random_base62, sha256_hex};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::sync::Mutex;
use ttymcp_proto::ResourceDecl;

#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub id: i64,
    pub name: String,
    pub max_ttl_sec: Option<u64>,
    pub custom_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenView {
    pub id: i64,
    pub name: String,
    pub token_prefix: String,
    pub custom_prefix: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub max_ttl_sec: Option<u64>,
    pub active_sessions: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionRecord {
    pub short_id: String,
    pub path_prefix: Option<String>,
    pub token_id: i64,
    pub token_name: String,
    pub client_ip: String,
    pub hostname: String,
    pub username: String,
    pub os: String,
    pub shell: String,
    pub cwd: String,
    pub cols: u16,
    pub rows: u16,
    pub note: Option<String>,
    pub resources: Vec<ResourceDecl>,
    pub created_at: i64,
    pub expires_at: i64,
    pub idle_timeout_sec: u64,
    pub last_active_at: i64,
    pub ended_at: Option<i64>,
    pub status: String,
    pub end_reason: Option<String>,
    pub mcp_calls: i64,
    pub last_tool: Option<String>,
}

pub struct NewSessionRow<'a> {
    pub short_id: &'a str,
    pub path_prefix: Option<&'a str>,
    pub token_id: i64,
    pub token_name: &'a str,
    pub client_ip: &'a str,
    pub hostname: &'a str,
    pub username: &'a str,
    pub os: &'a str,
    pub shell: &'a str,
    pub cwd: &'a str,
    pub cols: u16,
    pub rows: u16,
    pub note: Option<&'a str>,
    pub resources: &'a [ResourceDecl],
    pub now: i64,
    pub expires_at: i64,
    pub idle_timeout_sec: u64,
}

pub fn normalize_custom_prefix(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let cleaned = s.trim().trim_matches('/').trim();
    if cleaned.is_empty() {
        return Ok(None);
    }
    if cleaned.len() > 32 {
        return Err("定制前缀长度不能超过 32 个字符".into());
    }
    if !cleaned
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("定制前缀仅允许字母、数字、连字符(-)与下划线(_)".into());
    }
    if cleaned.eq_ignore_ascii_case("sse") || cleaned.eq_ignore_ascii_case("message") {
        return Err("定制前缀不能使用保留路径词 'sse' 或 'message'".into());
    }
    Ok(Some(cleaned.to_string()))
}

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    pub fn open(path: &str, now: i64) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("open sqlite '{path}': {e}"))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                expires_at INTEGER,
                revoked_at INTEGER,
                last_used_at INTEGER,
                max_ttl_sec INTEGER,
                custom_prefix TEXT
            );

            CREATE TABLE IF NOT EXISTS sessions (
                short_id TEXT PRIMARY KEY,
                path_prefix TEXT,
                token_id INTEGER NOT NULL,
                token_name TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                hostname TEXT NOT NULL,
                username TEXT NOT NULL,
                os TEXT NOT NULL,
                shell TEXT NOT NULL,
                cwd TEXT NOT NULL,
                cols INTEGER NOT NULL,
                rows INTEGER NOT NULL,
                note TEXT,
                resources_json TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                idle_timeout_sec INTEGER NOT NULL,
                last_active_at INTEGER NOT NULL,
                ended_at INTEGER,
                status TEXT NOT NULL,
                end_reason TEXT,
                mcp_calls INTEGER NOT NULL DEFAULT 0,
                last_tool TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_status_created
                ON sessions(status, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_sessions_token_id
                ON sessions(token_id);
            ",
        )
        .map_err(|e| format!("init schema: {e}"))?;

        // Smooth idempotent migration for pre-existing production SQLite databases.
        ensure_column(&conn, "tokens", "custom_prefix", "TEXT")?;
        ensure_column(&conn, "sessions", "path_prefix", "TEXT")?;

        // Startup self-healing: sweep any stale 'active'/'grace' sessions left over from a previous run.
        conn.execute(
            "UPDATE sessions
             SET status = 'closed', ended_at = ?1, end_reason = 'hub_restarted'
             WHERE status IN ('active', 'grace')",
            params![now],
        )
        .map_err(|e| format!("sweep stale sessions: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn get_bool_setting(&self, key: &str) -> Result<Option<bool>, String> {
        let conn = self.conn.lock().unwrap();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("read setting '{key}': {e}"))?;
        Ok(val.map(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on")))
    }

    pub fn set_bool_setting(&self, key: &str, val: bool) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let s = if val { "1" } else { "0" };
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, s],
        )
        .map_err(|e| format!("save setting '{key}': {e}"))?;
        Ok(())
    }

    pub fn get_u64_setting(&self, key: &str) -> Result<Option<u64>, String> {
        let conn = self.conn.lock().unwrap();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("read setting '{key}': {e}"))?;
        Ok(val.and_then(|v| v.trim().parse::<u64>().ok()))
    }

    pub fn set_u64_setting(&self, key: &str, val: u64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, val.to_string()],
        )
        .map_err(|e| format!("save setting '{key}': {e}"))?;
        Ok(())
    }

    pub fn ensure_bootstrap_token(&self, raw_token: &str, now: i64) -> Result<(), String> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let hash = sha256_hex(trimmed);
        let prefix: String = trimmed.chars().take(8).collect();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO tokens (name, token_prefix, token_hash, created_at)
             VALUES ('bootstrap', ?1, ?2, ?3)",
            params![format!("{prefix}..."), hash, now],
        )
        .map_err(|e| format!("insert bootstrap token: {e}"))?;
        Ok(())
    }

    pub fn create_token(
        &self,
        name: &str,
        ttl_sec: Option<u64>,
        max_ttl_sec: Option<u64>,
        custom_prefix: Option<&str>,
        now: i64,
    ) -> Result<(TokenView, String), String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("token name cannot be empty".into());
        }
        let norm_prefix = normalize_custom_prefix(custom_prefix)?;
        let raw = format!("tk_{}", random_base62(32));
        let prefix = format!("{}...", &raw[..10]);
        let hash = sha256_hex(&raw);
        let expires_at = ttl_sec.filter(|&s| s > 0).map(|s| now + s as i64);
        let max_ttl_i64 = max_ttl_sec.filter(|&s| s > 0).map(|s| s as i64);

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tokens (name, token_prefix, token_hash, created_at, expires_at, max_ttl_sec, custom_prefix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                clean_name,
                prefix,
                hash,
                now,
                expires_at,
                max_ttl_i64,
                norm_prefix
            ],
        )
        .map_err(|e| format!("create token: {e}"))?;
        let id = conn.last_insert_rowid();

        Ok((
            TokenView {
                id,
                name: clean_name.to_string(),
                token_prefix: prefix,
                custom_prefix: norm_prefix,
                created_at: now,
                expires_at,
                revoked_at: None,
                last_used_at: None,
                max_ttl_sec: max_ttl_sec.filter(|&s| s > 0),
                active_sessions: 0,
            },
            raw,
        ))
    }

    pub fn update_token_prefix(
        &self,
        token_id: i64,
        custom_prefix: Option<&str>,
    ) -> Result<Option<String>, String> {
        let norm = normalize_custom_prefix(custom_prefix)?;
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tokens SET custom_prefix = ?1 WHERE id = ?2",
                params![norm, token_id],
            )
            .map_err(|e| format!("update token prefix: {e}"))?;
        if n == 0 {
            return Err("token not found".into());
        }
        Ok(norm)
    }

    pub fn verify_client_token(&self, raw_token: &str, now: i64) -> Result<VerifiedToken, String> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err("missing client token".into());
        }
        let hash = sha256_hex(trimmed);
        let conn = self.conn.lock().unwrap();
        type TokenLookupRow = (
            i64,
            String,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
        );
        let row: Option<TokenLookupRow> = conn
            .query_row(
                "SELECT id, name, expires_at, revoked_at, max_ttl_sec, custom_prefix
                 FROM tokens WHERE token_hash = ?1",
                params![hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("db error: {e}"))?;

        let Some((id, name, expires_at, revoked_at, max_ttl_sec, custom_prefix)) = row else {
            return Err("invalid client token".into());
        };
        if revoked_at.is_some() {
            return Err("client token has been revoked".into());
        }
        if let Some(exp) = expires_at
            && now >= exp
        {
            return Err("client token has expired".into());
        }

        let _ = conn.execute(
            "UPDATE tokens SET last_used_at = ?1 WHERE id = ?2",
            params![now, id],
        );

        Ok(VerifiedToken {
            id,
            name,
            max_ttl_sec: max_ttl_sec.filter(|&v| v > 0).map(|v| v as u64),
            custom_prefix: custom_prefix.filter(|s| !s.is_empty()),
        })
    }

    pub fn revoke_token(&self, token_id: i64, now: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![now, token_id],
            )
            .map_err(|e| format!("revoke token: {e}"))?;
        Ok(n > 0)
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenView>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT t.id, t.name, t.token_prefix, t.created_at, t.expires_at,
                        t.revoked_at, t.last_used_at, t.max_ttl_sec,
                        (SELECT COUNT(*) FROM sessions s
                         WHERE s.token_id = t.id AND s.status IN ('active', 'grace')),
                        t.custom_prefix
                 FROM tokens t
                 ORDER BY t.id DESC",
            )
            .map_err(|e| format!("prepare list_tokens: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let max_ttl: Option<i64> = r.get(7)?;
                let cp: Option<String> = r.get(9)?;
                Ok(TokenView {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    token_prefix: r.get(2)?,
                    custom_prefix: cp.filter(|s| !s.is_empty()),
                    created_at: r.get(3)?,
                    expires_at: r.get(4)?,
                    revoked_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                    max_ttl_sec: max_ttl.filter(|&v| v > 0).map(|v| v as u64),
                    active_sessions: r.get(8)?,
                })
            })
            .map_err(|e| format!("query list_tokens: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("row err: {e}"))?);
        }
        Ok(out)
    }

    pub fn insert_session(&self, row: &NewSessionRow<'_>) -> Result<(), String> {
        let resources_json =
            serde_json::to_string(row.resources).unwrap_or_else(|_| "[]".to_string());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sessions (
                short_id, path_prefix, token_id, token_name, client_ip, hostname, username,
                os, shell, cwd, cols, rows, note, resources_json,
                created_at, expires_at, idle_timeout_sec, last_active_at, status
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?15, 'active')",
            params![
                row.short_id,
                row.path_prefix,
                row.token_id,
                row.token_name,
                row.client_ip,
                row.hostname,
                row.username,
                row.os,
                row.shell,
                row.cwd,
                row.cols as i64,
                row.rows as i64,
                row.note,
                resources_json,
                row.now,
                row.expires_at,
                row.idle_timeout_sec as i64,
            ],
        )
        .map_err(|e| format!("insert session: {e}"))?;
        Ok(())
    }

    pub fn set_session_status(&self, short_id: &str, status: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE sessions SET status = ?1 WHERE short_id = ?2 AND status != 'closed'",
            params![status, short_id],
        );
    }

    pub fn update_session_dims(&self, short_id: &str, cols: u16, rows: u16) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE sessions SET cols = ?1, rows = ?2 WHERE short_id = ?3",
            params![cols as i64, rows as i64, short_id],
        );
    }

    pub fn close_session(&self, short_id: &str, reason: &str, now: i64) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE sessions
             SET status = 'closed', ended_at = COALESCE(ended_at, ?1), end_reason = COALESCE(end_reason, ?2)
             WHERE short_id = ?3",
            params![now, reason, short_id],
        );
    }

    pub fn record_mcp_call(&self, short_id: &str, now: i64, tool_name: Option<&str>) {
        let conn = self.conn.lock().unwrap();
        if let Some(tool) = tool_name {
            let _ = conn.execute(
                "UPDATE sessions
                 SET last_active_at = ?1, mcp_calls = mcp_calls + 1, last_tool = ?2
                 WHERE short_id = ?3",
                params![now, tool, short_id],
            );
        } else {
            let _ = conn.execute(
                "UPDATE sessions
                 SET last_active_at = ?1, mcp_calls = mcp_calls + 1
                 WHERE short_id = ?2",
                params![now, short_id],
            );
        }
    }

    pub fn get_session(&self, short_id: &str) -> Result<Option<SessionRecord>, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT short_id, path_prefix, token_id, token_name, client_ip, hostname, username,
                    os, shell, cwd, cols, rows, note, resources_json,
                    created_at, expires_at, idle_timeout_sec, last_active_at,
                    ended_at, status, end_reason, mcp_calls, last_tool
             FROM sessions WHERE short_id = ?1",
            params![short_id],
            map_session_row,
        )
        .optional()
        .map_err(|e| format!("get_session: {e}"))
    }

    pub fn list_active_sessions(&self) -> Result<Vec<SessionRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT short_id, path_prefix, token_id, token_name, client_ip, hostname, username,
                        os, shell, cwd, cols, rows, note, resources_json,
                        created_at, expires_at, idle_timeout_sec, last_active_at,
                        ended_at, status, end_reason, mcp_calls, last_tool
                 FROM sessions
                 WHERE status IN ('active', 'grace')
                 ORDER BY created_at DESC",
            )
            .map_err(|e| format!("prepare active: {e}"))?;
        let rows = stmt
            .query_map([], map_session_row)
            .map_err(|e| format!("query active: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("row: {e}"))?);
        }
        Ok(out)
    }

    pub fn list_history_sessions(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<SessionRecord>, u64), String> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE status = 'closed'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("count history: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT short_id, path_prefix, token_id, token_name, client_ip, hostname, username,
                        os, shell, cwd, cols, rows, note, resources_json,
                        created_at, expires_at, idle_timeout_sec, last_active_at,
                        ended_at, status, end_reason, mcp_calls, last_tool
                 FROM sessions
                 WHERE status = 'closed'
                 ORDER BY COALESCE(ended_at, created_at) DESC
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| format!("prepare history: {e}"))?;
        let rows = stmt
            .query_map(params![limit as i64, offset as i64], map_session_row)
            .map_err(|e| format!("query history: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("row: {e}"))?);
        }
        Ok((out, total.max(0) as u64))
    }
}

fn ensure_column(conn: &Connection, table: &str, col: &str, col_def: &str) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| format!("inspect table '{table}': {e}"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("query table_info '{table}': {e}"))?;
    for c in cols.flatten() {
        if c.eq_ignore_ascii_case(col) {
            return Ok(());
        }
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {col} {col_def}"),
        [],
    )
    .map_err(|e| format!("migrate '{table}.{col}': {e}"))?;
    Ok(())
}

fn map_session_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    let res_json: String = r.get(13)?;
    let resources: Vec<ResourceDecl> = serde_json::from_str(&res_json).unwrap_or_default();
    let cols_i64: i64 = r.get(10)?;
    let rows_i64: i64 = r.get(11)?;
    let idle_i64: i64 = r.get(16)?;
    let pref: Option<String> = r.get(1)?;
    Ok(SessionRecord {
        short_id: r.get(0)?,
        path_prefix: pref.filter(|s| !s.is_empty()),
        token_id: r.get(2)?,
        token_name: r.get(3)?,
        client_ip: r.get(4)?,
        hostname: r.get(5)?,
        username: r.get(6)?,
        os: r.get(7)?,
        shell: r.get(8)?,
        cwd: r.get(9)?,
        cols: cols_i64.clamp(1, 1000) as u16,
        rows: rows_i64.clamp(1, 1000) as u16,
        note: r.get(12)?,
        resources,
        created_at: r.get(14)?,
        expires_at: r.get(15)?,
        idle_timeout_sec: idle_i64.max(0) as u64,
        last_active_at: r.get(17)?,
        ended_at: r.get(18)?,
        status: r.get(19)?,
        end_reason: r.get(20)?,
        mcp_calls: r.get(21)?,
        last_tool: r.get(22)?,
    })
}
