use serde::{Deserialize, Serialize};

/// Resource metadata declared by the local client when registering a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceDecl {
    /// Logical identifier used in `tty://files/<name>`.
    pub name: String,
    /// Display title for MCP `resources/list`.
    pub title: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type (e.g. `text/markdown`, `text/plain`, `application/json`).
    pub mime_type: String,
    /// File size snapshot at registration time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

pub const MECHANISM_INTRO: &str = "通过 ttymcp 临时共享的实时有状态本地终端 MCP 接口（免逐条审批、本地双向可输入且全程录像），请凭 MCP 入口与 Bearer 访问 Token 接入操作。";

/// Messages sent from the local `ttymcp` client to `ttymcp-hub` over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Register {
        hostname: String,
        username: String,
        os: String,
        shell: String,
        cwd: String,
        cols: u16,
        rows: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_sec: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idle_timeout_sec: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default)]
        resources: Vec<ResourceDecl>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_short_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_secret: Option<String>,
    },
    RpcResp {
        req_id: u64,
        result: RpcResult,
    },
    Close {
        reason: String,
    },
}

/// Messages sent from `ttymcp-hub` to the local `ttymcp` client over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubMsg {
    Registered {
        short_id: String,
        mcp_url: String,
        sse_url: String,
        #[serde(default)]
        access_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        once_url: Option<String>,
        #[serde(default)]
        intro: String,
        expires_at: i64,
        idle_timeout_sec: u64,
        resume_secret: String,
        resumed: bool,
    },
    RpcReq {
        req_id: u64,
        op: RpcOp,
    },
    SessionClosed {
        reason: String,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Multiplexed RPC operations dispatched from Hub to the local PTY client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcOp {
    TtySend {
        #[serde(default)]
        input: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        #[serde(default = "default_wait_ms")]
        wait_ms: u64,
        #[serde(default = "default_idle_ms")]
        idle_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<String>,
        #[serde(default = "default_max_bytes")]
        max_bytes: usize,
        #[serde(default = "default_true")]
        strip_ansi: bool,
    },
    TtyRead {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<u64>,
        #[serde(default = "default_tail_bytes")]
        tail_bytes: usize,
        #[serde(default)]
        wait_ms: u64,
        #[serde(default = "default_read_idle_ms")]
        idle_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<String>,
        #[serde(default = "default_max_bytes")]
        max_bytes: usize,
        #[serde(default = "default_true")]
        strip_ansi: bool,
    },
    TtyStatus,
    TtyResize {
        cols: u16,
        rows: u16,
    },
    ReadResource {
        name: String,
    },
}

fn default_wait_ms() -> u64 {
    5000
}
fn default_idle_ms() -> u64 {
    350
}
fn default_read_idle_ms() -> u64 {
    250
}
fn default_max_bytes() -> usize {
    32768
}
fn default_tail_bytes() -> usize {
    16384
}
fn default_true() -> bool {
    true
}

/// RPC results returned from the local PTY client to Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RpcResult {
    TtyOutput {
        output: String,
        from_cursor: u64,
        next_cursor: u64,
        dropped_bytes: u64,
        truncated: bool,
        matched_until: bool,
        pty_alive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    Status {
        pty_alive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        cols: u16,
        rows: u16,
        earliest_cursor: u64,
        next_cursor: u64,
    },
    ResourceContent {
        mime_type: String,
        text: String,
    },
    Error {
        message: String,
    },
}

/// Resolve a named special key into raw terminal input bytes.
pub fn resolve_special_key(key: &str) -> Result<&'static [u8], String> {
    match key.trim().to_ascii_lowercase().as_str() {
        "enter" | "return" | "cr" => Ok(b"\r"),
        "lf" | "newline" => Ok(b"\n"),
        "tab" => Ok(b"\t"),
        "esc" | "escape" => Ok(b"\x1b"),
        "space" => Ok(b" "),
        "backspace" | "bs" => Ok(b"\x7f"),
        "ctrl_c" | "ctrl-c" | "sigint" => Ok(b"\x03"),
        "ctrl_d" | "ctrl-d" | "eof" => Ok(b"\x04"),
        "ctrl_z" | "ctrl-z" | "sigtstp" => Ok(b"\x1a"),
        "ctrl_l" | "ctrl-l" => Ok(b"\x0c"),
        "ctrl_u" | "ctrl-u" => Ok(b"\x15"),
        "ctrl_w" | "ctrl-w" => Ok(b"\x17"),
        "ctrl_a" | "ctrl-a" => Ok(b"\x01"),
        "ctrl_e" | "ctrl-e" => Ok(b"\x05"),
        "ctrl_r" | "ctrl-r" => Ok(b"\x12"),
        "ctrl_\\" | "ctrl_backslash" | "sigquit" => Ok(b"\x1c"),
        "up" => Ok(b"\x1b[A"),
        "down" => Ok(b"\x1b[B"),
        "right" => Ok(b"\x1b[C"),
        "left" => Ok(b"\x1b[D"),
        "home" => Ok(b"\x1b[H"),
        "end" => Ok(b"\x1b[F"),
        "delete" | "del" => Ok(b"\x1b[3~"),
        "page_up" | "pgup" => Ok(b"\x1b[5~"),
        "page_down" | "pgdn" => Ok(b"\x1b[6~"),
        other => Err(format!(
            "unsupported special key '{other}' (supported: enter, tab, esc, backspace, ctrl_c, ctrl_d, ctrl_z, ctrl_l, ctrl_u, ctrl_w, ctrl_a, ctrl_e, up, down, left, right, home, end, delete, page_up, page_down)"
        )),
    }
}

/// Streaming UTF-8 decoder that preserves incomplete trailing multi-byte sequences
/// across `read()` chunk boundaries so CJK characters are never corrupted.
#[derive(Debug, Default, Clone)]
pub struct Utf8StreamDecoder {
    pending: [u8; 4],
    pending_len: usize,
}

impl Utf8StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        let mut combined = Vec::with_capacity(self.pending_len + bytes.len());
        if self.pending_len > 0 {
            combined.extend_from_slice(&self.pending[..self.pending_len]);
            self.pending_len = 0;
        }
        combined.extend_from_slice(bytes);

        let mut out = String::with_capacity(combined.len());
        let mut slice: &[u8] = &combined;
        loop {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // SAFETY: `valid_up_to` is guaranteed valid UTF-8 by `from_utf8`.
                        let valid = unsafe { std::str::from_utf8_unchecked(&slice[..valid_up_to]) };
                        out.push_str(valid);
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            slice = &slice[valid_up_to + invalid_len..];
                            if slice.is_empty() {
                                break;
                            }
                        }
                        None => {
                            // Incomplete UTF-8 sequence at the very end of the chunk (1..=3 bytes).
                            let rem = &slice[valid_up_to..];
                            self.pending[..rem.len()].copy_from_slice(rem);
                            self.pending_len = rem.len();
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    pub fn flush_lossy(&mut self) -> String {
        if self.pending_len == 0 {
            return String::new();
        }
        let s = String::from_utf8_lossy(&self.pending[..self.pending_len]).into_owned();
        self.pending_len = 0;
        s
    }
}

/// Decode a raw byte slice cleanly without corrupting leading/trailing split UTF-8 boundaries.
/// Leading continuation bytes (when slicing mid-character at ring-buffer start) and trailing
/// incomplete multi-byte prefixes are trimmed cleanly rather than emitting noisy U+FFFD chars.
pub fn decode_ring_slice_utf8(mut bytes: &[u8]) -> String {
    // Trim up to 3 orphan UTF-8 continuation bytes (10xxxxxx) at the start of a ring-buffer cut.
    let mut skip = 0;
    while skip < bytes.len() && skip < 3 && (bytes[skip] & 0b1100_0000) == 0b1000_0000 {
        skip += 1;
    }
    bytes = &bytes[skip..];
    let mut dec = Utf8StreamDecoder::new();
    dec.push(bytes)
}

/// Strip ANSI / VT100 escape sequences and normalize `\r\n` and carriage-return line overwrites.
pub fn strip_ansi(input: &str) -> String {
    #[derive(Clone, Copy)]
    enum State {
        Ground,
        Esc,
        EscIntermediate,
        Csi,
        Osc,
        OscEsc,
        StSeq,
        StSeqEsc,
    }

    let mut state = State::Ground;
    let mut lines: Vec<Vec<char>> = vec![Vec::new()];
    let mut col: usize = 0;

    for ch in input.chars() {
        match state {
            State::Ground => match ch {
                '\x1b' => state = State::Esc,
                '\r' => {
                    col = 0;
                }
                '\n' => {
                    lines.push(Vec::new());
                    col = 0;
                }
                '\x08' => {
                    // Backspace moves cursor left by 1 without erasing until overwritten
                    col = col.saturating_sub(1);
                }
                '\x07' => {
                    // Ignore literal BEL
                }
                c if c.is_control() && c != '\t' => {
                    // Drop other raw C0 control chars
                }
                c => {
                    let line = lines.last_mut().unwrap();
                    if col < line.len() {
                        line[col] = c;
                    } else {
                        while line.len() < col {
                            line.push(' ');
                        }
                        line.push(c);
                    }
                    col += 1;
                }
            },
            State::Esc => match ch {
                '[' => state = State::Csi,
                ']' => state = State::Osc,
                'P' | 'X' | '^' | '_' => state = State::StSeq,
                '('..='/' => state = State::EscIntermediate,
                _ => state = State::Ground,
            },
            State::EscIntermediate => {
                if ('\x20'..='\x2f').contains(&ch) {
                    // Stay in intermediate
                } else {
                    state = State::Ground;
                }
            }
            State::Csi => {
                // CSI final byte is in 0x40..=0x7E (@ through ~)
                if ('\x40'..='\x7e').contains(&ch) {
                    state = State::Ground;
                }
            }
            State::Osc => match ch {
                '\x07' => state = State::Ground,
                '\x1b' => state = State::OscEsc,
                _ => {}
            },
            State::OscEsc => {
                if ch == '\\' {
                    state = State::Ground;
                } else {
                    state = State::Osc;
                }
            }
            State::StSeq => {
                if ch == '\x1b' {
                    state = State::StSeqEsc;
                }
            }
            State::StSeqEsc => {
                if ch == '\\' {
                    state = State::Ground;
                } else {
                    state = State::StSeq;
                }
            }
        }
    }

    let mut result = String::with_capacity(input.len());
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            result.push('\n');
        }
        for &c in line {
            result.push(c);
        }
    }
    result
}

/// Parse human-friendly duration strings like `"30s"`, `"15m"`, `"2h"`, `"7d"`, or plain seconds `"3600"`.
pub fn parse_duration_sec(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix('s').or_else(|| s.strip_suffix('S')) {
        (v, 1u64)
    } else if let Some(v) = s.strip_suffix('m').or_else(|| s.strip_suffix('M')) {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('h').or_else(|| s.strip_suffix('H')) {
        (v, 3600u64)
    } else if let Some(v) = s.strip_suffix('d').or_else(|| s.strip_suffix('D')) {
        (v, 86400u64)
    } else {
        (s, 1u64)
    };
    let val: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration: '{raw}'"))?;
    val.checked_mul(mult)
        .ok_or_else(|| format!("duration overflow: '{raw}'"))
}

pub fn format_duration_human(sec: u64) -> String {
    if sec == 0 {
        return "0".into();
    }
    if sec.is_multiple_of(86400) {
        return format!("{}d", sec / 86400);
    }
    if sec.is_multiple_of(3600) {
        return format!("{}h", sec / 3600);
    }
    if sec.is_multiple_of(60) {
        return format!("{}m", sec / 60);
    }
    if sec >= 3600 {
        let h = sec / 3600;
        let m = (sec % 3600) / 60;
        let s = sec % 60;
        return if s == 0 {
            format!("{h}h{m}m")
        } else {
            format!("{h}h{m}m{s}s")
        };
    }
    if sec >= 60 {
        return format!("{}m{}s", sec / 60, sec % 60);
    }
    format!("{sec}s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_stream_decoder_handles_split_cjk() {
        let text = "你好，世界！终端测试 123";
        let bytes = text.as_bytes();
        let mut dec = Utf8StreamDecoder::new();
        let mut out = String::new();
        // Feed 1..2 bytes at a time across multi-byte UTF-8 boundaries
        for chunk in bytes.chunks(2) {
            out.push_str(&dec.push(chunk));
        }
        out.push_str(&dec.flush_lossy());
        assert_eq!(out, text);
    }

    #[test]
    fn decode_ring_slice_trims_orphan_boundaries() {
        let text = "中文输出测试";
        let bytes = text.as_bytes();
        // Cut right inside the first 3-byte char '中' and inside the last 3-byte char '试'
        let cut = &bytes[1..bytes.len() - 1];
        let decoded = decode_ring_slice_utf8(cut);
        assert_eq!(decoded, "文输出测");
    }

    #[test]
    fn strip_ansi_cleans_csi_osc_and_progress_cr() {
        let raw = "\x1b]0;jyf@mini:~/repo\x07\x1b[32mjyf@mini\x1b[0m:\x1b[34m~\x1b[0m$ cargo build\r\nDownloading 10%\rDownloading 100%\r\n\x1b(BDone!\r\n";
        let clean = strip_ansi(raw);
        assert_eq!(clean, "jyf@mini:~$ cargo build\nDownloading 100%\nDone!\n");
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration_sec("45").unwrap(), 45);
        assert_eq!(parse_duration_sec("30s").unwrap(), 30);
        assert_eq!(parse_duration_sec("15m").unwrap(), 900);
        assert_eq!(parse_duration_sec("2h").unwrap(), 7200);
        assert_eq!(parse_duration_sec("7d").unwrap(), 604800);
        assert!(parse_duration_sec("abc").is_err());
    }
}
