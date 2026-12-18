use native_tls::TlsConnector;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use tungstenite::http::Request;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};
use ttymcp_proto::{ClientMsg, HubMsg};

#[derive(Debug, Clone)]
pub struct ParsedWsUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
}

/// Minimal zero-dependency `ws://` & `wss://` URL parser (avoids pulling ~350KB IDNA tables from `url` crate).
pub fn parse_ws_url(raw: &str) -> Result<ParsedWsUrl, String> {
    let s = raw.trim();
    let (tls, rest) = if let Some(r) = s.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "hub URL must start with ws:// or wss:// (got '{raw}')"
        ));
    };

    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("missing host in hub URL".into());
    }

    let default_port = if tls { 443u16 } else { 80u16 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8787 or [::1]
        let end_b = after_bracket
            .find(']')
            .ok_or("unclosed '[' in IPv6 host")?;
        let ipv6_host = &after_bracket[..end_b];
        let rem = &after_bracket[end_b + 1..];
        let p = if let Some(p_str) = rem.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{authority}'"))?
        } else if rem.is_empty() {
            default_port
        } else {
            return Err(format!("invalid authority '{authority}'"));
        };
        (ipv6_host.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{authority}'"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err("empty host in hub URL".into());
    }

    let path_and_query = if tail.is_empty() || tail == "/" {
        "/ws".to_string()
    } else if tail.starts_with('?') {
        format!("/ws{tail}")
    } else {
        tail.to_string()
    };

    let host_for_hdr = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if (tls && port == 443) || (!tls && port == 80) {
        host_for_hdr
    } else {
        format!("{host_for_hdr}:{port}")
    };

    Ok(ParsedWsUrl {
        tls,
        host,
        port,
        host_header,
        path_and_query,
    })
}

pub type WsConn = WebSocket<MaybeTlsStream<TcpStream>>;

pub fn connect_and_register(
    url: &ParsedWsUrl,
    client_token: Option<&str>,
    reg: &ClientMsg,
) -> Result<(WsConn, HubMsg), String> {
    let addrs: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve '{}:{}': {e}", url.host, url.port))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for '{}'", url.host));
    }

    let mut last_err = None;
    let mut tcp_opt = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        format!(
            "TCP connect '{}:{}' failed: {}",
            url.host,
            url.port,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".into())
        )
    })?;

    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));

    let stream = if url.tls {
        let connector = TlsConnector::new().map_err(|e| format!("TLS init error: {e}"))?;
        let tls_stream = connector
            .connect(&url.host, tcp)
            .map_err(|e| format!("TLS handshake with '{}' failed: {e}", url.host))?;
        MaybeTlsStream::NativeTls(tls_stream)
    } else {
        MaybeTlsStream::Plain(tcp)
    };

    let scheme = if url.tls { "wss" } else { "ws" };
    let full_uri = format!("{scheme}://{}{}", url.host_header, url.path_and_query);
    let key = tungstenite::handshake::client::generate_key();
    let mut req_builder = Request::builder()
        .method("GET")
        .uri(&full_uri)
        .header("Host", &url.host_header)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", key)
        .header("Sec-WebSocket-Version", "13");
    let clean_token = client_token.map(str::trim).filter(|s| !s.is_empty());
    if let Some(tok) = clean_token {
        req_builder = req_builder.header("Authorization", format!("Bearer {tok}"));
    }
    let req = req_builder
        .body(())
        .map_err(|e| format!("build upgrade request: {e}"))?;

    let (mut ws, _resp) = tungstenite::client(req, stream).map_err(|e| match e {
        tungstenite::HandshakeError::Failure(tungstenite::Error::Http(resp)) => {
            let status = resp.status();
            let detail = resp
                .body()
                .as_deref()
                .map(|b| String::from_utf8_lossy(b).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_default();
            if status.as_u16() == 401 && clean_token.is_none() {
                format!(
                    "Hub rejected anonymous connection (401): {}\nHint: pass --token <TOKEN> or set TTYMCP_TOKEN (or enable anonymous mode in /admin)",
                    if detail.is_empty() {
                        "token required"
                    } else {
                        &detail
                    }
                )
            } else if !detail.is_empty() {
                format!("WebSocket upgrade failed ({status}): {detail}")
            } else {
                format!("WebSocket upgrade failed ({status})")
            }
        }
        other => format!("WebSocket upgrade failed: {other}"),
    })?;

    // Send Register frame
    let reg_json = serde_json::to_string(reg).map_err(|e| format!("serialize register: {e}"))?;
    ws.send(Message::Text(reg_json.into()))
        .map_err(|e| format!("send register failed: {e}"))?;

    // Wait for HubMsg::Registered or HubMsg::Error
    let reply = loop {
        match ws.read() {
            Ok(Message::Text(txt)) => {
                let parsed: HubMsg = serde_json::from_str(&txt)
                    .map_err(|e| format!("invalid hub handshake JSON: {e}"))?;
                break parsed;
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                let _ = ws.flush();
            }
            Ok(Message::Close(c)) => {
                return Err(format!("hub closed connection during register: {c:?}"));
            }
            Ok(_) => {}
            Err(e) => return Err(format!("read register response failed: {e}")),
        }
    };

    if let HubMsg::Error { code, message } = &reply {
        return Err(format!("hub rejected session [{code}]: {message}"));
    }

    // Switch read timeout to 50ms for non-blocking full-duplex poll loop
    set_ws_read_timeout(&ws, Some(Duration::from_millis(50)));
    Ok((ws, reply))
}

pub fn set_ws_read_timeout(ws: &WsConn, dur: Option<Duration>) {
    let tcp: &TcpStream = match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s,
        MaybeTlsStream::NativeTls(tls) => tls.get_ref(),
        _ => return,
    };
    let _ = tcp.set_read_timeout(dur);
}

pub fn is_timeout_err(err: &tungstenite::Error) -> bool {
    match err {
        tungstenite::Error::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
        _ => false,
    }
}
