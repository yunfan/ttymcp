use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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

/// Resolve `host:port` using OS `getaddrinfo` first, falling back to direct UDP DNS A-record
/// queries so pure-static `musl` binaries work seamlessly on Android Termux (where `/etc/resolv.conf`
/// is absent on unrooted devices).
fn resolve_host_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    match (host, port).to_socket_addrs() {
        Ok(iter) => {
            let v: Vec<SocketAddr> = iter.collect();
            if !v.is_empty() {
                return Ok(v);
            }
        }
        Err(os_err) => {
            if let Some(fallback_addrs) = udp_dns_fallback_v4(host, port)
                && !fallback_addrs.is_empty()
            {
                return Ok(fallback_addrs);
            }
            return Err(format!("DNS resolve '{host}:{port}': {os_err}"));
        }
    }
    if let Some(fallback_addrs) = udp_dns_fallback_v4(host, port)
        && !fallback_addrs.is_empty()
    {
        return Ok(fallback_addrs);
    }
    Err(format!("no addresses resolved for '{host}'"))
}

fn collect_fallback_nameservers() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    let mut conf_paths = Vec::new();
    if let Ok(prefix) = std::env::var("PREFIX") {
        conf_paths.push(format!("{}/etc/resolv.conf", prefix.trim_end_matches('/')));
    }
    conf_paths.push("/etc/resolv.conf".to_string());

    for p in conf_paths {
        if let Ok(txt) = std::fs::read_to_string(p) {
            for line in txt.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("nameserver") {
                    let ip_str = rest.split_whitespace().next().unwrap_or("");
                    if let Ok(ip) = ip_str.parse::<IpAddr>()
                        && !ip.is_loopback()
                    {
                        let sa = SocketAddr::new(ip, 53);
                        if !servers.contains(&sa) {
                            servers.push(sa);
                        }
                    }
                }
            }
        }
    }

    // Reliable domestic & global public DNS fallbacks for unrooted Android / Termux
    for ip in [
        Ipv4Addr::new(223, 5, 5, 5),
        Ipv4Addr::new(119, 29, 29, 29),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
    ] {
        let sa = SocketAddr::new(IpAddr::V4(ip), 53);
        if !servers.contains(&sa) {
            servers.push(sa);
        }
    }
    servers
}

fn build_dns_a_query(domain: &str, txid: u16) -> Option<Vec<u8>> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        let b = *buf.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            let _ = buf.get(pos + 1)?;
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + b as usize)?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

fn parse_dns_a_response(buf: &[u8], expected_txid: u16, port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    let txid = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if txid != expected_txid || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, pos) else {
            return out;
        };
        pos = next + 4;
        if pos > buf.len() {
            return out;
        }
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            out.push(SocketAddr::new(IpAddr::V4(ip), port));
        }
        pos += rdlen;
    }
    out
}

fn udp_dns_fallback_v4(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let txid = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0x5A3C) as u16)
        ^ (std::process::id() as u16);
    let query = build_dns_a_query(host, txid)?;
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1800)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(1800)));

    let mut resp = [0u8; 1024];
    for ns in collect_fallback_nameservers() {
        if !ns.is_ipv4() {
            continue;
        }
        if sock.send_to(&query, ns).is_err() {
            continue;
        }
        if let Ok((n, _)) = sock.recv_from(&mut resp) {
            let addrs = parse_dns_a_response(&resp[..n], txid, port);
            if !addrs.is_empty() {
                return Some(addrs);
            }
        }
    }
    None
}

pub fn connect_and_register(
    url: &ParsedWsUrl,
    client_token: Option<&str>,
    reg: &ClientMsg,
) -> Result<(WsConn, HubMsg), String> {
    #[cfg(target_env = "musl")]
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let addrs = resolve_host_addrs(&url.host, url.port)?;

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

    let (mut ws, _resp) = tungstenite::client_tls(req, tcp).map_err(|e| match e {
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
        #[cfg(not(target_env = "musl"))]
        MaybeTlsStream::NativeTls(tls) => tls.get_ref(),
        #[cfg(target_env = "musl")]
        MaybeTlsStream::Rustls(tls) => tls.get_ref(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_and_compressed_answer_parse() {
        let q = build_dns_a_query("ttymcp.smart.43hub.com", 0x1234).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        // Build a synthetic response with 1 question + 1 CNAME + 1 A record (1.2.3.4)
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&q[12..]); // Echo question
        // Answer 1: CNAME (type 5) with pointer 0xC00C
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]);
        // Answer 2: A (type 1) -> 43.129.215.153
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 43, 129, 215, 153,
        ]);
        let addrs = parse_dns_a_response(&resp, 0x1234, 443);
        assert_eq!(addrs, vec!["43.129.215.153:443".parse().unwrap()]);
    }
}
