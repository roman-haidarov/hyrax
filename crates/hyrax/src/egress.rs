#![forbid(unsafe_code)]

use crate::{Error, Result};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub const PORT: u16 = 3128;
pub const ALIAS: &str = "hyrax-egress";
pub const HTTPS_PORT: u16 = 443;
pub const PROBE_DENIED_HOST: &str = "example.com";
pub const PROBE_DIRECT_ADDRESS: &str = "1.1.1.1:443";

const MAX_HEAD: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 64;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub fn default_allow(provider: crate::domain::ProviderName) -> Vec<String> {
    use crate::domain::ProviderName::*;
    match provider {
        Claude => vec!["api.anthropic.com".into()],
        Codex => vec![
            "ab.chatgpt.com".into(),
            "chatgpt.com".into(),
            "auth.openai.com".into(),
            "api.openai.com".into(),
        ],
        Grok => vec![
            "api.x.ai".into(),
            "auth.x.ai".into(),
            "cli-chat-proxy.grok.com".into(),
        ],
    }
}

pub fn valid_entry(entry: &str) -> bool {
    let name = entry.strip_prefix('.').unwrap_or(entry);
    !name.is_empty()
        && entry.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn allowed(host: &str, allow: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    allow.iter().any(|entry| match entry.strip_prefix('.') {
        Some(suffix) => {
            host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        }
        None => host == *entry,
    })
}

pub fn parse_connect(line: &str) -> Option<(String, u16)> {
    let mut parts = line.trim_end_matches(['\r', '\n']).split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if method != "CONNECT" || !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return None;
    }
    let (host, port) = target.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (!host.is_empty() && host.len() <= 253).then(|| (host.to_owned(), port))
}

fn log(decision: &str, host: &str, port: u16, reason: &str) {
    let line = serde_json::json!({
        "egress": decision, "host": host, "port": port, "reason": reason,
    });
    println!("{line}");
}

pub fn serve(listen: &str, allow: Vec<String>) -> Result<()> {
    for entry in &allow {
        if !valid_entry(entry) {
            return Err(Error::Usage(format!(
                "invalid egress allowlist entry {entry:?}"
            )));
        }
    }
    let listener = TcpListener::bind(listen)?;
    serve_on(listener, Arc::new(allow), &[HTTPS_PORT])
}

pub fn serve_on(listener: TcpListener, allow: Arc<Vec<String>>, ports: &[u16]) -> Result<()> {
    let ports: Arc<Vec<u16>> = Arc::new(ports.to_vec());
    let active = Arc::new(AtomicUsize::new(0));
    println!(
        "{}",
        serde_json::json!({"egress": "ready", "listen": listener.local_addr()?.to_string(), "allow": &*allow})
    );
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = refuse(stream, 503);
            log("deny", "-", 0, "connection limit");
            continue;
        }
        let (allow, ports, active) = (allow.clone(), ports.clone(), active.clone());
        std::thread::spawn(move || {
            handle(stream, &allow, &ports);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn refuse(mut stream: TcpStream, status: u16) -> std::io::Result<()> {
    let text = match status {
        403 => "Forbidden",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    stream.write_all(
        format!("HTTP/1.1 {status} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )?;
    stream.shutdown(Shutdown::Both)
}

fn handle(stream: TcpStream, allow: &[String], ports: &[u16]) {
    let _ = stream.set_read_timeout(Some(HEAD_TIMEOUT));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream.take(MAX_HEAD as u64));
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() || !first.ends_with('\n') {
        let _ = refuse(stream, 400);
        log("deny", "-", 0, "malformed or oversized request line");
        return;
    }
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) | Err(_) => {
                let _ = refuse(stream, 400);
                log("deny", "-", 0, "incomplete request head");
                return;
            }
            Ok(_) if header == "\r\n" || header == "\n" => break,
            Ok(_) if !header.ends_with('\n') => {
                let _ = refuse(stream, 400);
                log("deny", "-", 0, "oversized request head");
                return;
            }
            Ok(_) => {}
        }
    }
    let Some((host, port)) = parse_connect(&first) else {
        let method = first.split(' ').next().unwrap_or("").to_owned();
        let _ = refuse(stream, 405);
        log(
            "deny",
            "-",
            0,
            &format!("only CONNECT is proxied (got {method:?})"),
        );
        return;
    };
    if !ports.contains(&port) {
        let _ = refuse(stream, 403);
        log("deny", &host, port, "port not allowed");
        return;
    }
    if !allowed(&host, allow) {
        let _ = refuse(stream, 403);
        log("deny", &host, port, "host not on the allowlist");
        return;
    }
    let upstream = (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|addrs| {
            addrs
                .into_iter()
                .find_map(|a| TcpStream::connect_timeout(&a, CONNECT_TIMEOUT).ok())
        });
    let Some(upstream) = upstream else {
        let _ = refuse(stream, 502);
        log("error", &host, port, "upstream unreachable");
        return;
    };
    let mut client = stream;
    let _ = client.set_read_timeout(None);
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    log("allow", &host, port, "tunnel");
    let buffered = reader.buffer().to_vec();
    tunnel(client, upstream, buffered);
}

fn tunnel(client: TcpStream, upstream: TcpStream, buffered: Vec<u8>) {
    let (Ok(mut client_read), Ok(mut upstream_write)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let forward = std::thread::spawn(move || {
        if upstream_write.write_all(&buffered).is_ok() {
            let _ = std::io::copy(&mut client_read, &mut upstream_write);
        }
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let (mut upstream_read, mut client_write) = (upstream, client);
    let _ = std::io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = forward.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| (*e).to_owned()).collect()
    }

    #[test]
    fn allowlist_matches_exact_names_and_dot_suffixes_only() {
        let allow = list(&["api.anthropic.com", ".openai.com"]);
        assert!(allowed("api.anthropic.com", &allow));
        assert!(allowed("API.Anthropic.com.", &allow));
        assert!(allowed("auth.openai.com", &allow));
        assert!(!allowed("openai.com", &allow));
        assert!(!allowed("evilopenai.com", &allow));
        assert!(!allowed("anthropic.com", &allow));
        assert!(!allowed("api.anthropic.com.evil.net", &allow));
        assert!(!allowed("1.1.1.1", &list(&["1.1.1.1"])));
        assert!(!allowed("[::1]", &allow));
    }

    #[test]
    fn grok_subscription_hosts_are_allowed_without_a_domain_wildcard() {
        let allow = default_allow(crate::domain::ProviderName::Grok);
        for host in ["api.x.ai", "auth.x.ai", "cli-chat-proxy.grok.com"] {
            assert!(allowed(host, &allow), "{host}");
        }
        assert!(!allowed("other.grok.com", &allow));
        assert!(!allowed("other.x.ai", &allow));
    }

    #[test]
    fn entries_are_plain_dns_names() {
        for good in ["api.x.ai", ".openai.com", "chatgpt.com"] {
            assert!(valid_entry(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "localhost",
            "1.1.1.1",
            "*.openai.com",
            "Api.x.ai",
            "a..b",
            "-a.b",
            "a b.c",
            "host:443",
        ] {
            assert!(!valid_entry(bad), "{bad}");
        }
    }

    #[test]
    fn connect_lines_are_parsed_strictly() {
        assert_eq!(
            parse_connect("CONNECT api.x.ai:443 HTTP/1.1\r\n"),
            Some(("api.x.ai".into(), 443))
        );
        assert_eq!(parse_connect("GET http://a.b/ HTTP/1.1\r\n"), None);
        assert_eq!(parse_connect("CONNECT a.b HTTP/1.1\r\n"), None);
        assert_eq!(parse_connect("CONNECT a.b:99999 HTTP/1.1\r\n"), None);
        assert_eq!(parse_connect("CONNECT a.b:443 HTTP/1.1 extra\r\n"), None);
    }

    fn start(allow: &[&str], port: u16) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let allow = Arc::new(list(allow));
        std::thread::spawn(move || serve_on(listener, allow, &[port]));
        addr
    }

    fn connect(proxy: std::net::SocketAddr, target: &str) -> (String, TcpStream) {
        let mut s = TcpStream::connect(proxy).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let mut blank = String::new();
        reader.read_line(&mut blank).unwrap();
        (line, s)
    }

    #[test]
    fn the_proxy_tunnels_to_allowed_hosts_and_refuses_the_rest() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
        });
        let proxy = start(&["localhost"], port);
        let (status, mut tunnel) = connect(proxy, &format!("localhost:{port}"));
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
        tunnel.write_all(b"hello").unwrap();
        let mut echoed = [0u8; 5];
        tunnel.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"hello");

        let (status, _) = connect(proxy, &format!("{PROBE_DENIED_HOST}:{port}"));
        assert!(status.starts_with("HTTP/1.1 403"), "{status}");
        let (status, _) = connect(proxy, "localhost:22");
        assert!(status.starts_with("HTTP/1.1 403"), "{status}");
        let (status, _) = connect(proxy, &format!("127.0.0.1:{port}"));
        assert!(status.starts_with("HTTP/1.1 403"), "{status}");

        let mut plain = TcpStream::connect(proxy).unwrap();
        plain
            .write_all(b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut reply = String::new();
        BufReader::new(plain).read_line(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 405"), "{reply}");
    }
}
