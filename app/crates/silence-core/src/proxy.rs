//! Per-browser VPN servers. Mullvad runs a SOCKS5 proxy on every server, reachable only from
//! inside its VPN: a browser pointed at one leaves from that server, whichever server the
//! computer itself is connected to. When the VPN goes off the proxy is gone too, so the browser
//! can't fall back to the real IP.

use crate::ipcheck::parse_ip_answer;
use crate::{Error, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(8);
/// Mullvad's DNS server inside the tunnel.
const TUNNEL_DNS: &str = "10.64.0.1:53";

fn err(m: impl Into<String>) -> Error {
    Error::Http(format!("VPN server for this browser: {}", m.into()))
}

/// An address that exists only inside the VPN. Anything else is refused: a proxy out on the
/// internet would see the real IP.
fn inside_vpn(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[0] == 10)
}

/// "name:port" > the proxy's address inside the VPN. Many home routers drop DNS answers with
/// private addresses, so Mullvad's own DNS is asked when the system's doesn't know.
pub fn resolve(proxy: &str) -> Result<SocketAddr> {
    let (name, port) = proxy.rsplit_once(':').ok_or_else(|| err(format!("{proxy:?} has no port")))?;
    let port: u16 = port.parse().map_err(|_| err(format!("{proxy:?} has no port")))?;
    let system = (name, port).to_socket_addrs().ok().and_then(|mut a| a.find(|a| inside_vpn(&a.ip())));
    if let Some(a) = system {
        return Ok(a);
    }
    let ip = IpAddr::V4(ask_dns(TUNNEL_DNS, name)?);
    if !inside_vpn(&ip) {
        return Err(err(format!("{name} isn't inside the VPN")));
    }
    Ok(SocketAddr::new(ip, port))
}

fn dns_question(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend(id.to_be_bytes());
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty() && l.len() < 64) {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

/// The first IPv4 address in a DNS answer to `question`.
fn dns_answer(question: &[u8], reply: &[u8]) -> Option<Ipv4Addr> {
    if reply.len() < question.len() || reply[..2] != question[..2] || reply[3] & 0x0f != 0 {
        return None;
    }
    let count = u16::from_be_bytes([reply[6], reply[7]]);
    let mut at = question.len();
    for _ in 0..count {
        // Skip the name: labels, or a pointer that ends it.
        loop {
            let n = *reply.get(at)?;
            if n & 0xc0 == 0xc0 {
                at += 2;
                break;
            }
            at += 1 + n as usize;
            if n == 0 {
                break;
            }
        }
        let head = reply.get(at..at + 10)?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        let data = reply.get(at + 10..at + 10 + len)?;
        if kind == 1 && len == 4 {
            return Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        at += 10 + len;
    }
    None
}

fn ask_dns(server: &str, name: &str) -> Result<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(server)?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    for _ in 0..2 {
        let q = dns_question(rand::Rng::gen(&mut rand::rngs::OsRng), name);
        sock.send(&q)?;
        let mut buf = [0u8; 1500];
        if let Ok(n) = sock.recv(&mut buf) {
            return dns_answer(&q, &buf[..n]).ok_or_else(|| err(format!("{name} is unknown")));
        }
    }
    Err(err("Mullvad's DNS didn't answer"))
}

/// Opens a connection to `host:port` through a SOCKS5 proxy; the proxy looks up the name.
fn connect_via(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let mut s = TcpStream::connect_timeout(&proxy, TIMEOUT).map_err(|e| err(format!("not reachable: {e}")))?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    let bad = |e: std::io::Error| err(format!("no answer: {e}"));
    s.write_all(&[5, 1, 0]).map_err(bad)?;
    let mut two = [0u8; 2];
    s.read_exact(&mut two).map_err(bad)?;
    if two != [5, 0] {
        return Err(err("it isn't an open SOCKS5 proxy"));
    }
    let len = u8::try_from(host.len()).map_err(|_| err("address too long"))?;
    let mut req = vec![5, 1, 0, 3, len];
    req.extend(host.as_bytes());
    req.extend(port.to_be_bytes());
    s.write_all(&req).map_err(bad)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(bad)?;
    if head[1] != 0 {
        return Err(err(format!("it refused the connection (code {})", head[1])));
    }
    let rest = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).map_err(bad)?;
            n[0] as usize
        }
        _ => return Err(err("unexpected answer")),
    };
    s.read_exact(&mut vec![0u8; rest + 2]).map_err(bad)?;
    Ok(s)
}

/// The public IP seen from behind the proxy, asked at the same address as the normal IP check.
pub fn public_ip_via(proxy: SocketAddr, url: &str) -> Result<String> {
    let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return Err(err(format!("can't use {url}"))),
    };
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().map_err(|_| err(format!("can't use {url}")))?),
        None => (authority, if secure { 443 } else { 80 }),
    };
    let tcp = connect_via(proxy, host, port)?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\nAccept: application/json, text/plain\r\nUser-Agent: silence/0.1\r\n\r\n");
    let mut text = Vec::new();
    let exchange = |io: &mut dyn ReadWrite, text: &mut Vec<u8>| -> std::io::Result<()> {
        io.write_all(request.as_bytes())?;
        io.flush()?;
        match io.take(64 * 1024).read_to_end(text) {
            // Many servers close without a TLS goodbye; what came is checked below.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
            r => r.map(|_| ()),
        }
    };
    if secure {
        exchange(&mut crate::mail::tls_wrap(tcp, host)?, &mut text)
    } else {
        exchange(&mut { tcp }, &mut text)
    }
    .map_err(|e| err(format!("IP check: {e}")))?;
    let text = String::from_utf8_lossy(&text);
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| err("IP check: no answer"))?;
    if head.split_whitespace().nth(1) != Some("200") {
        return Err(err(format!("IP check: {}", head.lines().next().unwrap_or_default())));
    }
    // An answer in chunks has sizes around the JSON.
    let json = body.find('{').zip(body.rfind('}')).and_then(|(a, b)| body.get(a..=b));
    parse_ip_answer(json.unwrap_or(body))
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_round_trip() {
        let q = dns_question(0x1234, "us-lax-wg-socks5-002.relays.mullvad.net");
        let mut r = q.clone();
        r[2] = 0x81;
        r[7] = 2;
        // A CNAME first, then the address, both pointing back at the question's name.
        r.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]);
        r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 124, 2, 108]);
        assert_eq!(dns_answer(&q, &r), Some(Ipv4Addr::new(10, 124, 2, 108)));
        assert_eq!(dns_answer(&q, &r[..r.len() - 2]), None);
        let mut refused = r.clone();
        refused[3] = 5;
        assert_eq!(dns_answer(&q, &refused), None);
        assert_eq!(dns_answer(&q, &[]), None);
    }

    #[test]
    fn only_addresses_inside_the_vpn() {
        assert!(inside_vpn(&"10.124.2.108".parse().unwrap()));
        assert!(!inside_vpn(&"203.0.113.9".parse().unwrap()));
        assert!(!inside_vpn(&"127.0.0.1".parse().unwrap()));
        assert!(resolve("no-port").is_err());
    }

    #[test]
    fn asks_for_the_ip_through_the_proxy() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).unwrap();
            s.write_all(&[5, 0]).unwrap();
            let mut h = [0u8; 5];
            s.read_exact(&mut h).unwrap();
            // The name goes to the proxy, it isn't looked up here.
            assert_eq!(h[3], 3);
            let mut name = vec![0u8; h[4] as usize + 2];
            s.read_exact(&mut name).unwrap();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut req = [0u8; 512];
            let n = s.read(&mut req).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n14\r\n{\"ip\":\"198.51.100.4\"}\r\n0\r\n\r\n").unwrap();
            (String::from_utf8(name[..name.len() - 2].to_vec()).unwrap(), String::from_utf8_lossy(&req[..n]).into_owned())
        });
        assert_eq!(public_ip_via(addr, "http://ip.example?format=json").unwrap(), "198.51.100.4");
        let (name, req) = t.join().unwrap();
        assert_eq!(name, "ip.example");
        assert!(req.starts_with("GET /?format=json HTTP/1.0\r\nHost: ip.example\r\n"));
        // Nothing listens there any more.
        assert!(public_ip_via(addr, "http://ip.example/").is_err());
    }
}
