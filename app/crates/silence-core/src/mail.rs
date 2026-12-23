//! Your mailbox and your mail app.
//!
//! - Reading: Silence connects to your mailbox with IMAP — the standard every mail service
//!   speaks (Gmail, Outlook, Yahoo, iCloud, Fastmail, Proton through its Bridge, your own
//!   server) — read-only (EXAMINE, BODY.PEEK: nothing is marked read, moved or deleted), and
//!   reads only message headers. It works out which alias each message was sent to, who really
//!   sent it, and spots security emails (breach notices, password resets, new sign-ins).
//!   Mail from senders that aren't the alias's site is the clearest sign an alias was sold or
//!   leaked. Results stay in a file on this computer.
//! - Your mail app: whichever you use (Thunderbird, Evolution, Geary, KMail, Apple Mail,
//!   Mailspring, Betterbird, or Gmail / Proton / Outlook / Fastmail / Yahoo / iCloud / Tuta on
//!   the web), Silence opens it for an alias — straight to a search for it where the app allows.

use crate::config::Config;
use crate::fsutil::{format_date, now_unix, write_private_atomic};
use crate::index::Identity;
use crate::{Error, Result};
use base64::Engine;
use regex::Regex;
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

// ---------------------------------------------------------------- settings

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MailConfig {
    /// Preset name ("gmail", "outlook", "proton-bridge"...) or "custom".
    pub provider: String,
    pub host: String,
    pub port: u16,
    /// "tls" (port 993), "starttls" (143), or "none" (only for this computer, e.g. Proton Bridge).
    pub security: String,
    pub username: String,
    pub folders: Vec<String>,
    /// How far back to look, in days.
    pub days: u32,
    pub max_messages: usize,
    /// Check by itself every N minutes while Silence is open (0 = only when asked).
    pub check_minutes: u32,
    /// The mail app Silence opens (see `APPS`).
    pub app: String,
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            provider: String::new(),
            host: String::new(),
            port: 993,
            security: "tls".into(),
            username: String::new(),
            folders: vec!["INBOX".into()],
            days: 60,
            max_messages: 400,
            check_minutes: 60,
            app: "system".into(),
        }
    }
}

impl MailConfig {
    pub fn is_set_up(&self) -> bool {
        !self.host.is_empty() && !self.username.is_empty()
    }
}

/// Keyring account holding the mailbox (app) password.
pub const KEYRING_ACCOUNT: &str = "mail";

pub struct Preset {
    pub key: &'static str,
    pub name: &'static str,
    pub host: &'static str,
    pub port: u16,
    pub security: &'static str,
    /// What the person needs to know to connect.
    pub note: &'static str,
    /// The web app to pair with it.
    pub webmail: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset { key: "gmail", name: "Gmail", host: "imap.gmail.com", port: 993, security: "tls", note: "Use an app password (Google Account > Security > 2-Step Verification > App passwords).", webmail: "gmail-web" },
    Preset { key: "outlook", name: "Outlook / Hotmail", host: "outlook.office365.com", port: 993, security: "tls", note: "Microsoft is moving personal accounts to sign-in without passwords for IMAP; if the password is refused, use your mail app button instead.", webmail: "outlook-web" },
    Preset { key: "proton-bridge", name: "Proton Mail (Bridge)", host: "127.0.0.1", port: 1143, security: "starttls", note: "Install and sign in to Proton Mail Bridge, then use the username and the Bridge password it shows (not your Proton password).", webmail: "proton-web" },
    Preset { key: "fastmail", name: "Fastmail", host: "imap.fastmail.com", port: 993, security: "tls", note: "Use an app password (Settings > Privacy & Security > App passwords).", webmail: "fastmail-web" },
    Preset { key: "icloud", name: "iCloud Mail", host: "imap.mail.me.com", port: 993, security: "tls", note: "Use an app-specific password from account.apple.com.", webmail: "icloud-web" },
    Preset { key: "yahoo", name: "Yahoo Mail", host: "imap.mail.yahoo.com", port: 993, security: "tls", note: "Use an app password (Account security > Generate app password).", webmail: "yahoo-web" },
    Preset { key: "tuta", name: "Tuta", host: "", port: 993, security: "tls", note: "Tuta doesn't offer IMAP; pick it as your mail app to open it from Silence.", webmail: "tuta-web" },
    Preset { key: "custom", name: "Other (IMAP server)", host: "", port: 993, security: "tls", note: "Your provider's IMAP server, port and username.", webmail: "system" },
];

pub fn preset(key: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.key == key)
}

// ---------------------------------------------------------------- mail apps

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppKind {
    /// The computer's default mail program (mailto:).
    System,
    Desktop { binaries: &'static [&'static str], flatpak: Option<&'static str>, mac_app: Option<&'static str> },
    /// A web app; `search` has `{q}` for the alias, when the app supports it in its address.
    Web { inbox: &'static str, search: Option<&'static str> },
}

pub struct MailApp {
    pub key: &'static str,
    pub name: &'static str,
    pub kind: AppKind,
}

pub const APPS: &[MailApp] = &[
    MailApp { key: "system", name: "My default mail app", kind: AppKind::System },
    MailApp { key: "thunderbird", name: "Thunderbird", kind: AppKind::Desktop { binaries: &["thunderbird"], flatpak: Some("org.mozilla.Thunderbird"), mac_app: Some("Thunderbird") } },
    MailApp { key: "betterbird", name: "Betterbird", kind: AppKind::Desktop { binaries: &["betterbird"], flatpak: Some("eu.betterbird.Betterbird"), mac_app: Some("Betterbird") } },
    MailApp { key: "evolution", name: "Evolution", kind: AppKind::Desktop { binaries: &["evolution"], flatpak: Some("org.gnome.Evolution"), mac_app: None } },
    MailApp { key: "geary", name: "Geary", kind: AppKind::Desktop { binaries: &["geary"], flatpak: Some("org.gnome.Geary"), mac_app: None } },
    MailApp { key: "kmail", name: "KMail", kind: AppKind::Desktop { binaries: &["kmail"], flatpak: Some("org.kde.kmail2"), mac_app: None } },
    MailApp { key: "mailspring", name: "Mailspring", kind: AppKind::Desktop { binaries: &["mailspring"], flatpak: Some("com.getmailspring.Mailspring"), mac_app: Some("Mailspring") } },
    MailApp { key: "apple-mail", name: "Apple Mail", kind: AppKind::Desktop { binaries: &[], flatpak: None, mac_app: Some("Mail") } },
    MailApp { key: "gmail-web", name: "Gmail (web)", kind: AppKind::Web { inbox: "https://mail.google.com/mail/u/0/#inbox", search: Some("https://mail.google.com/mail/u/0/#search/to%3A{q}") } },
    MailApp { key: "proton-web", name: "Proton Mail (web)", kind: AppKind::Web { inbox: "https://mail.proton.me/u/0/inbox", search: Some("https://mail.proton.me/u/0/all-mail#keyword={q}") } },
    MailApp { key: "outlook-web", name: "Outlook.com (web)", kind: AppKind::Web { inbox: "https://outlook.live.com/mail/0/", search: None } },
    MailApp { key: "fastmail-web", name: "Fastmail (web)", kind: AppKind::Web { inbox: "https://app.fastmail.com/mail/Inbox/", search: Some("https://app.fastmail.com/mail/search:to%3A{q}/") } },
    MailApp { key: "yahoo-web", name: "Yahoo Mail (web)", kind: AppKind::Web { inbox: "https://mail.yahoo.com/", search: None } },
    MailApp { key: "icloud-web", name: "iCloud Mail (web)", kind: AppKind::Web { inbox: "https://www.icloud.com/mail/", search: None } },
    MailApp { key: "tuta-web", name: "Tuta (web)", kind: AppKind::Web { inbox: "https://app.tuta.com/mail", search: None } },
];

pub fn app(key: &str) -> &'static MailApp {
    APPS.iter().find(|a| a.key == key).unwrap_or(&APPS[0])
}

/// Mail apps that are installed here (desktop) or always available (web, default).
pub fn available_apps() -> Vec<&'static MailApp> {
    APPS.iter()
        .filter(|a| match a.kind {
            AppKind::System | AppKind::Web { .. } => true,
            AppKind::Desktop { binaries, flatpak, mac_app } => {
                binaries.iter().any(|b| crate::proc::which(b).is_some())
                    || flatpak.is_some_and(crate::tools::flatpak_installed)
                    || (cfg!(target_os = "macos") && mac_app.is_some_and(|m| Path::new(&format!("/Applications/{m}.app")).exists() || m == "Mail"))
            }
        })
        .collect()
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// What opening the mail app for this alias will do (a program and its arguments, or a web
/// address), so it can be shown and tested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenPlan {
    Url(String),
    Program { program: String, args: Vec<String> },
}

pub fn open_plan(app_key: &str, alias: Option<&str>) -> OpenPlan {
    let a = app(app_key);
    match a.kind {
        AppKind::System => OpenPlan::Url("mailto:".into()),
        AppKind::Web { inbox, search } => match (search, alias) {
            (Some(s), Some(q)) => OpenPlan::Url(s.replace("{q}", &url_escape(q))),
            _ => OpenPlan::Url(inbox.into()),
        },
        AppKind::Desktop { binaries, flatpak, mac_app } => {
            if let Some(b) = binaries.iter().find_map(|b| crate::proc::which(b)) {
                return OpenPlan::Program { program: b.to_string_lossy().into_owned(), args: vec![] };
            }
            if let Some(id) = flatpak.filter(|id| crate::tools::flatpak_installed(id)) {
                return OpenPlan::Program { program: "flatpak".into(), args: vec!["run".into(), id.into()] };
            }
            if let Some(m) = mac_app {
                return OpenPlan::Program { program: "open".into(), args: vec!["-a".into(), m.into()] };
            }
            OpenPlan::Url("mailto:".into())
        }
    }
}

/// Opens a web address with the computer's default handler.
pub fn open_url(url: &str) -> Result<()> {
    let mut c = if cfg!(windows) {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    crate::proc::spawn_detached(&mut c).map_err(|e| Error::Other(format!("couldn't open {url}: {e}")))
}

/// Opens the person's mail app, at this alias's mail where the app allows it.
pub fn open_app(app_key: &str, alias: Option<&str>) -> Result<String> {
    let a = app(app_key);
    match open_plan(app_key, alias) {
        OpenPlan::Url(u) => {
            open_url(&u)?;
            let searched = matches!(a.kind, AppKind::Web { search: Some(_), .. }) && alias.is_some();
            Ok(if searched {
                format!("Opened {} at the mail sent to {}.", a.name, alias.unwrap_or_default())
            } else if let Some(q) = alias {
                format!("Opened {}. Search it for to:{q} to see this alias's mail.", a.name)
            } else {
                format!("Opened {}.", a.name)
            })
        }
        OpenPlan::Program { program, args } => {
            crate::proc::spawn_detached(std::process::Command::new(&program).args(&args))
                .map_err(|e| Error::Other(format!("couldn't start {}: {e}", a.name)))?;
            Ok(match alias {
                Some(q) => format!("Opened {}. Search it for to:{q} to see this alias's mail.", a.name),
                None => format!("Opened {}.", a.name),
            })
        }
    }
}

// ---------------------------------------------------------------- a small read-only IMAP client

pub(crate) enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Proton Bridge (and similar helpers on this computer) use their own certificate; it is
/// accepted only for connections to this computer.
#[derive(Debug)]
struct LoopbackOnly(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for LoopbackOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub(crate) fn tls_wrap(tcp: TcpStream, host: &str) -> Result<Stream> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Other(format!("TLS: {e}")))?;
    let cfg = if is_loopback(host) {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(LoopbackOnly(provider))).with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let name = ServerName::try_from(host.to_string()).map_err(|_| Error::Other(format!("{host:?} isn't a server name")))?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| Error::Other(format!("TLS: {e}")))?;
    Ok(Stream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

/// One untagged answer: its text and any literal data in it (e.g. a message header).
#[derive(Debug, Default)]
pub struct Untagged {
    pub line: String,
    pub literals: Vec<Vec<u8>>,
}

pub struct Imap {
    io: BufReader<Stream>,
    tag: u32,
}

fn mail_err(msg: impl Into<String>) -> Error {
    Error::Other(format!("mail: {}", msg.into()))
}

impl Imap {
    /// Connects (TLS, STARTTLS, or plain only to this computer) and reads the greeting.
    pub fn connect(host: &str, port: u16, security: &str) -> Result<Self> {
        if security == "none" && !is_loopback(host) {
            return Err(mail_err("an unencrypted connection is only allowed to this computer"));
        }
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| mail_err(format!("can't find {host}: {e}")))?
            .next()
            .ok_or_else(|| mail_err(format!("can't find {host}")))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(20)).map_err(|e| mail_err(format!("can't reach {host}:{port}: {e}")))?;
        tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(30)))?;
        let stream = if security == "tls" { tls_wrap(tcp, host)? } else { Stream::Plain(tcp) };
        let mut me = Self { io: BufReader::new(stream), tag: 0 };
        let greeting = me.read_line()?;
        if !greeting.starts_with("* OK") && !greeting.starts_with("* PREAUTH") {
            return Err(mail_err(format!("unexpected greeting: {}", greeting.trim())));
        }
        if security == "starttls" {
            me.command("STARTTLS")?;
            let Stream::Plain(tcp) = me.io.into_inner() else { return Err(mail_err("STARTTLS on an encrypted connection")) };
            me = Self { io: BufReader::new(tls_wrap(tcp, host)?), tag: me.tag };
        }
        Ok(me)
    }

    fn read_line(&mut self) -> Result<String> {
        let mut buf = Vec::new();
        let n = self.io.read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Err(mail_err("the server closed the connection"));
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn write(&mut self, s: &str) -> Result<()> {
        let w = self.io.get_mut();
        w.write_all(s.as_bytes())?;
        w.flush()?;
        Ok(())
    }

    /// Sends a command; returns the untagged answers, or the server's reason when it says NO/BAD.
    pub fn command(&mut self, cmd: &str) -> Result<Vec<Untagged>> {
        self.tag += 1;
        let tag = format!("s{}", self.tag);
        self.write(&format!("{tag} {cmd}\r\n"))?;
        let mut out = Vec::new();
        let mut cur: Option<Untagged> = None;
        loop {
            let line = self.read_line()?;
            if let Some(u) = cur.as_mut() {
                // Continuing a response after a literal.
                u.line.push_str(&line);
            } else if line.starts_with(&format!("{tag} ")) {
                let rest = line[tag.len() + 1..].trim();
                if rest.starts_with("OK") {
                    return Ok(out);
                }
                return Err(mail_err(rest.trim_start_matches("NO").trim_start_matches("BAD").trim().to_string()));
            } else {
                cur = Some(Untagged { line: line.clone(), literals: vec![] });
            }
            // A literal: {n} at the end of the line, then n bytes.
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let literal_len = trimmed
                .strip_suffix('}')
                .and_then(|t| t.rfind('{').map(|i| &t[i + 1..]))
                .and_then(|n| n.parse::<usize>().ok());
            match literal_len {
                Some(n) if n <= 4 * 1024 * 1024 => {
                    let mut data = vec![0u8; n];
                    self.io.read_exact(&mut data)?;
                    if let Some(u) = cur.as_mut() {
                        u.literals.push(data);
                    }
                }
                Some(_) => return Err(mail_err("a message header was unexpectedly large")),
                None => {
                    if let Some(u) = cur.take() {
                        out.push(u);
                    }
                }
            }
        }
    }

    pub fn login(&mut self, user: &str, password: &SecretString) -> Result<()> {
        let quote = |s: &str| -> Result<String> {
            if s.contains(['\r', '\n']) {
                return Err(mail_err("usernames and passwords can't contain line breaks"));
            }
            Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        };
        let cmd = zeroize::Zeroizing::new(format!("LOGIN {} {}", quote(user)?, quote(password.expose_secret())?));
        self.command(&cmd).map(|_| ()).map_err(|e| mail_err(format!("sign-in refused: {}", e.to_string().trim_start_matches("mail: "))))
    }

    /// Opens a folder read-only.
    pub fn examine(&mut self, folder: &str) -> Result<()> {
        self.command(&format!("EXAMINE \"{}\"", folder.replace('"', ""))).map(|_| ())
    }

    pub fn search_since(&mut self, since: &str) -> Result<Vec<u32>> {
        let r = self.command(&format!("SEARCH SINCE {since}"))?;
        Ok(r.iter()
            .filter(|u| u.line.starts_with("* SEARCH"))
            .flat_map(|u| u.line["* SEARCH".len()..].split_whitespace().filter_map(|n| n.parse().ok()).collect::<Vec<u32>>())
            .collect())
    }

    /// The full header of each message (read-only: BODY.PEEK).
    pub fn headers(&mut self, ids: &[u32]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for chunk in ids.chunks(100) {
            let set: Vec<String> = chunk.iter().map(u32::to_string).collect();
            for u in self.command(&format!("FETCH {} (BODY.PEEK[HEADER])", set.join(",")))? {
                if let Some(l) = u.literals.first() {
                    out.push(String::from_utf8_lossy(l).into_owned());
                }
            }
        }
        Ok(out)
    }

    pub fn logout(mut self) {
        let _ = self.command("LOGOUT");
    }
}

/// `01-Nov-2026` for IMAP's SEARCH SINCE.
pub fn imap_date(unix: u64) -> String {
    let d = format_date(unix);
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let m: usize = d[5..7].parse().unwrap_or(1);
    format!("{}-{}-{}", &d[8..10], months[m - 1], &d[..4])
}

// ---------------------------------------------------------------- reading headers

/// A parsed header: field names lower-cased, folded lines joined, encoded words decoded.
#[derive(Clone, Debug, Default)]
pub struct Header {
    pub raw: String,
    pub fields: Vec<(String, String)>,
}

impl Header {
    pub fn parse(raw: &str) -> Self {
        let mut fields: Vec<(String, String)> = Vec::new();
        for line in raw.lines() {
            if line.is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                if let Some(last) = fields.last_mut() {
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                }
            } else if let Some((k, v)) = line.split_once(':') {
                fields.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        for f in &mut fields {
            f.1 = decode_words(&f.1);
        }
        Self { raw: raw.to_string(), fields }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// Decodes RFC 2047 encoded words (=?UTF-8?B?...?= / =?ISO-8859-1?Q?...?=).
pub fn decode_words(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"=\?([^?]+)\?([bBqQ])\?([^?]*)\?=").unwrap());
    let decoded = re.replace_all(s, |c: &regex::Captures| {
        let charset = c[1].to_ascii_lowercase();
        let bytes: Vec<u8> = if c[2].eq_ignore_ascii_case("b") {
            base64::engine::general_purpose::STANDARD.decode(c[3].trim()).unwrap_or_default()
        } else {
            let mut out = Vec::new();
            let b = c[3].as_bytes();
            let mut i = 0;
            while i < b.len() {
                match b[i] {
                    b'_' => out.push(b' '),
                    b'=' if i + 2 < b.len() => {
                        let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                        match h {
                            Some(v) => {
                                out.push(v);
                                i += 2;
                            }
                            None => out.push(b'='),
                        }
                    }
                    x => out.push(x),
                }
                i += 1;
            }
            out
        };
        if charset.contains("utf-8") || charset.contains("utf8") {
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            bytes.iter().map(|&b| b as char).collect()
        }
    });
    // Spaces between two encoded words aren't part of the text.
    decoded.into_owned()
}

/// The address inside `Name <a@b.c>`, lower-cased.
pub fn address_of(v: &str) -> Option<String> {
    let s = match (v.rfind('<'), v.rfind('>')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v.split_whitespace().find(|w| w.contains('@')).unwrap_or(""),
    };
    let s = s.trim().trim_matches(['"', '\'', ',', ';']).to_ascii_lowercase();
    (s.contains('@')).then_some(s)
}

pub fn domain_of(address: &str) -> Option<String> {
    address.rsplit_once('@').map(|(_, d)| d.trim_end_matches('>').to_string()).filter(|d| d.contains('.'))
}

/// Domains alias services send forwarded mail from (the real sender is elsewhere in the header).
const FORWARDER_DOMAINS: &[&str] = &[
    "anonaddy.me", "anonaddy.com", "addy.io", "addymail.com", "simplelogin.co", "simplelogin.com", "simplelogin.fr", "slmails.com",
    "slmail.me", "aleeas.com", "8alias.com", "8shield.net", "dralias.com", "silomails.com", "passmail.net", "passmail.com",
];

fn is_forwarder(domain: &str) -> bool {
    FORWARDER_DOMAINS.iter().any(|f| domain == *f || domain.ends_with(&format!(".{f}")))
}

/// Who really sent a message: the alias services' original-sender headers, the sender hidden in
/// a forwarded From (`name+sender=shop.com@anonaddy.me`, `"x at shop.com" <ra@simplelogin.co>`),
/// or the From address.
pub fn real_sender(h: &Header) -> Option<String> {
    for f in ["x-anonaddy-original-sender", "x-simplelogin-original-from", "x-original-from", "x-original-sender"] {
        if let Some(a) = h.get(f).and_then(address_of) {
            return Some(a);
        }
    }
    let from = h.get("from")?;
    let addr = address_of(from)?;
    let dom = domain_of(&addr)?;
    if !is_forwarder(&dom) {
        return Some(addr);
    }
    let local = addr.split('@').next().unwrap_or("");
    if let Some((_, enc)) = local.split_once('+') {
        if let Some((user, d)) = enc.rsplit_once('=') {
            return Some(format!("{user}@{d}"));
        }
    }
    static AT: OnceLock<Regex> = OnceLock::new();
    let re = AT.get_or_init(|| Regex::new(r"(?i)([a-z0-9._%+-]+)\s*(?:@| at )\s*([a-z0-9-]+(?:\.[a-z0-9-]+)+)").unwrap());
    let display = from.split('<').next().unwrap_or("");
    re.captures(display).map(|c| format!("{}@{}", c[1].to_lowercase(), c[2].to_lowercase())).or(Some(addr))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeKind {
    /// The site says it was breached / had a security incident.
    Breach,
    /// A password reset or change.
    PasswordReset,
    /// A new or unusual sign-in.
    SignIn,
    /// Verify-your-email / one-time code.
    Verification,
}

impl NoticeKind {
    pub fn label(self) -> &'static str {
        match self {
            NoticeKind::Breach => "breach notice",
            NoticeKind::PasswordReset => "password reset",
            NoticeKind::SignIn => "new sign-in",
            NoticeKind::Verification => "verification",
        }
    }
}

pub fn classify_subject(subject: &str) -> Option<NoticeKind> {
    static RES: OnceLock<Vec<(NoticeKind, Regex)>> = OnceLock::new();
    let res = RES.get_or_init(|| {
        [
            (NoticeKind::Breach, r"(?i)data (breach|incident|security incident)|security (incident|breach)|unauthori[sz]ed access|(account|data|information) (may have been |was |were )?(compromised|exposed|accessed)|cyber ?attack|notice of (data|security)"),
            (NoticeKind::PasswordReset, r"(?i)reset (your )?password|password reset|password (was |has been )?(changed|updated)|change (of|to) your password"),
            (NoticeKind::SignIn, r"(?i)new (sign|log)[- ]?in|unusual (sign|log)[- ]?in|suspicious (activity|sign|log)|new device|sign[- ]?in attempt|login attempt"),
            (NoticeKind::Verification, r"(?i)verify your (email|e-mail|account|address)|confirm your (email|e-mail|account|address)|verification code|activate your account|one[- ]time (code|password)|your code is"),
        ]
        .into_iter()
        .map(|(k, r)| (k, Regex::new(r).unwrap()))
        .collect()
    });
    res.iter().find(|(_, r)| r.is_match(subject)).map(|(k, _)| *k)
}

// ---------------------------------------------------------------- per-alias report

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MailNote {
    pub date: String,
    pub from: String,
    pub subject: String,
    #[serde(default)]
    pub kind: Option<NoticeKind>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AliasMail {
    pub domain: String,
    pub alias: String,
    pub total: u32,
    pub from_site: u32,
    /// Senders that aren't the site (sender domain > messages): a sign the alias leaked or was sold.
    pub other_senders: Vec<(String, u32)>,
    pub notices: Vec<MailNote>,
    pub recent: Vec<MailNote>,
}

impl AliasMail {
    pub fn from_others(&self) -> u32 {
        self.other_senders.iter().map(|(_, n)| n).sum()
    }
    /// Two or more messages from other senders: very likely leaked or sold.
    pub fn looks_sold(&self) -> bool {
        self.from_others() >= 2
    }
    pub fn has_breach_notice(&self) -> bool {
        self.notices.iter().any(|n| n.kind == Some(NoticeKind::Breach))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MailReport {
    pub checked_at: u64,
    pub mailbox: String,
    pub days: u32,
    pub scanned: u32,
    /// Messages that weren't sent to any alias (your normal mail; nothing is kept about them).
    pub other_mail: u32,
    pub aliases: Vec<AliasMail>,
}

impl MailReport {
    pub fn alias(&self, domain: &str) -> Option<&AliasMail> {
        self.aliases.iter().find(|a| a.domain == domain)
    }
    pub fn load(path: &Path) -> Option<Self> {
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let t = serde_json::to_string_pretty(self).map_err(|e| Error::Other(e.to_string()))?;
        write_private_atomic(path, t.as_bytes())
    }
}

fn site_related(sender_domain: &str, site: &str) -> bool {
    crate::breach::domain_matches(site, sender_domain)
}

/// Sorts headers by alias, on this computer. Only mail sent to an alias is looked at further.
pub fn analyse(headers: &[String], identities: &[Identity]) -> (Vec<AliasMail>, u32) {
    let mut per: Vec<AliasMail> = identities
        .iter()
        .map(|i| AliasMail { domain: i.domain.clone(), alias: i.alias_email.to_ascii_lowercase(), ..Default::default() })
        .collect();
    let mut other = 0;
    for raw in headers {
        let lower = raw.to_ascii_lowercase();
        // Which alias: its address appears in the header (To, Delivered-To, the services' own fields...).
        let Some(idx) = per.iter().position(|a| !a.alias.is_empty() && lower.contains(&a.alias)) else {
            other += 1;
            continue;
        };
        let h = Header::parse(raw);
        let subject = h.get("subject").unwrap_or("").to_string();
        let sender = real_sender(&h).unwrap_or_default();
        let sdomain = domain_of(&sender).unwrap_or_default();
        let a = &mut per[idx];
        a.total += 1;
        // From the site itself: the sender's domain, or the site's domain anywhere in the header
        // (many sites send through mailing services).
        let site = a.domain.clone();
        let header_mentions_site = lower.replace(&a.alias, "").contains(&site);
        if site_related(&sdomain, &site) || header_mentions_site || sdomain.is_empty() {
            a.from_site += 1;
        } else {
            match a.other_senders.iter_mut().find(|(d, _)| *d == sdomain) {
                Some(e) => e.1 += 1,
                None => a.other_senders.push((sdomain.clone(), 1)),
            }
        }
        let note = MailNote {
            date: h.get("date").unwrap_or("").chars().take(31).collect(),
            from: sender,
            subject: subject.chars().take(140).collect(),
            kind: classify_subject(&subject),
        };
        if note.kind.is_some() && a.notices.len() < 20 {
            a.notices.push(note.clone());
        }
        a.recent.push(note);
    }
    for a in &mut per {
        a.other_senders.sort_by(|x, y| y.1.cmp(&x.1));
        // Newest last on the server; keep the last five.
        let n = a.recent.len();
        if n > 5 {
            a.recent.drain(..n - 5);
        }
        a.recent.reverse();
    }
    (per, other)
}

/// Connects, reads recent headers read-only, and builds the report.
pub fn check(cfg: &MailConfig, password: &SecretString, identities: &[Identity], progress: &mut dyn FnMut(String)) -> Result<MailReport> {
    if !cfg.is_set_up() {
        return Err(mail_err("no mailbox set up yet"));
    }
    progress(format!("Connecting to {}…", cfg.host));
    let mut imap = Imap::connect(&cfg.host, cfg.port, &cfg.security)?;
    imap.login(&cfg.username, password)?;
    let since = imap_date(now_unix().saturating_sub(u64::from(cfg.days.max(1)) * 86_400));
    let mut headers = Vec::new();
    for folder in &cfg.folders {
        progress(format!("Reading {folder} (headers only)…"));
        if let Err(e) = imap.examine(folder) {
            progress(format!("Skipped {folder}: {e}"));
            continue;
        }
        let mut ids = imap.search_since(&since)?;
        if ids.len() > cfg.max_messages {
            ids.drain(..ids.len() - cfg.max_messages);
        }
        headers.extend(imap.headers(&ids)?);
    }
    imap.logout();
    progress("Sorting mail by alias…".into());
    let (aliases, other_mail) = analyse(&headers, identities);
    Ok(MailReport {
        checked_at: now_unix(),
        mailbox: format!("{}@{}", cfg.username, cfg.host),
        days: cfg.days,
        scanned: headers.len() as u32,
        other_mail,
        aliases,
    })
}

/// Just signs in, to test the settings.
pub fn test_connection(cfg: &MailConfig, password: &SecretString) -> Result<String> {
    let mut imap = Imap::connect(&cfg.host, cfg.port, &cfg.security)?;
    imap.login(&cfg.username, password)?;
    imap.examine(cfg.folders.first().map(String::as_str).unwrap_or("INBOX"))?;
    imap.logout();
    Ok(format!("Signed in to {} as {}.", cfg.host, cfg.username))
}

/// The mailbox password: `SILENCE_TOKEN_MAIL` (scripts, tests) or the keyring.
pub fn password() -> Result<Option<SecretString>> {
    if let Ok(t) = std::env::var("SILENCE_TOKEN_MAIL") {
        if !t.is_empty() {
            return Ok(Some(SecretString::from(t)));
        }
    }
    crate::secrets::get_token(KEYRING_ACCOUNT)
}

/// Fills host, port and security from a preset, keeping the username.
pub fn apply_preset(cfg: &mut MailConfig, key: &str) {
    if let Some(p) = preset(key) {
        cfg.provider = p.key.into();
        if !p.host.is_empty() || key == "custom" {
            cfg.host = p.host.into();
        }
        cfg.port = p.port;
        cfg.security = p.security.into();
        if cfg.app == "system" || cfg.app.is_empty() {
            cfg.app = p.webmail.into();
        }
    }
}

/// Saves the [mail] section into the config file (keeping the rest of the file).
pub fn save_settings(config_file: &Path, m: &MailConfig) -> Result<()> {
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    for (k, v) in [
        ("provider", q(&m.provider)),
        ("host", q(&m.host)),
        ("port", m.port.to_string()),
        ("security", q(&m.security)),
        ("username", q(&m.username)),
        ("app", q(&m.app)),
    ] {
        crate::config::set_section_value(config_file, "mail", k, &v)?;
    }
    Ok(())
}

pub fn summary_for(cfg: &Config) -> String {
    let m = &cfg.mail;
    if m.is_set_up() {
        format!("{} at {}", m.username, m.host)
    } else {
        "not connected".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn ident(domain: &str, alias: &str) -> Identity {
        Identity {
            id: "x".into(),
            domain: domain.into(),
            alias_email: alias.into(),
            alias_id: "1".into(),
            alias_provider: "addy".into(),
            alias_active: true,
            vault: "local".into(),
            vault_item_id: "v".into(),
            browser: None,
            browser_family: None,
            browser_profile: None,
            use_vpn: false,
            needs_phone: false,
            phone_label: None,
            route: Default::default(),
            created_at: 0,
            last_opened: None,
            stats: None,
            stats_at: None,
        }
    }

    const FROM_SITE: &str = "Return-Path: <bounce@mail.shop.com>\r\nFrom: Shop <hello@shop.com>\r\nTo: quiet.lantern42@anonaddy.me\r\nSubject: =?UTF-8?B?WW91ciBvcmRlciDinJQ=?=\r\nDate: Mon, 30 Nov 2026 10:00:00 +0000\r\n\r\n";
    const FROM_BROKER: &str = "From: \"deals at spammy-broker.biz\" <quiet.lantern42+deals=spammy-broker.biz@anonaddy.me>\r\nX-AnonAddy-Original-Sender: deals@spammy-broker.biz\r\nTo: quiet.lantern42@anonaddy.me\r\nSubject: You won!\r\n\r\n";
    const BREACH: &str = "From: Security <security@shop.com>\r\nTo: quiet.lantern42@anonaddy.me\r\nSubject: Notice of data security incident\r\n\r\n";
    const RESET: &str = "From: \"no-reply at forum.example.org\" <ra+abc@simplelogin.co>\r\nDelivered-To: me@real.example\r\nX-SimpleLogin-Envelope-To: x7k2mq9a@simplelogin.com\r\nSubject: Reset your password\r\n\r\n";
    const PERSONAL: &str = "From: Mum <mum@family.example>\r\nTo: me@real.example\r\nSubject: dinner\r\n\r\n";

    #[test]
    fn sorts_mail_by_alias_and_spots_leaks() {
        let ids = vec![ident("shop.com", "Quiet.Lantern42@anonaddy.me"), ident("forum.example.org", "x7k2mq9a@simplelogin.com")];
        let headers: Vec<String> = [FROM_SITE, FROM_BROKER, FROM_BROKER, BREACH, RESET, PERSONAL].iter().map(|s| s.to_string()).collect();
        let (a, other) = analyse(&headers, &ids);
        assert_eq!(other, 1, "personal mail isn't attributed to any alias");
        let shop = &a[0];
        assert_eq!(shop.total, 4);
        assert_eq!(shop.from_site, 2);
        assert_eq!(shop.other_senders, vec![("spammy-broker.biz".to_string(), 2)]);
        assert!(shop.looks_sold());
        assert!(shop.has_breach_notice());
        assert!(shop.recent.iter().any(|n| n.subject == "Your order ✔"));
        let forum = &a[1];
        assert_eq!(forum.total, 1);
        assert_eq!(forum.from_site, 1, "SimpleLogin's reverse alias is traced back to the site");
        assert_eq!(forum.notices[0].kind, Some(NoticeKind::PasswordReset));
    }

    #[test]
    fn header_helpers() {
        assert_eq!(decode_words("=?iso-8859-1?Q?Caf=E9_ouvert?="), "Café ouvert");
        assert_eq!(address_of("\"A B\" <A@B.Example>").as_deref(), Some("a@b.example"));
        assert_eq!(imap_date(1_796_090_781), "01-Dec-2026");
        assert_eq!(classify_subject("New sign-in to your account"), Some(NoticeKind::SignIn));
        assert_eq!(classify_subject("Verify your email address"), Some(NoticeKind::Verification));
        assert_eq!(classify_subject("Weekly digest"), None);
        let h = Header::parse("Subject: a\r\n  folded\r\nFrom: x@y.z\r\n\r\nbody: no");
        assert_eq!(h.get("subject"), Some("a folded"));
        assert_eq!(h.get("body"), None);
    }

    #[test]
    fn mail_app_plans() {
        assert_eq!(open_plan("gmail-web", Some("a+b@c.d")), OpenPlan::Url("https://mail.google.com/mail/u/0/#search/to%3Aa%2Bb@c.d".into()));
        assert_eq!(open_plan("outlook-web", Some("a@c.d")), OpenPlan::Url("https://outlook.live.com/mail/0/".into()));
        assert_eq!(open_plan("system", None), OpenPlan::Url("mailto:".into()));
        assert_eq!(app("nope").key, "system");
        assert!(available_apps().iter().any(|a| a.key == "proton-web"));
        let mut c = MailConfig::default();
        apply_preset(&mut c, "proton-bridge");
        assert_eq!((c.host.as_str(), c.port, c.security.as_str(), c.app.as_str()), ("127.0.0.1", 1143, "starttls", "proton-web"));
    }

    /// A tiny IMAP server on this computer that answers like a real one, literals included.
    fn fake_server() -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut seen = Vec::new();
            w.write_all(b"* OK IMAP4rev1 ready\r\n").unwrap();
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let (tag, cmd) = line.trim_end().split_once(' ').unwrap();
                seen.push(cmd.to_string());
                let reply = if cmd.starts_with("LOGIN") {
                    if cmd.contains("\"right\\\"pw\"") { format!("{tag} OK logged in\r\n") } else { format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n") }
                } else if cmd.starts_with("EXAMINE") {
                    format!("* 3 EXISTS\r\n* OK [READ-ONLY]\r\n{tag} OK [READ-ONLY] EXAMINE completed\r\n")
                } else if cmd.starts_with("SEARCH") {
                    format!("* SEARCH 1 2 3\r\n{tag} OK SEARCH completed\r\n")
                } else if cmd.starts_with("FETCH") {
                    let mut out = String::new();
                    for (n, hdr) in [FROM_SITE, FROM_BROKER, PERSONAL].iter().enumerate() {
                        out.push_str(&format!("* {} FETCH (BODY[HEADER] {{{}}}\r\n{})\r\n", n + 1, hdr.len(), hdr));
                    }
                    out.push_str(&format!("{tag} OK FETCH completed\r\n"));
                    out
                } else if cmd.starts_with("LOGOUT") {
                    let _ = w.write_all(format!("* BYE\r\n{tag} OK\r\n").as_bytes());
                    break;
                } else {
                    format!("{tag} BAD unknown\r\n")
                };
                w.write_all(reply.as_bytes()).unwrap();
            }
            seen
        });
        (port, h)
    }

    #[test]
    fn reads_headers_read_only_over_imap() {
        let (port, h) = fake_server();
        let cfg = MailConfig { host: "127.0.0.1".into(), port, security: "none".into(), username: "me".into(), ..Default::default() };
        let ids = vec![ident("shop.com", "quiet.lantern42@anonaddy.me")];
        let r = check(&cfg, &SecretString::from("right\"pw".to_string()), &ids, &mut |_| {}).unwrap();
        assert_eq!(r.scanned, 3);
        assert_eq!(r.other_mail, 1);
        assert_eq!(r.aliases[0].total, 2);
        let seen = h.join().unwrap();
        assert!(seen.iter().any(|c| c.starts_with("EXAMINE")), "folders are opened read-only");
        assert!(seen.iter().any(|c| c.contains("BODY.PEEK[HEADER]")), "messages aren't marked read");
        assert!(!seen.iter().any(|c| c.starts_with("SELECT") || c.contains("STORE") || c.contains("EXPUNGE")));

        let (port, h) = fake_server();
        let cfg = MailConfig { port, ..cfg };
        let e = check(&cfg, &SecretString::from("wrong".to_string()), &ids, &mut |_| {}).unwrap_err().to_string();
        assert!(e.contains("sign-in refused") && e.contains("Invalid credentials"), "{e}");
        drop(h);
        assert!(Imap::connect("example.com", 143, "none").is_err(), "no unencrypted connections to other computers");
    }
}
