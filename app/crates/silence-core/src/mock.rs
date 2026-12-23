//! Mock implementations of every trait, so tests never touch real APIs, vaults, VPNs or browsers.
//! Available to other crates with the `testing` feature (the GUI's demo mode uses them too).

use crate::alias::{Alias, AliasProvider, AliasStats};
use crate::browser::{BrowserLauncher, Family};
use crate::index::Identity;
use crate::ipcheck::IpChecker;
use crate::vault::{LoginEntry, VaultBackend, VaultState};
use crate::vpn::{VpnProvider, VpnStatus};
use crate::{Error, Result};
use secrecy::{ExposeSecret, SecretString};
use std::sync::Mutex;

#[derive(Default)]
pub struct MockAlias {
    count: Mutex<u32>,
    fail: Mutex<bool>,
    active: Mutex<Vec<(String, bool)>>,
}

impl MockAlias {
    pub fn created(&self) -> u32 {
        *self.count.lock().unwrap()
    }
    pub fn fail_next(&self) {
        *self.fail.lock().unwrap() = true;
    }
    pub fn active_changes(&self) -> Vec<(String, bool)> {
        self.active.lock().unwrap().clone()
    }
}

impl AliasProvider for MockAlias {
    fn name(&self) -> &str {
        "mock"
    }
    fn create_alias(&self, _site: &str, _note: &str) -> Result<Alias> {
        if std::mem::take(&mut *self.fail.lock().unwrap()) {
            return Err(Error::alias("mock", "service unavailable"));
        }
        let mut c = self.count.lock().unwrap();
        *c += 1;
        Ok(Alias { id: c.to_string(), email: format!("alias{c}@mock.test") })
    }
    fn set_active(&self, alias_id: &str, active: bool) -> Result<()> {
        self.active.lock().unwrap().push((alias_id.into(), active));
        Ok(())
    }
    fn stats(&self, alias_id: &str) -> Result<AliasStats> {
        let n: u64 = alias_id.parse().unwrap_or(1);
        Ok(AliasStats { forwarded: n * 3, blocked: n, replied: 0, active: Some(true) })
    }
}

#[derive(Default)]
pub struct MockVault {
    saved: Mutex<Vec<(String, String, String)>>,
    preloaded: Mutex<Vec<String>>,
    fail_save: Mutex<bool>,
    locked: Mutex<bool>,
}

impl MockVault {
    /// (site, username, password) of every saved login.
    pub fn saved(&self) -> Vec<(String, String, String)> {
        self.saved.lock().unwrap().clone()
    }
    pub fn preload(&self, site: &str) {
        self.preloaded.lock().unwrap().push(site.into());
    }
    pub fn fail_next_save(&self) {
        *self.fail_save.lock().unwrap() = true;
    }
    pub fn set_locked(&self, locked: bool) {
        *self.locked.lock().unwrap() = locked;
    }
}

impl VaultBackend for MockVault {
    fn name(&self) -> &str {
        "mockvault"
    }
    fn ensure_unlocked(&self) -> Result<()> {
        if *self.locked.lock().unwrap() {
            Err(Error::VaultLocked { vault: "mockvault".into() })
        } else {
            Ok(())
        }
    }
    fn save_login(&self, entry: &LoginEntry) -> Result<String> {
        if std::mem::take(&mut *self.fail_save.lock().unwrap()) {
            return Err(Error::vault("mockvault", "disk full"));
        }
        let mut s = self.saved.lock().unwrap();
        s.push((entry.name.clone(), entry.username.clone(), entry.password.expose_secret().to_string()));
        Ok(format!("item-{}", s.len()))
    }
    fn exists_for_site(&self, site: &str) -> Result<bool> {
        Ok(self.preloaded.lock().unwrap().iter().any(|s| s == site) || self.saved.lock().unwrap().iter().any(|s| s.0 == site))
    }
    fn get_password(&self, item_id: &str) -> Result<SecretString> {
        let n: usize = item_id.trim_start_matches("item-").parse().map_err(|_| Error::vault("mockvault", "no such item"))?;
        let s = self.saved.lock().unwrap();
        s.get(n.wrapping_sub(1)).map(|e| SecretString::from(e.2.clone())).ok_or_else(|| Error::vault("mockvault", "no such item"))
    }
    fn state(&self) -> VaultState {
        if *self.locked.lock().unwrap() {
            VaultState::Locked
        } else {
            VaultState::Unlocked
        }
    }
    fn unlock(&self, _master_password: &SecretString) -> Result<()> {
        self.set_locked(false);
        Ok(())
    }
    fn lock(&self) {
        self.set_locked(true);
    }
}

#[derive(Default)]
pub struct MockVpn {
    connected: Mutex<bool>,
    fail: Mutex<bool>,
    server: Mutex<Option<String>>,
    /// A server that no longer exists.
    gone: Mutex<Option<String>>,
    pub disconnects: Mutex<u32>,
    /// Servers with a proxy for single browsers.
    proxies: Mutex<Vec<String>>,
}

impl MockVpn {
    pub fn is_connected(&self) -> bool {
        *self.connected.lock().unwrap()
    }
    pub fn set_connected(&self, c: bool) {
        *self.connected.lock().unwrap() = c;
    }
    pub fn set_server(&self, s: &str) {
        *self.server.lock().unwrap() = Some(s.into());
    }
    pub fn with_proxies(&self, servers: &[&str]) {
        *self.proxies.lock().unwrap() = servers.iter().map(|s| s.to_string()).collect();
    }
    pub fn retire(&self, server: &str) {
        *self.gone.lock().unwrap() = Some(server.into());
    }
    fn go_to(&self, location: &str) -> Result<()> {
        if self.gone.lock().unwrap().as_deref() == Some(location) {
            return Err(Error::vpn("mullvad", "no such server"));
        }
        self.set_server(&if location.contains('-') { location.to_string() } else { format!("{}-wg-001", location.replace(' ', "-")) });
        Ok(())
    }
    pub fn fail_connect(&self) {
        *self.fail.lock().unwrap() = true;
    }
}

impl VpnProvider for MockVpn {
    fn name(&self) -> &str {
        "mullvad"
    }
    fn takes_location(&self) -> bool {
        true
    }
    fn servers(&self, location: &str) -> Vec<String> {
        self.proxies.lock().unwrap().iter().filter(|s| crate::vpn::at_location(Some(s), location) == Some(true)).cloned().collect()
    }
    fn browser_proxy(&self, server: &str) -> Option<String> {
        (!self.proxies.lock().unwrap().is_empty()).then(|| format!("proxy-{server}"))
    }
    fn switch(&self, location: &str) -> Result<bool> {
        self.go_to(location).map(|_| true)
    }
    fn connect(&self, location: Option<&str>) -> Result<()> {
        if *self.fail.lock().unwrap() {
            return Err(Error::vpn("mullvad", "no route to server"));
        }
        if let Some(l) = location {
            self.go_to(l)?;
        }
        self.set_connected(true);
        Ok(())
    }
    fn disconnect(&self) -> Result<()> {
        self.set_connected(false);
        *self.disconnects.lock().unwrap() += 1;
        Ok(())
    }
    fn status(&self) -> Result<VpnStatus> {
        Ok(if self.is_connected() { VpnStatus::Connected { server: Some(self.server.lock().unwrap().clone().unwrap_or_else(|| "se-got-wg-001".into())) } } else { VpnStatus::Disconnected })
    }
    fn required_programs(&self) -> Vec<String> {
        vec![]
    }
}

/// Answers IPs in order (the last one repeats).
pub struct MockIp {
    ips: Mutex<Vec<String>>,
    via: Mutex<String>,
}

impl MockIp {
    pub fn new(ips: &[&str]) -> Self {
        Self { ips: Mutex::new(ips.iter().rev().map(|s| s.to_string()).collect()), via: Mutex::new("8.8.4.4".into()) }
    }
    /// The IP seen through a browser's proxy.
    pub fn set_via(&self, ip: &str) {
        *self.via.lock().unwrap() = ip.into();
    }
}

impl IpChecker for MockIp {
    fn public_ip(&self) -> Result<String> {
        let mut v = self.ips.lock().unwrap();
        if v.len() > 1 {
            Ok(v.pop().unwrap())
        } else {
            v.last().cloned().ok_or_else(|| Error::Http("no answer".into()))
        }
    }
    fn public_ip_via(&self, proxy: &str) -> Result<(String, String)> {
        Ok((self.via.lock().unwrap().clone(), proxy.to_string()))
    }
}

pub struct MockBrowser {
    opened: Mutex<Vec<String>>,
    fail: Mutex<bool>,
    family: Mutex<Family>,
}

impl Default for MockBrowser {
    fn default() -> Self {
        Self { opened: Mutex::new(vec![]), fail: Mutex::new(false), family: Mutex::new(Family::Firefox) }
    }
}

impl MockBrowser {
    pub fn opened(&self) -> Vec<String> {
        self.opened.lock().unwrap().clone()
    }
    pub fn fail_open(&self) {
        *self.fail.lock().unwrap() = true;
    }
    pub fn set_family(&self, f: Family) {
        *self.family.lock().unwrap() = f;
    }
}

impl BrowserLauncher for MockBrowser {
    fn assign(&self, identity: &mut Identity, browser: Option<&str>) -> Result<Vec<String>> {
        identity.browser = Some(browser.unwrap_or("mockbrowser").into());
        identity.browser_family = Some(*self.family.lock().unwrap());
        identity.browser_profile = Some(format!("/profiles/{}", identity.domain));
        Ok(vec![])
    }
    fn can_proxy(&self, _: &Identity) -> bool {
        true
    }
    fn open(&self, identity: &Identity, url: &str) -> Result<()> {
        if *self.fail.lock().unwrap() {
            return Err(Error::Browser("mock browser crashed".into()));
        }
        self.opened.lock().unwrap().push(format!("{} {url}", identity.domain));
        Ok(())
    }
}

/// A tiny HTTP server on 127.0.0.1 for testing the HTTP providers with recorded answers, built on
/// std only (no async runtime needed for a test double).
pub mod server {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    pub struct MockServer {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl MockServer {
        /// Answers each connection with the next (status, JSON body), in order.
        pub fn start(responses: Vec<(u16, String)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let log = requests.clone();
            std::thread::spawn(move || {
                for (status, body) in responses {
                    let Ok((stream, _)) = listener.accept() else { return };
                    let mut reader = BufReader::new(stream);
                    let mut head = String::new();
                    let mut len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        if line.to_ascii_lowercase().starts_with("content-length:") {
                            len = line[15..].trim().parse().unwrap_or(0);
                        }
                        let end = line == "\r\n";
                        head.push_str(&line);
                        if end {
                            break;
                        }
                    }
                    let mut req_body = vec![0u8; len];
                    let _ = reader.read_exact(&mut req_body);
                    head.push_str(&String::from_utf8_lossy(&req_body));
                    log.lock().unwrap().push(head);
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let mut stream = reader.into_inner();
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.flush();
                }
            });
            Self { port, requests }
        }

        pub fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        pub fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }
}
