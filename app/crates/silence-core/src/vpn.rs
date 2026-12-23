//! The "plug a VPN in" slot. Any VPN with a command line works through `CommandVpn` (configured
//! entirely in TOML); WireGuard and NetworkManager have their own small providers.

use crate::config::VpnConfig;
use crate::proc::{run, which, Output};
use crate::{Error, Result};
use regex::Regex;
use std::process::Command;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnStatus {
    Connected { server: Option<String> },
    Disconnected,
}

impl VpnStatus {
    pub fn is_connected(&self) -> bool {
        matches!(self, VpnStatus::Connected { .. })
    }
}

pub trait VpnProvider: Send + Sync {
    fn name(&self) -> &str;
    fn connect(&self, location: Option<&str>) -> Result<()>;
    fn disconnect(&self) -> Result<()>;
    fn status(&self) -> Result<VpnStatus>;
    /// Whether a server or place can be chosen (a WireGuard profile is one fixed server).
    fn takes_location(&self) -> bool {
        false
    }
    /// Moves a connected VPN to another place without dropping it. `false` = it can't; it has to
    /// be disconnected and connected again.
    fn switch(&self, _location: &str) -> Result<bool> {
        Ok(false)
    }
    /// The servers at a place ("us lax") or everywhere (""), if the VPN can list them.
    fn servers(&self, _location: &str) -> Vec<String> {
        vec![]
    }
    /// The proxy ("name:port", inside the VPN) that leaves from one exact server, for VPNs that
    /// have them.
    fn browser_proxy(&self, _server: &str) -> Option<String> {
        None
    }
    /// The programs this VPN needs, for `silence doctor`.
    fn required_programs(&self) -> Vec<String>;
}

pub fn build(name: &str, cfg: &VpnConfig) -> Result<Box<dyn VpnProvider>> {
    Ok(match cfg {
        VpnConfig::Command { connect, disconnect, status, connected_match, connected_regex, set_location, timeout_secs } => {
            Box::new(CommandVpn::new(
                name,
                connect,
                disconnect,
                status,
                connected_match.as_deref(),
                connected_regex.as_deref(),
                Duration::from_secs(timeout_secs.unwrap_or(60)),
            )?
            .with_set_location(set_location.as_deref())?)
        }
        VpnConfig::WireGuard { interface, config, elevate } => {
            Box::new(WireGuard::new(name, interface, config.as_deref(), elevate)?)
        }
        VpnConfig::NetworkManager { connection } => Box::new(NetworkManager { name: name.into(), connection: connection.clone() }),
    })
}

fn exec(vpn: &str, argv: &[String], timeout: Duration) -> Result<Output> {
    let (prog, args) = argv.split_first().ok_or_else(|| Error::vpn(vpn, "empty command"))?;
    run(Command::new(prog).args(args), None, timeout).map_err(|e| Error::vpn(vpn, format!("could not run {prog}: {e}")))
}

// ---------------------------------------------------------------- generic command VPN

#[derive(Debug)]
pub enum Matcher {
    /// Matches at the start of a word, so "Connected" doesn't match "Disconnected".
    Text(String),
    Regex(Regex),
}

impl Matcher {
    /// `Some(server)` when the output means connected.
    pub fn connected(&self, output: &str) -> Option<Option<String>> {
        match self {
            Matcher::Text(needle) => {
                for (pos, _) in output.match_indices(needle.as_str()) {
                    let before = output[..pos].chars().next_back();
                    if before.is_some_and(|c| c.is_alphanumeric()) {
                        continue;
                    }
                    // The rest of that line, e.g. "Connected to se-got-wg-001 in Gothenburg".
                    let rest = output[pos + needle.len()..].lines().next().unwrap_or("").trim();
                    let rest = rest.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
                    let rest = rest.strip_prefix("to ").unwrap_or(rest).trim();
                    if rest.is_empty() {
                        // Newer Mullvad versions name the server on its own line below.
                        let relay = output[pos..].lines().find_map(|l| l.trim().strip_prefix("Relay:"));
                        return Some(relay.and_then(|r| r.split_whitespace().next()).map(str::to_string));
                    }
                    return Some((!rest.is_empty()).then(|| rest.to_string()));
                }
                None
            }
            Matcher::Regex(re) => re.captures(output).map(|c| c.get(1).map(|m| m.as_str().trim().to_string())),
        }
    }
}

pub struct CommandVpn {
    name: String,
    connect: String,
    disconnect: Vec<String>,
    status: Vec<String>,
    matcher: Matcher,
    timeout: Duration,
    set_location: Option<Vec<String>>,
}

/// Turns "US-LAX-WG-101", "us lax" into "us-lax-wg-101", "us-lax" to compare with a server name.
fn location_key(want: &str) -> Option<String> {
    let w = want.trim().to_ascii_lowercase();
    let words: Vec<&str> = w.split_whitespace().collect();
    match words.last() {
        Some(last) if last.contains('-') => Some(last.to_string()),
        Some(_) if words[0].len() == 2 => Some(words.join("-")),
        _ => None,
    }
}

/// The server part of a status line ("se-got-wg-001 in Gothenburg" > "se-got-wg-001"), if it is
/// a name that says where it is.
fn relay_name(server: &str) -> Option<String> {
    let name = server.split_whitespace().next()?.to_ascii_lowercase();
    let mut p = name.split('-');
    let placed = p.next().is_some_and(|c| c.len() == 2) && p.next().is_some_and(|c| c.len() == 3) && p.next().is_some();
    placed.then_some(name)
}

/// Whether the connected `server` is the wanted one; `None` when the names don't tell.
pub fn at_location(server: Option<&str>, want: &str) -> Option<bool> {
    if want.trim().eq_ignore_ascii_case("any") {
        return Some(true);
    }
    let server = server?;
    if server.trim().eq_ignore_ascii_case(want.trim()) {
        return Some(true);
    }
    let (relay, key) = (relay_name(server)?, location_key(want)?);
    Some(relay == key || relay.starts_with(&format!("{key}-")))
}

/// The city of one exact server ("us-lax-wg-101" > "us lax"), to fall back to when it's gone.
pub fn city_of(server: &str) -> Option<String> {
    let name = relay_name(server)?;
    let mut p = name.split('-');
    Some(format!("{} {}", p.next()?, p.next()?))
}

/// Mullvad's proxy on a server: "us-lax-wg-002" > "us-lax-wg-socks5-002.relays.mullvad.net:1080".
fn mullvad_proxy(server: &str) -> Option<String> {
    let name = relay_name(server)?;
    let (place, number) = name.split_once("-wg-")?;
    number.chars().all(|c| c.is_ascii_digit()).then(|| format!("{place}-wg-socks5-{number}.relays.mullvad.net:1080"))
}

/// The WireGuard servers in `mullvad relay list`.
fn parse_relays(list: &str) -> Vec<String> {
    list.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|w| w.contains("-wg-") && relay_name(w).is_some())
        .map(str::to_string)
        .collect()
}

/// The name to remember so the same server is used next time.
pub fn pin_for(server: &str) -> Option<String> {
    relay_name(server)
}

fn check_location(vpn: &str, location: &str) -> Result<()> {
    if location.split_whitespace().any(|w| w.starts_with('-')) || location.chars().any(char::is_control) {
        return Err(Error::vpn(vpn, format!("{location:?} isn't a server or place")));
    }
    Ok(())
}

impl CommandVpn {
    /// How the server is chosen when the connect command can't take it. Mullvad's is known.
    pub fn with_set_location(mut self, command: Option<&str>) -> Result<Self> {
        let words = match command {
            Some(c) => shell_words::split(c).map_err(|e| Error::vpn(&self.name, format!("bad command {c:?}: {e}")))?,
            None => {
                let Some(program) = self.mullvad_program() else { return Ok(self) };
                [program.as_str(), "relay", "set", "location", "{location}"].map(String::from).to_vec()
            }
        };
        self.set_location = (!words.is_empty()).then_some(words);
        Ok(self)
    }

    /// Mullvad's program, when that's what this entry runs.
    fn mullvad_program(&self) -> Option<String> {
        let program = shell_words::split(&self.connect).ok()?.into_iter().next()?;
        let mullvad = std::path::Path::new(&program).file_stem().and_then(|s| s.to_str()) == Some("mullvad");
        mullvad.then_some(program)
    }

    fn choose_location(&self, location: &str) -> Result<()> {
        let Some(cmd) = &self.set_location else { return Ok(()) };
        let mut argv = Vec::new();
        for w in cmd {
            if w == "{location}" {
                argv.extend(location.split_whitespace().map(str::to_string));
            } else {
                argv.push(w.replace("{location}", location));
            }
        }
        let out = exec(&self.name, &argv, Duration::from_secs(20))?;
        if !out.success {
            return Err(Error::vpn(&self.name, format!("couldn't choose the server {location:?}: {}", out.reason())));
        }
        Ok(())
    }

    pub fn new(
        name: &str,
        connect: &str,
        disconnect: &str,
        status: &str,
        connected_match: Option<&str>,
        connected_regex: Option<&str>,
        timeout: Duration,
    ) -> Result<Self> {
        let split = |s: &str| shell_words::split(s).map_err(|e| Error::vpn(name, format!("bad command {s:?}: {e}")));
        let matcher = match (connected_regex, connected_match) {
            (Some(re), _) => Matcher::Regex(Regex::new(re).map_err(|e| Error::vpn(name, e.to_string()))?),
            (None, Some(t)) => Matcher::Text(t.to_string()),
            (None, None) => return Err(Error::vpn(name, "needs connected_match or connected_regex")),
        };
        split(connect)?;
        Ok(Self {
            name: name.into(),
            connect: connect.into(),
            disconnect: split(disconnect)?,
            status: split(status)?,
            matcher,
            timeout,
            set_location: None,
        })
    }

    /// The connect command for a location: `{location}` replaced, or the location appended.
    pub fn connect_argv(&self, location: Option<&str>) -> Result<Vec<String>> {
        let words = shell_words::split(&self.connect).map_err(|e| Error::vpn(&self.name, e.to_string()))?;
        let has_placeholder = words.iter().any(|w| w.contains("{location}"));
        let mut out: Vec<String> = Vec::new();
        for w in words {
            if w == "{location}" {
                if let Some(l) = location {
                    out.push(l.to_string());
                }
            } else {
                out.push(w.replace("{location}", location.unwrap_or("")));
            }
        }
        if let (false, Some(l)) = (has_placeholder, location) {
            out.push(l.to_string());
        }
        Ok(out)
    }
}

impl VpnProvider for CommandVpn {
    fn name(&self) -> &str {
        &self.name
    }

    fn connect(&self, location: Option<&str>) -> Result<()> {
        let mut location = location;
        if let Some(l) = location {
            check_location(&self.name, l)?;
            if self.set_location.is_some() {
                self.choose_location(l)?;
                location = None;
            }
        }
        let out = exec(&self.name, &self.connect_argv(location)?, self.timeout)?;
        if !out.success {
            return Err(Error::vpn(&self.name, format!("connect failed: {}", out.reason())));
        }
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        let out = exec(&self.name, &self.disconnect, self.timeout)?;
        if !out.success {
            return Err(Error::vpn(&self.name, format!("disconnect failed: {}", out.reason())));
        }
        Ok(())
    }

    fn status(&self) -> Result<VpnStatus> {
        let out = exec(&self.name, &self.status, Duration::from_secs(20))?;
        // Some CLIs exit non-zero when disconnected; only the text decides.
        Ok(match self.matcher.connected(&out.combined()) {
            Some(server) => VpnStatus::Connected { server },
            None => VpnStatus::Disconnected,
        })
    }

    fn takes_location(&self) -> bool {
        true
    }

    fn servers(&self, location: &str) -> Vec<String> {
        let Some(program) = self.mullvad_program() else { return vec![] };
        let argv = [program.as_str(), "relay", "list"].map(String::from);
        let Ok(out) = exec(&self.name, &argv, Duration::from_secs(20)) else { return vec![] };
        let all = parse_relays(&out.stdout);
        all.into_iter().filter(|s| location.trim().is_empty() || at_location(Some(s), location) == Some(true)).collect()
    }

    fn browser_proxy(&self, server: &str) -> Option<String> {
        self.mullvad_program().and_then(|_| mullvad_proxy(server))
    }

    fn switch(&self, location: &str) -> Result<bool> {
        if self.set_location.is_none() {
            return Ok(false);
        }
        check_location(&self.name, location)?;
        // The VPN moves over by itself once its server setting changes; wait until it's there.
        self.choose_location(location)?;
        let start = std::time::Instant::now();
        loop {
            if let VpnStatus::Connected { server } = self.status()? {
                if at_location(server.as_deref(), location) == Some(true) {
                    return Ok(true);
                }
            }
            if start.elapsed() >= self.timeout {
                return Err(Error::vpn(&self.name, format!("didn't get to {location:?} within {} s", self.timeout.as_secs())));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn required_programs(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for argv in [self.connect_argv(None).unwrap_or_default(), self.disconnect.clone(), self.status.clone()] {
            if let Some(p) = argv.first() {
                if !v.contains(p) {
                    v.push(p.clone());
                }
            }
        }
        v
    }
}

// ---------------------------------------------------------------- WireGuard

pub struct WireGuard {
    name: String,
    interface: String,
    target: String,
    elevate: Vec<String>,
}

impl WireGuard {
    pub fn new(name: &str, interface: &str, config: Option<&str>, elevate: &str) -> Result<Self> {
        if interface.is_empty() || !interface.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err(Error::vpn(name, format!("bad interface name {interface:?}")));
        }
        let elevate = match elevate {
            "none" | "" => vec![],
            "sudo" => vec!["sudo".into(), "-n".into()],
            "pkexec" => vec!["pkexec".into()],
            other => return Err(Error::vpn(name, format!("elevate must be none, sudo or pkexec, not {other:?}"))),
        };
        Ok(Self {
            name: name.into(),
            interface: interface.into(),
            target: config.map(|c| crate::config::expand_home(c).to_string_lossy().into_owned()).unwrap_or_else(|| interface.into()),
            elevate,
        })
    }

    fn wg_quick(&self, action: &str) -> Result<()> {
        let mut argv = self.elevate.clone();
        argv.extend(["wg-quick".to_string(), action.to_string(), self.target.clone()]);
        let out = exec(&self.name, &argv, Duration::from_secs(60))?;
        if !out.success {
            let mut why = out.reason();
            if self.elevate.first().map(String::as_str) == Some("sudo") && why.contains("password") {
                why.push_str(" — add a sudoers entry for exactly the wg-quick up/down commands (see config.example.toml)");
            }
            return Err(Error::vpn(&self.name, format!("wg-quick {action} failed: {why}")));
        }
        Ok(())
    }
}

impl VpnProvider for WireGuard {
    fn name(&self) -> &str {
        &self.name
    }
    fn connect(&self, _location: Option<&str>) -> Result<()> {
        self.wg_quick("up")
    }
    fn disconnect(&self) -> Result<()> {
        self.wg_quick("down")
    }
    fn status(&self) -> Result<VpnStatus> {
        // The interface exists while the tunnel is up; reading it needs no root.
        #[cfg(target_os = "linux")]
        {
            let up = std::path::Path::new("/sys/class/net").join(&self.interface).exists();
            Ok(if up { VpnStatus::Connected { server: Some(self.interface.clone()) } } else { VpnStatus::Disconnected })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut argv = self.elevate.clone();
            argv.extend(["wg".to_string(), "show".to_string(), self.interface.clone()]);
            let out = exec(&self.name, &argv, Duration::from_secs(20))?;
            Ok(if out.success && out.stdout.contains("interface:") {
                VpnStatus::Connected { server: Some(self.interface.clone()) }
            } else {
                VpnStatus::Disconnected
            })
        }
    }
    fn required_programs(&self) -> Vec<String> {
        let mut v = vec!["wg-quick".to_string()];
        if let Some(e) = self.elevate.first() {
            v.push(e.clone());
        }
        v
    }
}

// ---------------------------------------------------------------- NetworkManager

pub struct NetworkManager {
    name: String,
    connection: String,
}

/// `nmcli -t` escapes ':' and '\' with a backslash.
fn nm_unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// VPN and WireGuard connections already set up in the system's network settings (NetworkManager).
pub fn nm_vpn_connections() -> Vec<String> {
    if which("nmcli").is_none() {
        return vec![];
    }
    let out = match run(Command::new("nmcli").args(["-t", "-f", "NAME,TYPE", "connection", "show"]), None, Duration::from_secs(10)) {
        Ok(o) if o.success => o.stdout,
        _ => return vec![],
    };
    parse_nm_vpns(&out)
}

/// `NAME:TYPE` lines (colons in names escaped) > the names whose type is a VPN.
pub fn parse_nm_vpns(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|l| {
            // The type is after the last unescaped colon.
            let bytes: Vec<char> = l.chars().collect();
            let mut split = None;
            let mut i = 0;
            while i < bytes.len() {
                match bytes[i] {
                    '\\' => i += 1,
                    ':' => split = Some(i),
                    _ => {}
                }
                i += 1;
            }
            let at = split?;
            let name: String = bytes[..at].iter().collect();
            let kind: String = bytes[at + 1..].iter().collect();
            matches!(kind.as_str(), "vpn" | "wireguard").then(|| nm_unescape(&name))
        })
        .collect()
}

pub fn nm_active_names(output: &str) -> Vec<String> {
    output.lines().map(nm_unescape).filter(|l| !l.is_empty()).collect()
}

impl VpnProvider for NetworkManager {
    fn name(&self) -> &str {
        &self.name
    }
    fn connect(&self, _location: Option<&str>) -> Result<()> {
        let argv: Vec<String> = ["nmcli", "connection", "up", "id", &self.connection].map(String::from).to_vec();
        let out = exec(&self.name, &argv, Duration::from_secs(90))?;
        if !out.success {
            return Err(Error::vpn(&self.name, format!("nmcli up failed: {}", out.reason())));
        }
        Ok(())
    }
    fn disconnect(&self) -> Result<()> {
        let argv: Vec<String> = ["nmcli", "connection", "down", "id", &self.connection].map(String::from).to_vec();
        let out = exec(&self.name, &argv, Duration::from_secs(60))?;
        if !out.success {
            return Err(Error::vpn(&self.name, format!("nmcli down failed: {}", out.reason())));
        }
        Ok(())
    }
    fn status(&self) -> Result<VpnStatus> {
        let argv: Vec<String> = ["nmcli", "-t", "-g", "NAME", "connection", "show", "--active"].map(String::from).to_vec();
        let out = exec(&self.name, &argv, Duration::from_secs(20))?;
        if !out.success {
            return Err(Error::vpn(&self.name, format!("nmcli failed: {}", out.reason())));
        }
        Ok(if nm_active_names(&out.stdout).iter().any(|n| n == &self.connection) {
            VpnStatus::Connected { server: Some(self.connection.clone()) }
        } else {
            VpnStatus::Disconnected
        })
    }
    fn required_programs(&self) -> Vec<String> {
        vec!["nmcli".into()]
    }
}

/// Which required programs are missing, for doctor.
pub fn missing_programs(vpn: &dyn VpnProvider) -> Vec<String> {
    vpn.required_programs().into_iter().filter(|p| which(p).is_none()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_matcher_respects_word_start() {
        let m = Matcher::Text("Connected".into());
        assert_eq!(m.connected("Disconnected"), None);
        assert_eq!(m.connected("Connected to se-got-wg-001 in Gothenburg, Sweden"), Some(Some("se-got-wg-001 in Gothenburg, Sweden".into())));
        assert_eq!(m.connected("Status: Connected"), Some(None));
        assert_eq!(m.connected("Disconnected\nBlocked: Connected later"), Some(Some("later".into())));
    }

    #[test]
    fn reads_the_server_from_newer_mullvad_status() {
        let m = Matcher::Text("Connected".into());
        let out = "Connected\n    Relay:                  us-lax-wg-101\n    Visible location:       USA, Los Angeles, CA\n";
        assert_eq!(m.connected(out), Some(Some("us-lax-wg-101".into())));
        assert_eq!(m.connected("Disconnected\n    Visible location: Sweden\n"), None);
        assert_eq!(m.connected("Connecting\n    Relay: us-lax-wg-101\n"), None);
    }

    #[test]
    fn knows_when_it_is_already_there() {
        let at = |s: &str, w: &str| at_location(Some(s), w);
        assert_eq!(at("us-lax-wg-101", "us"), Some(true));
        assert_eq!(at("us-lax-wg-101", "us lax"), Some(true));
        assert_eq!(at("us-lax-wg-101", "us lax us-lax-wg-101"), Some(true));
        assert_eq!(at("us-lax-wg-101", "us-lax-wg-10"), Some(false));
        assert_eq!(at("se-got-wg-001 in Gothenburg, Sweden", "se got"), Some(true));
        assert_eq!(at("us-nyc-wg-301", "us lax"), Some(false));
        assert_eq!(at("CH#12", "ch"), None);
        assert_eq!(at_location(None, "us"), None);
        assert_eq!(city_of("us-lax-wg-101").as_deref(), Some("us lax"));
        assert_eq!(pin_for("CH#12"), None);
    }

    #[cfg(unix)]
    #[test]
    fn mullvad_chooses_the_server_first_and_moves_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("silence-vpn-{}", crate::index::Identity::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("mullvad");
        // Like the real one: `connect` refuses a location, the server is a separate setting.
        std::fs::write(
            &tool,
            format!(
                "#!/bin/sh\ncd '{}'\necho \"$*\" >> calls\ncase \"$1\" in\n relay) shift 3; echo \"$*\" | tr ' ' '-' > relay;;\n connect) [ \"$#\" = 2 ] || exit 2; touch on;;\n disconnect) rm -f on;;\n status) if [ -e on ]; then echo Connected; echo \"    Relay:  $(cat relay)-wg-001\"; else echo Disconnected; fi;;\nesac\n",
                dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let t = shell_words::quote(tool.to_str().unwrap()).into_owned();
        let cfg = VpnConfig::Command {
            connect: format!("{t} connect --wait"),
            disconnect: format!("{t} disconnect --wait"),
            status: format!("{t} status"),
            set_location: None,
            connected_match: Some("Connected".into()),
            connected_regex: None,
            timeout_secs: Some(5),
        };
        let v = build("mullvad", &cfg).unwrap();
        v.connect(Some("us lax")).unwrap();
        assert_eq!(v.status().unwrap(), VpnStatus::Connected { server: Some("us-lax-wg-001".into()) });
        assert!(v.switch("se got").unwrap());
        assert_eq!(v.status().unwrap(), VpnStatus::Connected { server: Some("se-got-wg-001".into()) });
        assert!(v.connect(Some("--help")).is_err());
        let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
        assert!(calls.starts_with("relay set location us lax\nconnect --wait\n"), "{calls}");
        assert!(!calls.contains("disconnect"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mullvad_servers_and_their_proxies() {
        let list = "USA (us)\n\tLos Angeles, CA (lax) @ 34.05224°N, -118.24368°W\n\t\tus-lax-wg-002 (1.2.3.4, 2a04::1) - hosted by x (rented)\n\t\tus-lax-wg-101 (1.2.3.5) - hosted by x (rented)\n";
        assert_eq!(parse_relays(list), ["us-lax-wg-002", "us-lax-wg-101"]);
        assert_eq!(mullvad_proxy("us-lax-wg-002").as_deref(), Some("us-lax-wg-socks5-002.relays.mullvad.net:1080"));
        assert_eq!(mullvad_proxy("us-lax-br-001"), None);
        let other = CommandVpn::new("p", "protonvpn-cli connect", "x", "x", Some("Connected"), None, Duration::from_secs(5)).unwrap();
        assert_eq!(other.browser_proxy("us-lax-wg-002"), None);
    }

    #[test]
    fn regex_matcher_captures_server() {
        let m = Matcher::Regex(Regex::new(r"Server:\s*(\S+)").unwrap());
        assert_eq!(m.connected("Status: Connected\nServer: CH#12\n"), Some(Some("CH#12".into())));
        assert_eq!(m.connected("No active connection"), None);
    }

    #[test]
    fn connect_argv_location() {
        let v = CommandVpn::new("m", "mullvad connect --wait", "mullvad disconnect", "mullvad status", Some("Connected"), None, Duration::from_secs(5)).unwrap();
        assert_eq!(v.connect_argv(None).unwrap(), ["mullvad", "connect", "--wait"]);
        assert_eq!(v.connect_argv(Some("se")).unwrap(), ["mullvad", "connect", "--wait", "se"]);
        let p = CommandVpn::new("p", "vpn up --country {location}", "vpn down", "vpn st", Some("Up"), None, Duration::from_secs(5)).unwrap();
        assert_eq!(p.connect_argv(Some("ch")).unwrap(), ["vpn", "up", "--country", "ch"]);
        assert_eq!(p.required_programs(), ["vpn"]);
    }

    #[cfg(unix)]
    #[test]
    fn command_vpn_runs_without_a_shell() {
        let dir = std::env::temp_dir().join(format!("silence-vpn-{}", crate::index::Identity::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("state");
        let tool = dir.join("fakevpn");
        std::fs::write(
            &tool,
            format!(
                "#!/bin/sh\ncase \"$1\" in\n up) echo \"Connected to $2\" > '{s}';;\n down) echo Disconnected > '{s}';;\n status) cat '{s}' 2>/dev/null || echo Disconnected;;\nesac\n",
                s = state.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let t = shell_words::quote(tool.to_str().unwrap()).into_owned();
        // A `;` in the command is passed as an argument, not run as a second command.
        let v = CommandVpn::new("fake", &format!("{t} up"), &format!("{t} down"), &format!("{t} status ; touch {}/pwned", dir.display()), Some("Connected"), None, Duration::from_secs(5)).unwrap();
        assert_eq!(v.status().unwrap(), VpnStatus::Disconnected);
        v.connect(Some("se-got")).unwrap();
        assert_eq!(v.status().unwrap(), VpnStatus::Connected { server: Some("se-got".into()) });
        v.disconnect().unwrap();
        assert!(!v.status().unwrap().is_connected());
        assert!(!dir.join("pwned").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nmcli_vpn_list() {
        let out = "Wired connection 1:802-3-ethernet\nProton\\: Swiss:vpn\nwg-home:wireguard\nHome Wi-Fi:802-11-wireless\n";
        assert_eq!(parse_nm_vpns(out), ["Proton: Swiss", "wg-home"]);
    }

    #[test]
    fn nmcli_names() {
        assert_eq!(nm_active_names("Wired connection 1\nOffice\\: VPN\n"), ["Wired connection 1", "Office: VPN"]);
    }

    #[test]
    fn wireguard_rejects_bad_names() {
        assert!(WireGuard::new("w", "wg0; rm", None, "sudo").is_err());
        assert!(WireGuard::new("w", "wg0", None, "doas").is_err());
        assert!(WireGuard::new("w", "wg0", None, "none").is_ok());
    }
}
