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
    /// The programs this VPN needs, for `silence doctor`.
    fn required_programs(&self) -> Vec<String>;
}

pub fn build(name: &str, cfg: &VpnConfig) -> Result<Box<dyn VpnProvider>> {
    Ok(match cfg {
        VpnConfig::Command { connect, disconnect, status, connected_match, connected_regex, timeout_secs } => {
            Box::new(CommandVpn::new(
                name,
                connect,
                disconnect,
                status,
                connected_match.as_deref(),
                connected_regex.as_deref(),
                Duration::from_secs(timeout_secs.unwrap_or(60)),
            )?)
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
}

impl CommandVpn {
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
