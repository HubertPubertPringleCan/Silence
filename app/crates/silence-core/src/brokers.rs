//! Data brokers: Silence runs `f*ck_data_brokers` (github.com/gary23w/f-ck_data_brokers, MIT),
//! an open-source tool that writes legal deletion and opt-out letters to registered data brokers,
//! sends them from your own mailbox, reads and answers the replies, chases the quiet ones, helps
//! with web forms, and wears decoy "personas" for trackers.
//!
//! Silence downloads the tool from its GitHub repository into its own data folder (recording the
//! exact commit), and drives it through its MCP interface: JSON in, JSON out, one call at a time.
//! The few features that are command-line only (personas, request list, registry files) run as
//! commands. The tool keeps its records in its own folder inside Silence's data folder. Secrets
//! (the mailbox app password) reach it through the environment, never its command line.

use crate::config::{Config, Paths};
use crate::fsutil::{now_unix, write_private_atomic};
use crate::proc::run;
use crate::{Error, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use zeroize::Zeroizing;

pub const REPO: &str = "gary23w/f-ck_data_brokers";
pub const REPO_URL: &str = "https://github.com/gary23w/f-ck_data_brokers";
pub const POLICY_URL: &str = "https://github.com/gary23w/f-ck_data_brokers/blob/main/policy.md";

/// Where the person can live, as the tool names them (key, label).
pub const PLACES: &[(&str, &str)] = &[
    ("california", "California"),
    ("new_jersey", "New Jersey"),
    ("us_other", "Another US state"),
    ("quebec", "Quebec"),
    ("canada_other", "Canada, outside Quebec"),
    ("eu", "European Union, Norway, Iceland or Liechtenstein"),
    ("uk", "United Kingdom"),
    ("brazil", "Brazil"),
    ("australia", "Australia"),
    ("switzerland", "Switzerland"),
    ("mexico", "Mexico"),
    ("south_africa", "South Africa"),
    ("japan", "Japan"),
    ("chile", "Chile"),
    ("argentina", "Argentina"),
    ("colombia", "Colombia"),
    ("ecuador", "Ecuador"),
    ("peru", "Peru"),
    ("uruguay", "Uruguay"),
    ("israel", "Israel"),
    ("india", "India"),
    ("turkey", "Türkiye"),
    ("other", "Anywhere else"),
];

/// What a broker reply can mean, for teaching the tool a new phrase.
pub const MEANINGS: &[(&str, &str)] = &[
    ("done", "They say it's done"),
    ("no_record", "They hold nothing on you"),
    ("click_link", "They want you to click a link"),
    ("wants_id", "They want your ID"),
    ("use_form", "They want you to use their form"),
    ("wants_details", "They want more details"),
    ("refused", "They refused"),
    ("received", "Automatic \"we got it\""),
    ("bounced", "The letter bounced"),
    ("moved", "Send it to another address"),
];

/// Registry files the maintainers download by hand.
pub const REGISTRY_FILES: &[(&str, &str)] = &[("or", "Oregon registry file"), ("tx", "Texas registry file")];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Installed {
    pub commit: String,
    pub date: String,
    pub dir: PathBuf,
    pub installed_at: u64,
    pub version: String,
}

fn root(paths: &Paths) -> PathBuf {
    paths.data_dir.join("data-broker-tool")
}

/// The tool's own records (its FDB_HOME): your profile, the requests, letters waiting to go.
pub fn tool_home(paths: &Paths) -> PathBuf {
    paths.data_dir.join("data-brokers")
}

pub fn installed(paths: &Paths) -> Option<Installed> {
    let i: Installed = serde_json::from_str(&std::fs::read_to_string(root(paths).join("current.json")).ok()?).ok()?;
    i.dir.join("fuck_data_brokers.py").is_file().then_some(i)
}

/// The newest commit on the repository's main branch: (sha, date, message).
pub fn latest() -> Result<(String, String, String)> {
    let http = crate::http::Http::new();
    let r = http.request("GET", &format!("https://api.github.com/repos/{REPO}/commits/main"), &[("Accept", "application/vnd.github+json")], None)?;
    if !r.ok() {
        return Err(Error::Http(format!("GitHub: {}", r.reason())));
    }
    let v = r.json()?;
    let sha = v.get("sha").and_then(|s| s.as_str()).filter(|s| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()));
    let sha = sha.ok_or_else(|| Error::Http("GitHub didn't say which commit is newest".into()))?.to_string();
    let date = v.pointer("/commit/committer/date").and_then(|d| d.as_str()).unwrap_or("").chars().take(10).collect();
    let msg = v.pointer("/commit/message").and_then(|m| m.as_str()).unwrap_or("").lines().next().unwrap_or("").chars().take(120).collect();
    Ok((sha, date, msg))
}

/// Unpacks a GitHub zipball (one top folder) into `dest`, refusing paths that leave it.
pub fn unpack(zip_bytes: Vec<u8>, dest: &Path) -> Result<usize> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).map_err(|e| Error::Other(format!("download isn't a zip: {e}")))?;
    let mut n = 0;
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(|e| Error::Other(e.to_string()))?;
        let Some(inner) = f.enclosed_name() else { continue };
        // Drop the "owner-repo-sha/" folder GitHub puts everything in.
        let rel: PathBuf = inner.components().skip(1).collect();
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out = dest.join(&rel);
        if f.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if f.size() > 50 * 1024 * 1024 {
            return Err(Error::Other("a file in the download is unexpectedly large".into()));
        }
        if let Some(d) = out.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        std::fs::write(&out, data)?;
        n += 1;
    }
    Ok(n)
}

/// Downloads the newest version from GitHub and makes it the one Silence uses.
pub fn install(paths: &Paths, cfg: &Config) -> Result<Installed> {
    let (sha, date, _) = latest()?;
    let bytes = crate::tools::download(&format!("https://api.github.com/repos/{REPO}/zipball/{sha}"))?;
    let dir = root(paths).join(&sha[..12]);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    crate::fsutil::ensure_private_dir(&dir)?;
    unpack(bytes, &dir)?;
    if !dir.join("fuck_data_brokers.py").is_file() || !dir.join("src/fuck_data_brokers/cli.py").is_file() {
        return Err(Error::Other("the download doesn't look like the data-broker tool; nothing changed".into()));
    }
    let mut inst = Installed { commit: sha, date, dir, installed_at: now_unix(), version: String::new() };
    // Ask the tool itself which version it is (this also proves Python can run it).
    let runner = Runner::new(paths, cfg, &inst)?;
    inst.version = runner.version().unwrap_or_default();
    let text = serde_json::to_string_pretty(&inst).map_err(|e| Error::Other(e.to_string()))?;
    write_private_atomic(&root(paths).join("current.json"), text.as_bytes())?;
    // Older downloads aren't needed any more.
    if let Ok(rd) = std::fs::read_dir(root(paths)) {
        for e in rd.flatten() {
            if e.path().is_dir() && e.path() != inst.dir {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    Ok(inst)
}

/// The sending server for the mailbox presets the tool doesn't know by itself.
fn smtp_for(provider: &str) -> Option<(&'static str, &'static str)> {
    match provider {
        "gmail" => Some(("smtp.gmail.com", "587")),
        "outlook" => Some(("smtp.office365.com", "587")),
        "fastmail" => Some(("smtp.fastmail.com", "587")),
        "icloud" => Some(("smtp.mail.me.com", "587")),
        "yahoo" => Some(("smtp.mail.yahoo.com", "587")),
        _ => None,
    }
}

/// Runs the tool: `python3 fuck_data_brokers.py ...` with its records in Silence's data folder.
pub struct Runner {
    python: String,
    script: PathBuf,
    home: PathBuf,
    env: Vec<(String, String)>,
}

impl Runner {
    pub fn new(paths: &Paths, cfg: &Config, inst: &Installed) -> Result<Self> {
        let python = ["python3", "python"]
            .into_iter()
            .find(|p| crate::proc::which(p).is_some())
            .ok_or_else(|| Error::Other("Python 3 wasn't found; the data-broker tool needs it (python.org, or your package manager)".into()))?;
        let home = tool_home(paths);
        crate::fsutil::ensure_private_dir(&home)?;
        let mut env = vec![
            ("FDB_HOME".to_string(), home.to_string_lossy().into_owned()),
            ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
            ("PYTHONIOENCODING".into(), "utf-8".into()),
            ("NO_COLOR".into(), "1".into()),
            ("TERM".into(), "dumb".into()),
        ];
        // Silence's mailbox settings, so letters go out and replies are read with the same account.
        let m = &cfg.mail;
        if m.is_set_up() {
            env.push(("FDB_SMTP_USER".into(), m.username.clone()));
            if m.security != "none" && !m.host.is_empty() && m.host != "127.0.0.1" {
                env.push(("FDB_IMAP_HOST".into(), m.host.clone()));
            }
            if let Some((h, port)) = smtp_for(&m.provider) {
                env.push(("FDB_SMTP_HOST".into(), h.into()));
                env.push(("FDB_SMTP_PORT".into(), port.into()));
            }
            if m.folders.len() > 1 || m.folders.first().is_some_and(|f| f != "INBOX") {
                env.push(("FDB_IMAP_FOLDERS".into(), m.folders.join(",")));
            }
        }
        Ok(Self { python: python.into(), script: inst.dir.join("fuck_data_brokers.py"), home, env })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    fn command(&self, args: &[&str], secret: Option<&SecretString>, extra: &[(String, String)]) -> Command {
        let mut c = Command::new(&self.python);
        c.arg(&self.script).args(args);
        c.current_dir(&self.home);
        for (k, v) in self.env.iter().chain(extra) {
            c.env(k, v);
        }
        if let Some(s) = secret {
            c.env("FDB_SMTP_PASS", s.expose_secret());
        }
        c
    }

    /// One MCP tool call. Returns the tool's JSON answer, or its own words when it refuses.
    pub fn tool(&self, name: &str, args: Value, secret: Option<&SecretString>) -> Result<Value> {
        let msgs = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "silence", "version": env!("CARGO_PKG_VERSION")}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}}),
        ];
        let input = Zeroizing::new(msgs.iter().map(|m| m.to_string() + "\n").collect::<String>());
        // Sending and reading the mailbox can take a while for many letters.
        let secs = if matches!(name, "fdb_send" | "fdb_check_inbox" | "fdb_routine" | "fdb_import_brokers") { 900 } else { 180 };
        let out = run(&mut self.command(&["mcp"], secret, &[]), Some(input), Duration::from_secs(secs))
            .map_err(|e| Error::Other(format!("couldn't start Python: {e}")))?;
        parse_mcp_answer(&out.stdout).map_err(|e| if out.stdout.trim().is_empty() { Error::Other(format!("the tool stopped: {}", out.reason())) } else { e })
    }

    /// A command-line command; returns what it printed.
    pub fn cli(&self, args: &[&str], secret: Option<&SecretString>, extra: &[(String, String)], timeout: Duration) -> Result<String> {
        let out = run(&mut self.command(args, secret, extra), None, timeout).map_err(|e| Error::Other(format!("couldn't start Python: {e}")))?;
        let text = format!("{}{}", out.stdout, if out.stderr.trim().is_empty() { String::new() } else { format!("\n{}", out.stderr) });
        if out.success {
            Ok(text.trim().to_string())
        } else {
            Err(Error::Other(if text.trim().is_empty() { out.reason() } else { text.trim().to_string() }))
        }
    }

    pub fn version(&self) -> Result<String> {
        let t = self.cli(&["--version"], None, &[], Duration::from_secs(30))?;
        Ok(t.lines().next().unwrap_or("").trim().to_string())
    }

    /// Every request, one row each (the tool's `list`), as JSON via its own library.
    pub fn requests(&self, text: &str, page: u32, hide: bool) -> Result<Value> {
        let src = self.script.parent().unwrap_or(Path::new(".")).join("src");
        let code = "import json,sys\nsys.path.insert(0, sys.argv[1])\nfrom fuck_data_brokers import storage, tracker, roster\n\
                    with storage.one_at_a_time():\n    s = storage.load()\n\
                    print(json.dumps(tracker.listing(s, sys.argv[2], int(sys.argv[3]), sys.argv[4] == '1'), ensure_ascii=False))\n";
        let mut c = Command::new(&self.python);
        c.args(["-I", "-c", code]).arg(&src).arg(text).arg(page.to_string()).arg(if hide { "1" } else { "0" });
        c.current_dir(&self.home);
        for (k, v) in &self.env {
            c.env(k, v);
        }
        let out = run(&mut c, None, Duration::from_secs(60)).map_err(|e| Error::Other(e.to_string()))?;
        if !out.success {
            return Err(Error::Other(out.reason()));
        }
        serde_json::from_str(out.stdout.trim()).map_err(|e| Error::Other(format!("unexpected answer: {e}")))
    }

    /// The person's details as the tool keeps them (to fill the form).
    pub fn profile(&self) -> Value {
        std::fs::read_to_string(self.home.join("state.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.get("profile").cloned())
            .unwrap_or(Value::Null)
    }

    /// A persona session drives a Chromium-family browser, so it runs on the real system (outside
    /// any sandbox), with `browser` as the program (a path, or a Flatpak app id).
    pub fn persona(&self, args: &[&str], browser: Option<&str>, timeout: Duration) -> Result<String> {
        // Only wearing one ("run") needs the browser; the rest just read and write the tool's files.
        if args.get(1) != Some(&"run") {
            return self.cli(args, None, &[], timeout);
        }
        let mut extra = Vec::new();
        if let Some(b) = browser {
            let program = if b.starts_with('/') {
                b.to_string()
            } else {
                // A Flatpak browser: a small launcher the tool can start like a program.
                let launcher = self.home.join(format!("browser-{}.sh", b.replace(['/', ' '], "_")));
                let script = format!("#!/bin/sh\nexec flatpak run --filesystem={} {b} \"$@\"\n", self.home.display());
                crate::host::write(&launcher, &script, 0o700).map_err(|e| Error::Other(e.to_string()))?;
                launcher.to_string_lossy().into_owned()
            };
            extra.push(("FDB_BROWSER".to_string(), program));
        }
        let mut c = self.command(args, None, &extra);
        if crate::host::sandboxed() && !crate::host::host_sees(&self.script) {
            return Err(Error::Other(format!(
                "personas drive a browser on your system, which can't see Silence's files at {}; keep Silence's data in your home folder",
                self.script.display()
            )));
        }
        let out = if crate::host::sandboxed() {
            let (mut w, input) = crate::host::wrap(&c, None).map_err(|e| Error::Other(e.to_string()))?;
            crate::proc::run_local(&mut w, input, timeout)
        } else {
            run(&mut c, None, timeout)
        }
        .map_err(|e| Error::Other(e.to_string()))?;
        let text = format!("{}\n{}", out.stdout, out.stderr);
        if out.success {
            Ok(text.trim().to_string())
        } else {
            Err(Error::Other(text.trim().to_string()))
        }
    }
}

/// The answer to call 2 in the tool's MCP output.
pub fn parse_mcp_answer(stdout: &str) -> Result<Value> {
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else { continue };
        if v.get("id") != Some(&json!(2)) {
            continue;
        }
        if let Some(e) = v.get("error") {
            return Err(Error::Other(e.get("message").and_then(|m| m.as_str()).unwrap_or("the tool failed").to_string()));
        }
        let text = v.pointer("/result/content/0/text").and_then(|t| t.as_str()).unwrap_or("");
        if v.pointer("/result/isError").and_then(|b| b.as_bool()).unwrap_or(false) {
            return Err(Error::Other(text.to_string()));
        }
        return Ok(serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string())));
    }
    Err(Error::Other("the tool gave no answer".into()))
}

/// The mailbox password for sending and reading replies (Silence's Mail settings).
pub fn mail_secret() -> Option<SecretString> {
    crate::mail::password().ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_mcp_answers() {
        let ok = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\n \\\"brokers_known\\\": 712\\n}\"}],\"isError\":false}}\n";
        assert_eq!(parse_mcp_answer(ok).unwrap()["brokers_known"], 712);
        let refused = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Set up your details first.\"}],\"isError\":true}}";
        assert_eq!(parse_mcp_answer(refused).unwrap_err().to_string(), "Set up your details first.");
        assert!(parse_mcp_answer("").is_err());
    }

    #[test]
    fn unpacks_safely() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            z.add_directory("owner-repo-abc/", o).unwrap();
            z.start_file("owner-repo-abc/fuck_data_brokers.py", o).unwrap();
            std::io::Write::write_all(&mut z, b"print('hi')").unwrap();
            z.start_file("owner-repo-abc/src/x/y.py", o).unwrap();
            z.start_file("../evil.py", o).unwrap();
            z.finish().unwrap();
        }
        let dir = std::env::temp_dir().join(format!("silence-fdb-{}", crate::index::Identity::new_id()));
        unpack(buf.into_inner(), &dir).unwrap();
        assert!(dir.join("fuck_data_brokers.py").is_file());
        assert!(dir.join("src/x/y.py").is_file());
        assert!(!dir.parent().unwrap().join("evil.py").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
