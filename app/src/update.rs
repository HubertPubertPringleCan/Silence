//! Updates. Each release publishes `latest.json` (version, size, SHA-256 of the AppImage) next to
//! the AppImage on GitHub. Silence reads it when asked (and, if allowed, now and then); when
//! there's a newer version and Silence runs as an AppImage it can replace, it downloads the new
//! one beside the old over HTTPS, checks its SHA-256 and that it starts and reports the expected
//! version, swaps it into place (the running copy keeps working from the old file) and offers to
//! restart. Other installs are only told where to download it.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const REPO: &str = "HubertPubertPringleCan/Silence";

/// Where the newest release describes itself (`SILENCE_UPDATE_URL` replaces it, for tests).
fn manifest_url() -> String {
    std::env::var("SILENCE_UPDATE_URL").unwrap_or_else(|_| format!("https://github.com/{REPO}/releases/latest/download/latest.json"))
}

pub fn releases_page() -> String {
    format!("https://github.com/{REPO}/releases/latest")
}

#[derive(Deserialize, Clone, Debug)]
pub struct UpdateInfo {
    pub version: String,
    /// The AppImage's address (relative to the manifest when it isn't a full address).
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn parse(v: &str) -> Option<(u64, u64, u64)> {
    let mut p = v.trim().trim_start_matches('v').split('.').map(|x| x.parse::<u64>().ok());
    Some((p.next()??, p.next()??, p.next().flatten().unwrap_or(0)))
}

/// `a` is a later version than `b`.
pub fn newer(a: &str, b: &str) -> bool {
    matches!((parse(a), parse(b)), (Some(x), Some(y)) if x > y)
}

/// HTTPS only; plain http just for a test server on this computer.
fn allowed(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")
}

fn agent(timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .user_agent(concat!("silence/", env!("CARGO_PKG_VERSION")))
        .build();
    ureq::Agent::new_with_config(config)
}

fn friendly(e: ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(404) => "nothing was found at the update address".into(),
        ureq::Error::StatusCode(c) => format!("the server answered {c}"),
        ureq::Error::HostNotFound => "you seem to be offline".into(),
        ureq::Error::Timeout(_) => "it took too long".into(),
        other => other.to_string(),
    }
}

/// The newest release, if it's newer than this one.
pub fn check() -> Result<Option<UpdateInfo>, String> {
    let url = manifest_url();
    if !allowed(&url) {
        return Err("The update address isn't HTTPS.".into());
    }
    let body = agent(Duration::from_secs(20))
        .get(&url)
        .call()
        .and_then(|mut r| r.body_mut().read_to_string())
        .map_err(|e| format!("Couldn't check for updates: {}", friendly(e)))?;
    let mut info: UpdateInfo = serde_json::from_str(&body).map_err(|_| "The update information didn't make sense.".to_string())?;
    if !info.url.contains("://") {
        let base = url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url);
        info.url = format!("{base}/{}", info.url);
    }
    if !allowed(&info.url) {
        return Err("The update's download address isn't HTTPS.".into());
    }
    Ok(newer(&info.version, current()).then_some(info))
}

/// The AppImage this copy runs from, when Silence can replace it (its folder is writable).
pub fn replaceable_appimage() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("APPIMAGE")?);
    let dir = p.parent()?;
    let probe = dir.join(".silence-write-test");
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    (ok && p.is_file()).then_some(p)
}

/// Download, check and put the new version in place of `target`. `got` counts downloaded bytes.
pub fn install(info: &UpdateInfo, target: &Path, got: Arc<AtomicU64>) -> Result<(), String> {
    let dir = target.parent().ok_or("No folder")?;
    let name = target.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let part = dir.join(format!(".{name}.update"));
    let _ = std::fs::remove_file(&part);
    let fail = |e: String| {
        let _ = std::fs::remove_file(&part);
        Err(e)
    };
    // Stream it to disk, hashing as it comes.
    let resp = match agent(Duration::from_secs(900)).get(&info.url).call() {
        Ok(r) => r,
        Err(e) => return fail(format!("The download failed: {}", friendly(e))),
    };
    let mut reader = resp.into_body().into_reader();
    let mut file = match std::fs::File::create(&part) {
        Ok(f) => f,
        Err(e) => return fail(format!("Couldn't save the download: {e}")),
    };
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => return fail(format!("The download stopped: {e}")),
        };
        hash.update(&buf[..n]);
        if let Err(e) = file.write_all(&buf[..n]) {
            return fail(format!("Couldn't save the download: {e}"));
        }
        total += n as u64;
        got.store(total, Ordering::Relaxed);
        if total > info.size.saturating_mul(2).max(1 << 20) {
            return fail("The download is much bigger than expected, so it wasn't used.".into());
        }
    }
    drop(file);
    let sum: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if !sum.eq_ignore_ascii_case(info.sha256.trim()) {
        return fail("The download was damaged (its checksum doesn't match), so it wasn't used.".into());
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o755));
    // It must start and say it's the version expected.
    let said = Command::new(&part)
        .arg("--version")
        .env_remove("APPIMAGE")
        .stdin(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    if !said.contains(&info.version) {
        return fail(format!("The new version didn't start properly (it said \"{}\"), so it wasn't used.", said.trim()));
    }
    std::fs::rename(&part, target).map_err(|e| format!("Couldn't put the new version in place: {e}"))?;
    Ok(())
}

/// Start the (new) AppImage once this copy has quit.
pub fn relaunch(target: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(target);
    if let Ok(a) = std::env::var("SILENCE_RELAUNCH_ARGS") {
        cmd.args(a.split_whitespace()); // tests only
    }
    cmd.env("SILENCE_WAIT_FOR_PID", std::process::id().to_string())
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .env_remove("ARGV0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().map(|_| ()).map_err(|e| format!("Couldn't start the new version: {e}"))
}

/// Started by [`relaunch`]: wait (up to 15 s) for the old copy to finish quitting first.
pub fn wait_for_old_copy() {
    let Some(pid) = std::env::var("SILENCE_WAIT_FOR_PID").ok().and_then(|p| p.parse::<i32>().ok()) else { return };
    // Called first thing in main, before any other thread exists.
    std::env::remove_var("SILENCE_WAIT_FOR_PID");
    for _ in 0..150 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::newer;

    #[test]
    fn versions_compare_by_number() {
        assert!(newer("1.0.10", "1.0.9"));
        assert!(newer("v1.1.0", "1.0.99"));
        assert!(!newer("1.0.0", "1.0.0"));
        assert!(!newer("0.9.9", "1.0.0"));
        assert!(!newer("latest", "1.0.0"));
    }
}
