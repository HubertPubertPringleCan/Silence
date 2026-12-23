//! Seeing past a sandbox.
//!
//! When Silence runs inside a Flatpak (as it does when started from Craft Anything, or once it's
//! packaged as its own Flatpak), the sandbox hides the computer's programs (`/usr/bin/mullvad`,
//! `nmcli`, `secret-tool`), its Flatpak apps (Brave, Firefox...) and most of its settings folders.
//! Flatpak's own way out is `flatpak-spawn --host`, which runs a program on the real system when
//! the app has the `org.freedesktop.Flatpak` permission. Silence uses it for programs and folders
//! it can't see itself, and only for those.
//!
//! Secrets stay off command lines on the way: environment variables a program needs (a vault
//! session, a master password) are passed through its input and set by a tiny `sh` preamble on
//! the other side, never as `--env=` arguments.

use crate::proc::{local_which, run_local, Output};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use zeroize::Zeroizing;

const SPAWN: &str = "flatpak-spawn";

/// Inside a Flatpak sandbox that's allowed to reach the real system.
pub fn sandboxed() -> bool {
    static S: OnceLock<bool> = OnceLock::new();
    *S.get_or_init(|| {
        std::env::var_os("SILENCE_NO_HOST").is_none()
            && Path::new("/.flatpak-info").exists()
            && local_which(SPAWN).is_some()
            && run_local(Command::new(SPAWN).args(["--host", "true"]), None, Duration::from_secs(10)).map(|o| o.success).unwrap_or(false)
    })
}

/// Whether the sandbox exists but can't reach the system (for the health checks).
pub fn blocked_sandbox() -> bool {
    Path::new("/.flatpak-info").exists() && !sandboxed() && std::env::var_os("SILENCE_NO_HOST").is_none()
}

/// A program the sandbox doesn't have, so it has to run on the real system.
pub fn needs_host(program: &OsStr) -> bool {
    if !sandboxed() || program == OsStr::new(SPAWN) {
        return false;
    }
    match program.to_str() {
        Some(p) => local_which(p).is_none(),
        None => false,
    }
}

fn valid_env_name(n: &str) -> bool {
    !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !n.starts_with(|c: char| c.is_ascii_digit())
}

/// Turns a command into the same command run on the real system. Its environment variables are
/// handed over through its input (first lines), ahead of whatever input it already had.
pub fn wrap(cmd: &Command, stdin: Option<Zeroizing<String>>) -> std::io::Result<(Command, Option<Zeroizing<String>>)> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.to_string());
    let mut script = String::new();
    let mut preamble = Zeroizing::new(String::new());
    for (k, v) in cmd.get_envs() {
        let name = k.to_str().filter(|n| valid_env_name(n)).ok_or_else(|| bad("unusual environment variable name"))?;
        match v {
            Some(val) => {
                let val = val.to_str().ok_or_else(|| bad("environment value isn't text"))?;
                if val.contains('\n') {
                    return Err(bad("environment value has a line break"));
                }
                script.push_str(&format!("IFS= read -r __v; export {name}=\"$__v\"; "));
                preamble.push_str(val);
                preamble.push('\n');
            }
            None => script.push_str(&format!("unset {name}; ")),
        }
    }
    script.push_str("unset __v; exec \"$@\"");
    let mut c = Command::new(SPAWN);
    c.arg("--host");
    if let Some(d) = cmd.get_current_dir() {
        c.arg(format!("--directory={}", d.display()));
    }
    c.args(["sh", "-c", &script, "sh"]).arg(cmd.get_program()).args(cmd.get_args());
    let input = match (preamble.is_empty(), stdin) {
        (true, s) => s,
        (false, None) => Some(preamble),
        (false, Some(s)) => {
            let mut all = preamble;
            all.push_str(&s);
            Some(all)
        }
    };
    Ok((c, input))
}

/// Starts a command on the real system and leaves it running (browsers).
pub fn spawn_detached(cmd: &Command) -> std::io::Result<()> {
    let (mut c, input) = wrap(cmd, None)?;
    c.stdout(Stdio::null()).stderr(Stdio::null());
    c.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = c.spawn()?;
    if let (Some(i), Some(mut pipe)) = (input, child.stdin.take()) {
        let _ = pipe.write_all(i.as_bytes());
    }
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn sh(script: &str, args: &[&OsStr], stdin: Option<Zeroizing<String>>, secs: u64) -> Option<Output> {
    let mut c = Command::new(SPAWN);
    c.args(["--host", "sh", "-c", script, "sh"]).args(args);
    run_local(&mut c, stdin, Duration::from_secs(secs)).ok()
}

fn cache() -> &'static Mutex<HashMap<String, Option<PathBuf>>> {
    static C: OnceLock<Mutex<HashMap<String, Option<PathBuf>>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

fn flatpak_cache() -> &'static Mutex<Option<Vec<String>>> {
    static C: OnceLock<Mutex<Option<Vec<String>>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// Finds a program on the real system (remembered until `forget`).
pub fn host_which(program: &str) -> Option<PathBuf> {
    if !sandboxed() {
        return None;
    }
    if let Some(hit) = cache().lock().unwrap().get(program) {
        return hit.clone();
    }
    let found = sh("command -v -- \"$1\"", &[OsStr::new(program)], None, 10)
        .filter(|o| o.success)
        .map(|o| o.stdout.trim().to_string())
        .filter(|p| p.starts_with('/'))
        .map(PathBuf::from);
    cache().lock().unwrap().insert(program.to_string(), found.clone());
    found
}

/// Flatpak apps installed on the real system (system-wide and for this user).
pub fn host_flatpaks() -> Vec<String> {
    if !sandboxed() {
        return vec![];
    }
    if let Some(list) = flatpak_cache().lock().unwrap().clone() {
        return list;
    }
    let list: Vec<String> = sh("flatpak list --app --columns=application 2>/dev/null", &[], None, 20)
        .filter(|o| o.success)
        .map(|o| o.stdout.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();
    *flatpak_cache().lock().unwrap() = Some(list.clone());
    list
}

/// Forget what was found (after installing something).
pub fn forget() {
    cache().lock().unwrap().clear();
    *flatpak_cache().lock().unwrap() = None;
}

/// Another Flatpak app's own folder. A sandbox shows an empty stand-in there: writing to it
/// seems to work, but the app never sees it, so these always go to the real system.
fn stand_in(path: &Path) -> bool {
    if !sandboxed() {
        return false;
    }
    let mut parts = path.components().map(|c| c.as_os_str()).skip_while(|c| *c != OsStr::new(".var"));
    let (_, app, id) = (parts.next(), parts.next(), parts.next());
    app == Some(OsStr::new("app")) && id.is_some() && id != std::env::var_os("FLATPAK_ID").as_deref()
}

fn not_here() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, "only on the real system")
}

/// Whether a path exists, here or on the real system.
pub fn exists(path: &Path) -> bool {
    (!stand_in(path) && path.exists()) || (sandboxed() && sh("test -e \"$1\"", &[path.as_os_str()], None, 10).is_some_and(|o| o.success))
}

/// Whether the real system sees this path (outside a sandbox: whether it exists).
pub fn host_sees(path: &Path) -> bool {
    if !sandboxed() {
        return path.exists();
    }
    sh("test -e \"$1\"", &[path.as_os_str()], None, 10).is_some_and(|o| o.success)
}

/// Creates a folder (readable by this user only), on the real system if the sandbox can't.
pub fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    let local = if stand_in(dir) { Err(not_here().into()) } else { crate::fsutil::ensure_private_dir(dir) };
    match local {
        Ok(()) => Ok(()),
        Err(e) if sandboxed() => match sh("mkdir -p -m 700 -- \"$1\"", &[dir.as_os_str()], None, 10) {
            Some(o) if o.success => Ok(()),
            Some(o) => Err(std::io::Error::other(o.reason())),
            None => Err(std::io::Error::other(e.to_string())),
        },
        Err(e) => Err(std::io::Error::other(e.to_string())),
    }
}

/// Writes a text file (with `mode`), on the real system if the sandbox can't.
pub fn write(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    let local = (|| -> std::io::Result<()> {
        if stand_in(path) {
            return Err(not_here());
        }
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(path, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();
    match local {
        Ok(()) => Ok(()),
        Err(e) if sandboxed() => {
            let m = format!("{mode:o}");
            match sh(
                "mkdir -p -- \"$(dirname -- \"$1\")\" && cat > \"$1\" && chmod \"$2\" -- \"$1\"",
                &[path.as_os_str(), OsStr::new(&m)],
                Some(Zeroizing::new(text.to_string())),
                15,
            ) {
                Some(o) if o.success => Ok(()),
                Some(o) => Err(std::io::Error::other(o.reason())),
                None => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// Adds text to the end of a file, on the real system if the sandbox can't.
pub fn append(path: &Path, text: &str) -> std::io::Result<()> {
    let local = if stand_in(path) {
        Err(not_here())
    } else {
        std::fs::OpenOptions::new().append(true).create(true).open(path).and_then(|mut f| f.write_all(text.as_bytes()))
    };
    match local {
        Ok(()) => Ok(()),
        Err(e) if sandboxed() => match sh("cat >> \"$1\"", &[path.as_os_str()], Some(Zeroizing::new(text.to_string())), 15) {
            Some(o) if o.success => Ok(()),
            _ => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// Reads a text file, here or on the real system.
pub fn read_to_string(path: &Path) -> Option<String> {
    (!stand_in(path))
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
        .or_else(|| sandboxed().then(|| sh("cat -- \"$1\"", &[path.as_os_str()], None, 10)).flatten().filter(|o| o.success).map(|o| o.stdout))
}

/// Copies a file, on the real system if the sandbox can't.
pub fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
    let local = (|| -> std::io::Result<()> {
        if stand_in(to) {
            return Err(not_here());
        }
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::copy(from, to).map(|_| ())
    })();
    match local {
        Ok(()) => Ok(()),
        Err(e) if sandboxed() => match sh("mkdir -p -- \"$(dirname -- \"$2\")\" && cp -- \"$1\" \"$2\"", &[from.as_os_str(), to.as_os_str()], None, 15) {
            Some(o) if o.success => Ok(()),
            _ => Err(e),
        },
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_commands_without_secrets_in_arguments() {
        let mut c = Command::new("bw");
        c.args(["unlock", "--raw"]).env("SILENCE_BW_PASSWORD", "hunter2 with spaces").env_remove("BW_SESSION").current_dir("/tmp");
        let (w, input) = wrap(&c, Some(Zeroizing::new("more input".into()))).unwrap();
        let args: Vec<String> = w.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(w.get_program(), SPAWN);
        assert_eq!(args[0], "--host");
        assert_eq!(args[1], "--directory=/tmp");
        assert!(args.iter().all(|a| !a.contains("hunter2")), "{args:?}");
        assert!(args[4].contains("export SILENCE_BW_PASSWORD=\"$__v\"") && args[4].contains("unset BW_SESSION"));
        assert_eq!(&args[5..], ["sh", "bw", "unlock", "--raw"]);
        assert_eq!(input.unwrap().as_str(), "hunter2 with spaces\nmore input");
        let mut bad = Command::new("x");
        bad.env("A", "line\nbreak");
        assert!(wrap(&bad, None).is_err());
    }

    #[test]
    fn runs_on_the_real_system_when_sandboxed() {
        if !sandboxed() {
            return;
        }
        // A program only the real system has (Flatpak's own command), with a variable and input.
        let mut c = Command::new("sh");
        c.args(["-c", "printf '%s|' \"$SILENCE_TEST\"; cat"]).env("SILENCE_TEST", "a b");
        let (mut w, input) = wrap(&c, Some(Zeroizing::new("from stdin".into()))).unwrap();
        let out = run_local(&mut w, input, Duration::from_secs(10)).unwrap();
        assert_eq!(out.stdout, "a b|from stdin");
        assert!(host_which("flatpak").is_some());
        assert!(host_which("definitely-not-a-program-silence").is_none());
    }
}
