//! Running other programs: always `std::process::Command` with explicit arguments (never a
//! shell), secrets only through stdin or the environment (never argv, which `ps` shows), and a
//! time limit so a stuck VPN or vault command can't hang Silence.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct Output {
    pub status: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// stdout and stderr together, for matching status text.
    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
    /// A short reason for an error message (first non-empty line of stderr, then stdout).
    pub fn reason(&self) -> String {
        let pick = |s: &str| s.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string);
        pick(&self.stderr)
            .or_else(|| pick(&self.stdout))
            .unwrap_or_else(|| format!("exited with status {}", self.status.map_or("?".into(), |c| c.to_string())))
    }
}

/// Runs a command, feeding `stdin` (zeroized afterwards), and kills it after `timeout`. Inside a
/// sandbox, a program only the real system has runs there (see `host`).
pub fn run(cmd: &mut Command, stdin: Option<Zeroizing<String>>, timeout: Duration) -> std::io::Result<Output> {
    if crate::host::needs_host(cmd.get_program()) {
        let (mut wrapped, input) = crate::host::wrap(cmd, stdin)?;
        return run_local(&mut wrapped, input, timeout);
    }
    run_local(cmd, stdin, timeout)
}

/// `run` without the sandbox bridge.
pub fn run_local(cmd: &mut Command, stdin: Option<Zeroizing<String>>, timeout: Duration) -> std::io::Result<Output> {
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            // A program that doesn't read stdin closes it; that's not an error for us.
            let _ = pipe.write_all(input.as_bytes());
        }
    }
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut s);
        }
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut s);
        }
        s
    });
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let stdout = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned();
    let mut stderr = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).into_owned();
    match status {
        Some(st) => Ok(Output { status: st.code(), success: st.success(), stdout, stderr }),
        None => {
            stderr.push_str(&format!("\ntimed out after {} s", timeout.as_secs()));
            Ok(Output { status: None, success: false, stdout, stderr })
        }
    }
}

/// Starts a program and leaves it running (browsers).
pub fn spawn_detached(cmd: &mut Command) -> std::io::Result<()> {
    if crate::host::needs_host(cmd.get_program()) {
        return crate::host::spawn_detached(cmd);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let child = cmd.spawn()?;
    // Reap it in the background so it doesn't linger as a zombie while Silence runs.
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
    Ok(())
}

/// Finds a program the way a shell would: a path as-is, otherwise each folder of PATH — and,
/// inside a sandbox, on the real system when the sandbox doesn't have it.
pub fn which(program: &str) -> Option<PathBuf> {
    local_which(program).or_else(|| crate::host::host_which(program))
}

/// `which` inside this sandbox only.
pub fn local_which(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return is_executable(p).then(|| p.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(program);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{program}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

pub fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn runs_and_times_out() {
        let out = run(Command::new("sh").args(["-c", "cat; echo err >&2"]), Some(Zeroizing::new("hi".into())), Duration::from_secs(5)).unwrap();
        assert!(out.success);
        assert_eq!(out.stdout, "hi");
        assert_eq!(out.stderr.trim(), "err");
        let slow = run(Command::new("sleep").arg("5"), None, Duration::from_millis(200)).unwrap();
        assert!(!slow.success);
        assert!(slow.reason().contains("timed out"));
    }

    #[test]
    fn which_finds_sh() {
        assert!(which("sh").is_some());
        assert!(which("definitely-not-a-program-Silence").is_none());
    }
}
