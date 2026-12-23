//! The Silence browser extension (one Manifest V3 codebase for Chromium-family and Firefox-family
//! browsers): its files, built into the program, and connecting it to the desktop app by
//! registering the native-messaging helper with each browser.

use crate::config::Paths;
use crate::native::HOST_NAME;
use crate::Result;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The extension's id in Chromium-family browsers (fixed by the public key in its manifest).
pub const CHROMIUM_ID: &str = "gghonfhodommedipilmhlangppnimklg";
/// The extension's id in Firefox-family browsers.
pub const FIREFOX_ID: &str = "silence@silence.local";

pub const FILES: &[(&str, &[u8])] = &[
    ("manifest.json", include_bytes!("../../../extension/manifest.json")),
    ("background.js", include_bytes!("../../../extension/background.js")),
    ("content.js", include_bytes!("../../../extension/content.js")),
    ("popup.html", include_bytes!("../../../extension/popup.html")),
    ("popup.css", include_bytes!("../../../extension/popup.css")),
    ("popup.js", include_bytes!("../../../extension/popup.js")),
    ("icon-16.png", include_bytes!("../../../extension/icon-16.png")),
    ("icon-32.png", include_bytes!("../../../extension/icon-32.png")),
    ("icon-48.png", include_bytes!("../../../extension/icon-48.png")),
    ("icon-128.png", include_bytes!("../../../extension/icon-128.png")),
];

/// Writes the extension's files into `dir` (for "Load unpacked" / "Load Temporary Add-on").
pub fn write_unpacked(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, bytes) in FILES {
        std::fs::write(dir.join(name), bytes)?;
    }
    Ok(())
}

/// Packs the extension as a Firefox add-on file (.xpi is a zip).
pub fn write_xpi(path: &Path) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let file = std::fs::File::create(path)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in FILES {
        zip.start_file(*name, opts).map_err(|e| crate::Error::Other(e.to_string()))?;
        zip.write_all(bytes)?;
    }
    zip.finish().map_err(|e| crate::Error::Other(e.to_string()))?;
    Ok(())
}

/// The helper program the browser starts: `silence-native-host` next to this program.
///
/// Run from an AppImage, that's a temporary folder that's gone once Silence closes, while browsers
/// need a lasting path: there a copy kept in the data folder is used instead, refreshed whenever
/// it differs (so an updated Silence brings its updated helper along).
pub fn host_program() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = if cfg!(windows) { "silence-native-host.exe" } else { "silence-native-host" };
    let p = exe.parent()?.join(name);
    if !p.is_file() {
        return None;
    }
    if std::env::var_os("APPIMAGE").is_some() {
        if let Ok(paths) = Paths::discover() {
            let lasting = paths.data_dir.join("bin").join(name);
            if refresh_copy(&p, &lasting).is_ok() {
                return Some(lasting);
            }
        }
    }
    Some(p)
}

/// Make `to` a copy of `from` (replaced in one step, so a running copy is never half-written).
fn refresh_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    let new = std::fs::read(from)?;
    if std::fs::read(to).ok().as_deref() == Some(&new[..]) {
        return Ok(());
    }
    let dir = to.parent().ok_or_else(|| std::io::Error::other("no folder"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(".silence-native-host.new");
    std::fs::write(&tmp, &new)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, to)
}

pub fn chromium_manifest(host: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "name": HOST_NAME,
        "description": "Silence desktop app",
        "path": host,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{CHROMIUM_ID}/")],
    }))
    .unwrap_or_default()
}

pub fn firefox_manifest(host: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "name": HOST_NAME,
        "description": "Silence desktop app",
        "path": host,
        "type": "stdio",
        "allowed_extensions": [FIREFOX_ID],
    }))
    .unwrap_or_default()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Chromium,
    Firefox,
}

/// Where a browser looks for native-messaging helpers.
#[derive(Clone, Debug)]
pub struct Target {
    pub browser: String,
    pub kind: Kind,
    /// Folder the manifest goes in (the browser's own folder must exist, i.e. it was used once).
    pub dir: PathBuf,
    /// The browser's own folder, whose existence means it's installed and used.
    pub marker: PathBuf,
    /// A Flatpak browser: its sandbox reaches the helper through flatpak-spawn.
    pub flatpak: Option<String>,
}

pub fn targets() -> Vec<Target> {
    let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) else { return vec![] };
    let mut t = Vec::new();
    let mut add = |browser: &str, kind: Kind, marker: PathBuf, sub: &str, flatpak: Option<&str>| {
        t.push(Target { browser: browser.into(), kind, dir: marker.join(sub), marker, flatpak: flatpak.map(String::from) });
    };
    if cfg!(target_os = "linux") {
        let cfgd = home.join(".config");
        for (name, dir) in [
            ("Google Chrome", "google-chrome"),
            ("Chromium", "chromium"),
            ("Brave", "BraveSoftware/Brave-Browser"),
            ("Microsoft Edge", "microsoft-edge"),
            ("Vivaldi", "vivaldi"),
            ("Opera", "opera"),
        ] {
            add(name, Kind::Chromium, cfgd.join(dir), "NativeMessagingHosts", None);
        }
        for (name, dir) in [("Firefox", ".mozilla"), ("LibreWolf", ".librewolf"), ("Waterfox", ".waterfox"), ("Floorp", ".floorp")] {
            add(name, Kind::Firefox, home.join(dir), "native-messaging-hosts", None);
        }
        // Flatpak browsers keep their settings inside their sandbox folder.
        let fp = home.join(".var/app");
        for (name, id, dir) in [
            ("Brave (Flatpak)", "com.brave.Browser", "config/BraveSoftware/Brave-Browser"),
            ("Chromium (Flatpak)", "org.chromium.Chromium", "config/chromium"),
            ("Google Chrome (Flatpak)", "com.google.Chrome", "config/google-chrome"),
            ("ungoogled-chromium (Flatpak)", "io.github.ungoogled_software.ungoogled_chromium", "config/chromium"),
            ("Microsoft Edge (Flatpak)", "com.microsoft.Edge", "config/microsoft-edge"),
            ("Vivaldi (Flatpak)", "com.vivaldi.Vivaldi", "config/vivaldi"),
        ] {
            add(name, Kind::Chromium, fp.join(id).join(dir), "NativeMessagingHosts", Some(id));
        }
        for (name, id) in [("Firefox (Flatpak)", "org.mozilla.firefox"), ("LibreWolf (Flatpak)", "io.gitlab.librewolf-community")] {
            let dir = if id == "org.mozilla.firefox" { ".mozilla" } else { ".librewolf" };
            add(name, Kind::Firefox, fp.join(id).join(dir), "native-messaging-hosts", Some(id));
        }
    } else if cfg!(target_os = "macos") {
        let sup = home.join("Library/Application Support");
        for (name, dir) in [
            ("Google Chrome", "Google/Chrome"),
            ("Chromium", "Chromium"),
            ("Brave", "BraveSoftware/Brave-Browser"),
            ("Microsoft Edge", "Microsoft Edge"),
            ("Vivaldi", "Vivaldi"),
        ] {
            add(name, Kind::Chromium, sup.join(dir), "NativeMessagingHosts", None);
        }
        add("Firefox", Kind::Firefox, sup.join("Mozilla"), "NativeMessagingHosts", None);
        add("LibreWolf", Kind::Firefox, sup.join("LibreWolf"), "NativeMessagingHosts", None);
    }
    t
}

#[derive(Debug, Default)]
pub struct InstallReport {
    pub registered: Vec<String>,
    pub notes: Vec<String>,
    pub unpacked: PathBuf,
    pub xpi: PathBuf,
}

/// Writes the extension's files and registers the helper with every browser that's been used.
pub fn install(paths: &Paths) -> Result<InstallReport> {
    let host = host_program().ok_or_else(|| {
        crate::Error::Other("silence-native-host wasn't found next to Silence; reinstall Silence".into())
    })?;
    let mut report = InstallReport { unpacked: paths.extension_dir(), xpi: paths.data_dir.join("silence-extension.xpi"), ..Default::default() };
    write_unpacked(&report.unpacked)?;
    write_xpi(&report.xpi)?;

    let manifests = paths.data_dir.join("native-messaging");
    std::fs::create_dir_all(&manifests)?;
    let chromium_file = manifests.join("chromium.json");
    let firefox_file = manifests.join("firefox.json");
    std::fs::write(&chromium_file, chromium_manifest(&host))?;
    std::fs::write(&firefox_file, firefox_manifest(&host))?;

    for t in targets() {
        if !crate::host::exists(&t.marker) {
            continue;
        }
        let program = match &t.flatpak {
            None => host.clone(),
            Some(id) => {
                // Inside its sandbox the browser starts this small script, which asks Flatpak to
                // run the real helper outside (it needs permission, see the note).
                let script = t.marker.ancestors().find(|p| p.ends_with(id)).unwrap_or(&t.marker).join("silence-native-host.sh");
                crate::host::write(&script, &format!("#!/bin/sh\nexec flatpak-spawn --host {:?} \"$@\"\n", host.display().to_string()), 0o755)?;
                report.notes.push(format!(
                    "{}: allow it to reach Silence once with: flatpak override --user --talk-name=org.freedesktop.Flatpak {id}",
                    t.browser
                ));
                script
            }
        };
        let text = match t.kind {
            Kind::Chromium => chromium_manifest(&program),
            Kind::Firefox => firefox_manifest(&program),
        };
        crate::host::write(&t.dir.join(format!("{HOST_NAME}.json")), &text, 0o644)?;
        report.registered.push(t.browser.clone());
    }
    // Remembered here, so the window can tell it's connected without looking into the browsers'
    // folders (which a sandbox may hide).
    let _ = std::fs::write(manifests.join("registered.txt"), report.registered.join("\n"));

    #[cfg(windows)]
    {
        for (browser, key, file) in [
            ("Google Chrome", r"Software\Google\Chrome\NativeMessagingHosts", &chromium_file),
            ("Chromium", r"Software\Chromium\NativeMessagingHosts", &chromium_file),
            ("Microsoft Edge", r"Software\Microsoft\Edge\NativeMessagingHosts", &chromium_file),
            ("Brave", r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", &chromium_file),
            ("Firefox / LibreWolf", r"Software\Mozilla\NativeMessagingHosts", &firefox_file),
        ] {
            let full = format!(r"HKCU\{key}\{HOST_NAME}");
            let ok = std::process::Command::new("reg")
                .args(["add", &full, "/ve", "/t", "REG_SZ", "/d", &file.to_string_lossy(), "/f"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                report.registered.push(browser.into());
            }
        }
    }
    let _ = (&chromium_file, &firefox_file);

    if report.registered.is_empty() {
        report.notes.push("No browser folders were found yet: open your browser once, then connect again.".into());
    }
    report.notes.push(format!(
        "Chromium-family browsers (Chrome, Brave, Edge, Vivaldi, Chromium): open the extensions page, turn on Developer mode, click \"Load unpacked\" and pick {}. Then, in the extension's details, turn on \"Allow in Incognito\".",
        report.unpacked.display()
    ));
    report.notes.push(format!(
        "Firefox-family browsers: open about:debugging > This Firefox > \"Load Temporary Add-on\" and pick {} (LibreWolf, Firefox Developer Edition and Nightly can install {} permanently). Then allow it in private windows (about:addons > Silence).",
        report.unpacked.join("manifest.json").display(),
        report.xpi.display()
    ));
    Ok(report)
}

/// Whether the helper is registered for at least one browser.
pub fn is_connected() -> bool {
    let remembered = crate::config::Paths::discover()
        .ok()
        .and_then(|p| std::fs::read_to_string(p.data_dir.join("native-messaging").join("registered.txt")).ok())
        .is_some_and(|t| !t.trim().is_empty());
    remembered || targets().iter().any(|t| t.dir.join(format!("{HOST_NAME}.json")).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_files_are_consistent() {
        let m: serde_json::Value = serde_json::from_slice(FILES[0].1).unwrap();
        assert_eq!(m["manifest_version"], 3);
        assert_eq!(m["browser_specific_settings"]["gecko"]["id"], FIREFOX_ID);
        assert!(m["permissions"].as_array().unwrap().iter().any(|p| p == "nativeMessaging"));
        // Every file the manifest names is packed.
        for f in ["background.js", "content.js", "popup.html", "icon-128.png"] {
            assert!(FILES.iter().any(|(n, _)| *n == f), "{f}");
        }
        // The Chromium id follows from the key (sha256 of the key, first 32 hex digits as a-p).
        use base64::Engine;
        use sha2::Digest;
        let der = base64::engine::general_purpose::STANDARD.decode(m["key"].as_str().unwrap()).unwrap();
        let hex = format!("{:x}", sha2::Sha256::digest(&der));
        let id: String = hex[..32].chars().map(|c| (b'a' + c.to_digit(16).unwrap() as u8) as char).collect();
        assert_eq!(id, CHROMIUM_ID);
        // The background script talks to the same helper name.
        assert!(String::from_utf8_lossy(FILES[1].1).contains(HOST_NAME));
    }

    #[test]
    fn host_manifests() {
        let c: serde_json::Value = serde_json::from_str(&chromium_manifest(Path::new("/x/silence-native-host"))).unwrap();
        assert_eq!(c["allowed_origins"][0], format!("chrome-extension://{CHROMIUM_ID}/"));
        assert_eq!(c["type"], "stdio");
        let f: serde_json::Value = serde_json::from_str(&firefox_manifest(Path::new("/x/silence-native-host"))).unwrap();
        assert_eq!(f["allowed_extensions"][0], FIREFOX_ID);
        assert_eq!(f["name"], HOST_NAME);
    }

    #[test]
    fn packs_an_xpi() {
        let dir = std::env::temp_dir().join(format!("silence-ext-{}", crate::index::Identity::new_id()));
        let xpi = dir.join("x.xpi");
        write_xpi(&xpi).unwrap();
        let z = zip::ZipArchive::new(std::fs::File::open(&xpi).unwrap()).unwrap();
        assert_eq!(z.len(), FILES.len());
        write_unpacked(&dir.join("u")).unwrap();
        assert!(dir.join("u/manifest.json").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
