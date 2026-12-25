//! The app replacing itself with a newer release.
//!
//! Before 1.10.6 there was no way to do this from inside the app: a person
//! downloaded a new disk image and dragged it over the old one, and an app
//! installed in September was still the September app in October while the
//! command line beside it had moved on six releases. The window drives that
//! command line, so the two drifting apart is not cosmetic: a page can call a
//! command the installed CLI has, with a window that does not know the page.
//!
//! The mechanism is Tauri's updater and nothing of ours. A release publishes
//! `latest.json` beside its installers (scripts/update-manifest.py), naming one
//! update file per platform and that file's signature. The app fetches the
//! manifest from the newest published release, and installs a file only if its
//! signature verifies against the public key compiled into this binary
//! (tauri.conf.json, `plugins.updater.pubkey`). The private half signs in the
//! release workflow and is in no checkout. A draft release has no
//! `releases/latest/download/...` address, so nothing is offered until a person
//! publishes it.
//!
//! On macOS the window can request an idle install. The release address,
//! signature checks, preference and final idle check stay on the native side.
//!
//! Both are `async fn`, awaited by `async` commands in main.rs, and that is not a
//! matter of taste. Every other command in this app is a blocking call to the CLI
//! and is deliberately not `async fn` (see main.rs). 1.10.6 wrote these the same
//! way and waited on the updater with `block_on`. A command runs on a thread of
//! the async runtime, and blocking one of those on async work panics: "Cannot
//! start a runtime from within a runtime". It compiled, its page passed every
//! test against a stand-in backend, and in the real app the Updates page never
//! answered. So 1.10.6 could not take the update this code exists to deliver; it
//! was found by running a real build against the real release address, which is
//! now how this is checked (docs/SIGNING.md, "Checking an update for real").

use serde_json::{json, Value};
use tauri::{AppHandle, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

/// Where a person gets a release by hand, for the one install that cannot
/// replace itself.
pub const RELEASES: &str = "https://github.com/LiamVisionary/passbook/releases/latest";

/// Whether this copy can be swapped for a newer one where it sits.
///
/// Everything can except a Linux package: a `.deb` is owned by the package
/// manager and lives under `/usr`, and the updater's Linux file is an AppImage.
/// An AppImage says it is one through `APPIMAGE`, set by its own runtime.
fn replaces_itself() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("APPIMAGE").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// This version, the newest published one, and whether the button will work.
///
/// A failure to ask is an answer, not an error: offline is the ordinary reason,
/// and the page should say "could not check" beside the version it does know.
pub async fn check(app: &AppHandle) -> Value {
    let current = app.package_info().version.to_string();
    let found = match app.updater_builder().timeout(std::time::Duration::from_secs(20)).build() {
        Ok(updater) => updater.check().await.map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    match found {
        Ok(Some(update)) => json!({
            "current": current, "latest": update.version, "available": true,
            "notes": update.body.unwrap_or_default(), "can_install": replaces_itself(),
        }),
        Ok(None) => json!({
            "current": current, "latest": current, "available": false, "can_install": replaces_itself(),
        }),
        Err(error) => json!({
            "current": current, "latest": Value::Null, "available": false,
            "can_install": replaces_itself(), "error": error,
        }),
    }
}

// The preference belongs to this installation. A missing preference enables
// automatic updates on macOS. Never run a package manager in the background.
fn preference(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    app.path().app_config_dir().map(|dir| dir.join("manual-updates")).map_err(|e| e.to_string())
}

pub fn automatic(app: &AppHandle) -> bool {
    cfg!(target_os = "macos") && preference(app).is_ok_and(|file| matches!(file.try_exists(), Ok(false)))
}

pub fn set_automatic(app: &AppHandle, enabled: bool) -> Result<bool, String> {
    if !cfg!(target_os = "macos") {
        return Err("Automatic installation is available on macOS.".into());
    }
    let file = preference(app)?;
    let result = if enabled {
        std::fs::remove_file(file).or_else(|e| {
            if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }
        })
    } else {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::OpenOptions::new().create_new(true).write(true).open(file).map(|_| ()).or_else(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists { Ok(()) } else { Err(e) }
        })
    };
    result.map_err(|e| format!("Could not save the update preference. {e}"))?;
    Ok(automatic(app))
}

fn mac_asset(url: &str, version: &str, arch: &str) -> bool {
    let chip = match arch {
        "aarch64" => "aarch64",
        "x86_64" => "x64",
        _ => return false,
    };
    url == format!("https://github.com/LiamVisionary/passbook/releases/download/v{version}/PassBook_{version}_{chip}.app.tar.gz")
}

/// How long a downloaded release is kept before the newest one is asked for again.
const KEPT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// A release that was downloaded and verified, waiting for a quiet moment. It used to be thrown away when the
/// service was busy again by the end of its download, so the next try began with the whole download and
/// needed two quiet moments, one on each side of it.
struct Waiting<T>(std::sync::Mutex<Option<(std::time::Instant, T)>>);

impl<T> Waiting<T> {
    const fn none() -> Self { Self(std::sync::Mutex::new(None)) }

    fn keep(&self, since: std::time::Instant, release: T) {
        if let Ok(mut held) = self.0.lock() { *held = Some((since, release)); }
    }

    /// Takes it out, with the moment it was downloaded. One kept too long is dropped.
    fn take(&self, now: std::time::Instant) -> Option<(std::time::Instant, T)> {
        self.0.lock().ok()?.take().filter(|(since, _)| now.saturating_duration_since(*since) < KEPT)
    }
}

static DOWNLOADED: Waiting<(Update, Vec<u8>)> = Waiting::none();

fn inactive(app: &AppHandle) -> bool {
    app.get_webview_window("main").is_some_and(|w| matches!(w.is_focused(), Ok(false)))
}

/// Whether this copy may replace itself without being asked: the setting is on, nobody is in its window, and
/// it is where an installed app belongs.
fn unattended(app: &AppHandle) -> bool {
    if !automatic(app) || !inactive(app) { return false; }
    // Never attempt an automatic replacement from a disk image or a developer build.
    let Ok(exe) = std::env::current_exe() else { return false };
    let Some(dir) = exe.ancestors().nth(4) else { return false };
    dir == std::path::Path::new("/Applications") || super::home().is_some_and(|h| h.join("Applications") == dir)
}

/// Nothing is using the service, and nobody came to the window while it was asked.
async fn idle(app: &AppHandle) -> bool {
    let clear = tauri::async_runtime::spawn_blocking(|| {
        super::run_json(&["broker", "maintenance"]).is_ok_and(|s| s["idle"] == true)
    }).await.unwrap_or(false);
    clear && unattended(app)
}

/// Download uses Tauri's pinned signature verification. A busy Mac can be active
/// by the end of that download: the verified release is then kept for the next
/// quiet moment, and no file changes before one.
pub async fn install(app: &AppHandle, background: bool) -> Result<Option<String>, String> {
    if !replaces_itself() {
        return Err("This copy was installed as a package. Install the new package from the releases page.".into());
    }
    if background {
        if !unattended(app) { return Ok(None); }
        if let Some((since, (update, data))) = DOWNLOADED.take(std::time::Instant::now()) {
            return install_when_idle(app, since, update, data).await;
        }
    }
    let updater = app.updater_builder().timeout(std::time::Duration::from_secs(120)).build()
        .map_err(|error| error.to_string())?;
    let Some(update) = updater.check().await.map_err(|error| error.to_string())? else {
        return Ok(None);
    };
    let version = update.version.clone();
    if background && (!super::service_behind(&app.package_info().version.to_string(), &version)
        || !mac_asset(update.download_url.as_str(), &version, std::env::consts::ARCH)) {
        return Err("The release does not match this Mac.".into());
    }
    let data = update.download(|_, _| {}, || {}).await.map_err(|error| format!("Could not verify the download. {error}"))?;
    if background { return install_when_idle(app, std::time::Instant::now(), update, data).await; }
    put_in_place(&update, data)
}

async fn install_when_idle(app: &AppHandle, since: std::time::Instant, update: Update, data: Vec<u8>)
        -> Result<Option<String>, String> {
    if !idle(app).await {
        DOWNLOADED.keep(since, (update, data));
        return Ok(None);
    }
    put_in_place(&update, data)
}

fn put_in_place(update: &Update, data: Vec<u8>) -> Result<Option<String>, String> {
    update.install(data).map_err(|error| format!("The update could not be installed: {error}"))?;
    Ok(Some(update.version.clone()))
}

#[test]
fn a_downloaded_release_waits_for_a_quiet_moment_but_not_forever() {
    let (held, start) = (Waiting::none(), std::time::Instant::now());
    assert!(held.take(start).is_none());
    held.keep(start, "1.2.4");
    // Taken, found busy, kept again: its age still counts from the download.
    let (since, release) = held.take(start + KEPT / 2).expect("kept");
    assert_eq!(release, "1.2.4");
    held.keep(since, release);
    assert!(held.take(start + KEPT).is_none(), "an hour old: ask for the newest release again");
    assert!(held.take(start).is_none(), "and it is let go");
}

#[test]
fn unattended_installs_are_limited_to_the_matching_mac_release() {
    let url = "https://github.com/LiamVisionary/passbook/releases/download/v1.2.4/PassBook_1.2.4_aarch64.app.tar.gz";
    assert!(mac_asset(url, "1.2.4", "aarch64"));
    assert!(mac_asset(&url.replace("aarch64", "x64"), "1.2.4", "x86_64"));
    assert!(!mac_asset(url, "1.2.5", "aarch64"));
    assert!(!mac_asset(url, "1.2.4", "x86_64"));
    assert!(!mac_asset(&url.replace("github.com", "example.org"), "1.2.4", "aarch64"));
}
