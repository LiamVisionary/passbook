// SPDX-License-Identifier: Apache-2.0
//! PassBook in the notch: a small black island at the top centre of the screen, over the menu bar, that a waiting
//! request comes out of. `ui/notch.html` draws it; this file places the window, gives the pointer to it only where
//! the island really is, and decides whether it may be out at all. macOS only: the page is not opened elsewhere.
//!
//! ## One notch at a time
//!
//! HivemindOS has a notch of its own, and it shows these same requests. Liam, 2026-12-24: "I don't want them both to
//! appear at the same time ... I think the hivemindos desktop app should be prioritized if the user has it."
//! So, looked at once a second (`holder`):
//!
//! - HivemindOS is running: its notch has the requests and PassBook's is not on the screen.
//! - HivemindOS is running with its notch switched off: PassBook's. HivemindOS says which in `notch.json` in the
//!   shared home, naming its own process, so a note left by an earlier run counts for nothing.
//! - HivemindOS is not running, or is not on this Mac: PassBook's.
//! - PassBook's is switched off in Settings: neither, unless HivemindOS's is out.
//!
//! The note is a courtesy between two apps, not a permission: a program that writes a false one can at most bring
//! out a second notch or put this one away. A request it hides is still in the window, on the Dock icon and in a
//! notification, and still waits for the owner's proof wherever it is answered (answer.rs).
//!
//! ## The pointer
//!
//! The window is one fixed, clear panel, larger than any card, that takes no clicks. The pointer is read here and the
//! panel takes them only while it is over the island: the decision has to land in the same tick as the read, and a
//! round trip through the page would lose clicks.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::Manager;

pub const LABEL: &str = "notch";
pub const HIVEMINDOS: &str = "com.hivemindos.desktop";

/// The largest card, with room for its shadow.
const PANEL_W: f64 = 720.0;
const PANEL_H: f64 = 520.0;
/// How far outside the island still counts as on it.
const MARGIN: f64 = 6.0;

/// Whose notch is out.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Holder {
    PassBook,
    HivemindOS,
    Nobody,
}

/// What HivemindOS last said of its own notch, and from which process.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct Note {
    pub pid: i32,
    pub showing: bool,
}

/// The one rule. `hivemindos` is the process HivemindOS runs as, when it runs.
pub fn holder(enabled: bool, hivemindos: Option<i32>, note: Option<Note>) -> Holder {
    // No note is an older HivemindOS, which has a notch and cannot say whether it is switched off.
    let switched_off = |pid| matches!(note, Some(note) if note.pid == pid && !note.showing);
    match hivemindos {
        Some(pid) if !switched_off(pid) => Holder::HivemindOS,
        _ if enabled => Holder::PassBook,
        _ => Holder::Nobody,
    }
}

pub fn read_note(shared_home: &Path) -> Option<Note> {
    serde_json::from_str(&std::fs::read_to_string(shared_home.join("notch.json")).ok()?).ok()
}

/// The island, in the panel's own coordinates, as the page last drew it.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Rect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

impl Rect {
    pub fn holds(&self, x: f64, y: f64) -> bool {
        self.w > 0.0
            && x >= self.x - MARGIN && x <= self.x + self.w + MARGIN
            && y >= self.y - MARGIN && y <= self.y + self.h + MARGIN
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Geometry {
    pub panel_width: f64,
    pub notch_width: f64,
    pub notch_height: f64,
    pub menu_bar_height: f64,
}

struct Panel {
    rect: Rect,
    origin: (f64, f64),
    geometry: Geometry,
}

static PANEL: Mutex<Panel> = Mutex::new(Panel {
    rect: Rect { x: 0.0, y: 0.0, w: 0.0, h: 0.0 },
    origin: (0.0, 0.0),
    geometry: Geometry { panel_width: PANEL_W, notch_width: 0.0, notch_height: 0.0, menu_bar_height: 24.0 },
});
/// The panel is on the screen.
static OUT: AtomicBool = AtomicBool::new(false);
/// The page has a request open on it.
static SHOWING: AtomicBool = AtomicBool::new(false);
/// An answer is under way: the panel is not taken away under it.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Whether a request is on the screen here, so the window need not be put in front for it (attention.rs).
pub fn showing() -> bool {
    OUT.load(Ordering::SeqCst) && SHOWING.load(Ordering::SeqCst)
}

fn setting_path(app: &tauri::AppHandle) -> Option<std::path::PathBuf> {
    app.path().app_config_dir().ok().map(|folder| folder.join("notch"))
}

/// On unless it was switched off.
pub fn enabled(app: &tauri::AppHandle) -> bool {
    cfg!(target_os = "macos")
        && setting_path(app).and_then(|path| std::fs::read_to_string(path).ok()).map_or(true, |kept| kept.trim() != "off")
}

fn current(app: &tauri::AppHandle) -> Holder {
    let running = platform::running(HIVEMINDOS);
    let note = running.and_then(|_| crate::shared_home()).and_then(|home| read_note(&home));
    holder(enabled(app), running, note)
}

/// For Settings: whether this computer can have it, whether it is on, and whose is out now.
pub fn setting(app: &tauri::AppHandle) -> Value {
    serde_json::json!({ "supported": cfg!(target_os = "macos"), "enabled": enabled(app), "holder": current(app) })
}

pub fn set(app: &tauri::AppHandle, enabled: bool) -> Result<Value, String> {
    let path = setting_path(app).ok_or("Could not find where PassBook keeps its settings.")?;
    if let Some(folder) = path.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    std::fs::write(&path, if enabled { "on" } else { "off" }).map_err(|error| format!("Could not keep that choice: {error}"))?;
    Ok(setting(app))
}

pub fn geometry() -> Geometry {
    PANEL.lock().map(|panel| panel.geometry).unwrap_or_default()
}

/// Where the island is now, and what it is doing.
pub fn shape(rect: Rect, showing: bool, busy: bool) {
    if let Ok(mut panel) = PANEL.lock() {
        panel.rect = rect;
    }
    SHOWING.store(showing, Ordering::SeqCst);
    BUSY.store(busy, Ordering::SeqCst);
}

/// What the page needs to draw a request and how its Allow is proved. Names and counts, never a value.
pub fn facts(snapshot: &Value, touch: bool, touch_label: Option<&str>) -> Value {
    let access = snapshot.get("access").cloned().unwrap_or_default();
    let passwords: Vec<&str> = snapshot.pointer("/catalog/workspace_rows").and_then(Value::as_array).into_iter().flatten()
        .filter(|row| row.get("has_password").and_then(Value::as_bool) == Some(true))
        .filter_map(|row| row.get("id").and_then(Value::as_str)).collect();
    serde_json::json!({
        "choices": access.get("grant_choices"), "lateSeconds": access.get("late_seconds"), "wide": access.get("wide_request"),
        "storeSize": store_size(snapshot), "passwords": passwords, "touch": touch, "touchLabel": touch_label,
    })
}

fn store_size(snapshot: &Value) -> usize {
    snapshot.pointer("/store/keys").and_then(Value::as_array).map_or(0, Vec::len)
}

/// What the island says when nothing waits and the pointer rests on it.
pub fn home_line(snapshot: &Value, vault: Option<&Value>) -> Value {
    serde_json::json!({ "keys": store_size(snapshot),
                        "unlocked": vault.and_then(|vault| vault.get("unlocked")).and_then(Value::as_bool) })
}

/// Give the front back to the app its owner was in before they pressed the island. Not when they are in PassBook.
pub fn step_back(app: &tauri::AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if !window_in_front(&handle) {
            platform::step_back();
        }
    });
}

/// PassBook's own window is what is being looked at, so it shows the card and the island does not.
fn window_in_front(app: &tauri::AppHandle) -> bool {
    app.get_webview_window("main").is_some_and(|window| {
        window.is_focused().unwrap_or(false) && window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false)
    })
}

/// Look after the island for as long as the app runs.
pub fn start(app: &tauri::AppHandle, port: u16) {
    #[cfg(target_os = "macos")]
    watch::start(app.clone(), port);
    #[cfg(not(target_os = "macos"))]
    let _ = (app, port);
}

#[cfg(target_os = "macos")]
mod watch {
    use super::*;
    use std::time::Duration;
    use tauri::Emitter;

    /// While the island is out: about thirty reads of the pointer a second near it, eight a second elsewhere.
    const NEAR: Duration = Duration::from_millis(33);
    const FAR: Duration = Duration::from_millis(120);
    /// Whose notch it is, which display, which window is in front.
    const LOOK: Duration = Duration::from_secs(1);

    pub fn start(app: tauri::AppHandle, port: u16) {
        std::thread::spawn(move || {
            let (mut ignoring, mut hovering, mut in_front) = (true, false, None);
            let mut looked = std::time::Instant::now() - LOOK;
            loop {
                if looked.elapsed() >= LOOK {
                    looked = std::time::Instant::now();
                    look(&app, port);
                }
                if !OUT.load(Ordering::SeqCst) {
                    std::thread::sleep(LOOK);
                    continue;
                }
                let Some(island) = app.get_webview_window(LABEL) else { std::thread::sleep(FAR); continue };
                let front = window_in_front(&app);
                if in_front != Some(front) {
                    in_front = Some(front);
                    let _ = island.emit_to(LABEL, "passbook://notch-window", front);
                }
                let (rect, origin) = PANEL.lock().map(|panel| (panel.rect, panel.origin)).unwrap_or_default();
                let (x, y) = platform::pointer();
                let (x, y) = (x - origin.0, y - origin.1);
                let over = rect.holds(x, y);
                if over == ignoring {
                    ignoring = !over;
                    let _ = island.set_ignore_cursor_events(ignoring);
                }
                if over != hovering {
                    hovering = over;
                    let _ = island.emit_to(LABEL, "passbook://notch-hover", over);
                }
                let close = y < PANEL_H && x > -200.0 && x < PANEL_W + 200.0;
                std::thread::sleep(if close { NEAR } else { FAR });
            }
        });
    }

    /// Bring the island out, put it away, or move it to where the display's notch is now.
    fn look(app: &tauri::AppHandle, port: u16) {
        let wanted = current(app) == Holder::PassBook;
        if !wanted && !OUT.load(Ordering::SeqCst) {
            return;
        }
        let handle = app.clone();
        // AppKit answers on the main thread only.
        let _ = app.run_on_main_thread(move || {
            if !wanted {
                // Not from under an answer being given.
                if !BUSY.load(Ordering::SeqCst) {
                    if let Some(island) = handle.get_webview_window(LABEL) {
                        let _ = island.hide();
                    }
                    OUT.store(false, Ordering::SeqCst);
                }
                return;
            }
            let Some((origin, geometry)) = platform::place() else { return };
            let moved = PANEL.lock().is_ok_and(|mut panel| {
                let moved = panel.origin != origin || panel.geometry != geometry;
                (panel.origin, panel.geometry) = (origin, geometry);
                moved
            });
            let island = match handle.get_webview_window(LABEL) {
                Some(island) => island,
                None => match open(&handle, port, origin) {
                    Ok(island) => island,
                    Err(error) => { eprintln!("PassBook: the notch did not open: {error}"); return; }
                },
            };
            if moved {
                let _ = island.set_position(tauri::LogicalPosition::new(origin.0, origin.1));
                let _ = island.emit_to(LABEL, "passbook://notch-geometry", geometry);
            }
            if !OUT.swap(true, Ordering::SeqCst) {
                platform::float(&island);
            }
        });
    }

    fn open(app: &tauri::AppHandle, port: u16, origin: (f64, f64)) -> Result<tauri::WebviewWindow, Box<dyn std::error::Error>> {
        app.add_capability(crate::notch_capability(port))?;
        let island = tauri::WebviewWindowBuilder::new(app, LABEL,
                tauri::WebviewUrl::External(format!("http://localhost:{port}/notch").parse()?))
            .title("PassBook")
            .inner_size(PANEL_W, PANEL_H)
            .position(origin.0, origin.1)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .shadow(false)
            .always_on_top(true)
            .visible_on_all_workspaces(true)
            .skip_taskbar(true)
            .focused(false)
            // The first press answers, whichever app was in front (see the window in main.rs).
            .accept_first_mouse(true)
            .background_throttling(tauri::utils::config::BackgroundThrottlingPolicy::Disabled)
            .on_navigation(move |to| crate::is_own_page(to, port))
            .build()?;
        let _ = island.set_background_color(Some(tauri::webview::Color(0, 0, 0, 0)));
        let _ = island.set_ignore_cursor_events(true);
        Ok(island)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{Geometry, PANEL_W};
    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, Sel};
    use objc2::{class, msg_send, sel};
    use objc2_foundation::{NSEdgeInsets, NSPoint, NSRect, NSString};

    /// Three above `NSMainMenuWindowLevel` (24): the island sits in the menu bar's own band.
    const LEVEL: isize = 27;
    const CAN_JOIN_ALL_SPACES: usize = 1 << 0;
    const STATIONARY: usize = 1 << 4;
    const IGNORES_CYCLE: usize = 1 << 6;
    const FULL_SCREEN_AUXILIARY: usize = 1 << 8;

    /// The process of a running app, by its bundle identifier. Any thread.
    pub fn running(bundle: &str) -> Option<i32> {
        unsafe {
            let apps: Option<Retained<AnyObject>> = msg_send![class!(NSRunningApplication),
                runningApplicationsWithBundleIdentifier: &*NSString::from_str(bundle)];
            let first: Option<Retained<AnyObject>> = msg_send![&*apps?, firstObject];
            let pid: i32 = msg_send![&*first?, processIdentifier];
            (pid > 0).then_some(pid)
        }
    }

    unsafe fn primary_height() -> f64 {
        let screens: Option<Retained<AnyObject>> = msg_send![class!(NSScreen), screens];
        let Some(screens) = screens else { return 0.0 };
        let first: Option<Retained<AnyObject>> = msg_send![&*screens, firstObject];
        first.map_or(0.0, |screen| { let frame: NSRect = msg_send![&*screen, frame]; frame.size.height })
    }

    /// The pointer, in points from the top left of the main display, as Tauri places windows. Any thread.
    pub fn pointer() -> (f64, f64) {
        unsafe {
            let at: NSPoint = msg_send![class!(NSEvent), mouseLocation];
            (at.x, primary_height() - at.y)
        }
    }

    unsafe fn answers(screen: &AnyObject, question: Sel) -> bool {
        msg_send![screen, respondsToSelector: question]
    }

    /// The display with a notch, else the main one, and where the panel goes on it. Main thread.
    pub fn place() -> Option<((f64, f64), Geometry)> {
        unsafe {
            let screens: Option<Retained<AnyObject>> = msg_send![class!(NSScreen), screens];
            let screens = screens?;
            let count: usize = msg_send![&*screens, count];
            let mut chosen: Option<(Retained<AnyObject>, f64)> = None;
            for index in 0..count {
                let screen: Retained<AnyObject> = msg_send![&*screens, objectAtIndex: index];
                // From macOS 12. Before it no Mac had a notch.
                if answers(&screen, sel!(safeAreaInsets)) {
                    let insets: NSEdgeInsets = msg_send![&*screen, safeAreaInsets];
                    if insets.top > 0.0 {
                        chosen = Some((screen, insets.top));
                        break;
                    }
                }
            }
            let (screen, notch_height) = match chosen {
                Some(found) => found,
                None => {
                    let first: Option<Retained<AnyObject>> = msg_send![&*screens, firstObject];
                    (first?, 0.0)
                }
            };
            let frame: NSRect = msg_send![&*screen, frame];
            let visible: NSRect = msg_send![&*screen, visibleFrame];
            let menu_bar_height = ((frame.origin.y + frame.size.height) - (visible.origin.y + visible.size.height)).max(0.0);
            let notch_width = if notch_height > 0.0 {
                let left: NSRect = msg_send![&*screen, auxiliaryTopLeftArea];
                let right: NSRect = msg_send![&*screen, auxiliaryTopRightArea];
                (frame.size.width - left.size.width - right.size.width).max(0.0)
            } else {
                0.0
            };
            let origin = (frame.origin.x + (frame.size.width - PANEL_W) / 2.0,
                          primary_height() - (frame.origin.y + frame.size.height));
            Some((origin, Geometry { panel_width: PANEL_W, notch_width, notch_height, menu_bar_height }))
        }
    }

    /// Over the menu bar, on every Space and beside full-screen apps, without taking the keyboard. It stays when the
    /// app is hidden: PassBook is started hidden by its service, and its notch is what a request is answered in.
    pub fn float(island: &tauri::WebviewWindow) {
        let Ok(pointer) = island.ns_window() else { return };
        let window = pointer.cast::<AnyObject>();
        if window.is_null() {
            return;
        }
        unsafe {
            let _: () = msg_send![window, setLevel: LEVEL];
            let _: () = msg_send![window, setCollectionBehavior: CAN_JOIN_ALL_SPACES | STATIONARY | IGNORES_CYCLE | FULL_SCREEN_AUXILIARY];
            let _: () = msg_send![window, setHasShadow: false];
            let _: () = msg_send![window, setHidesOnDeactivate: false];
            let _: () = msg_send![window, setCanHide: false];
            let _: () = msg_send![window, orderFrontRegardless];
        }
    }

    pub fn step_back() {
        unsafe {
            let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
            let _: () = msg_send![app, deactivate];
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    pub fn running(_bundle: &str) -> Option<i32> { None }
    pub fn step_back() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_notch_at_a_time_and_hivemindos_first() {
        let note = |pid, showing| Some(Note { pid, showing });
        // HivemindOS runs: its notch, whatever PassBook's setting says.
        assert_eq!(holder(true, Some(7), note(7, true)), Holder::HivemindOS);
        assert_eq!(holder(false, Some(7), note(7, true)), Holder::HivemindOS);
        // One too old to say, and a note from a run that has ended.
        assert_eq!(holder(true, Some(7), None), Holder::HivemindOS);
        assert_eq!(holder(true, Some(7), note(6, false)), Holder::HivemindOS);
        // It says its notch is off.
        assert_eq!(holder(true, Some(7), note(7, false)), Holder::PassBook);
        assert_eq!(holder(false, Some(7), note(7, false)), Holder::Nobody);
        // Not running, or not on this Mac, with whatever it left behind.
        assert_eq!(holder(true, None, note(7, true)), Holder::PassBook);
        assert_eq!(holder(true, None, None), Holder::PassBook);
        assert_eq!(holder(false, None, None), Holder::Nobody);
    }

    #[test]
    fn the_note_is_read_as_hivemindos_writes_it_and_anything_else_is_no_note() {
        let home = std::env::temp_dir().join(format!("passbook-notch-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(read_note(&home), None);
        std::fs::write(home.join("notch.json"), r#"{"pid":42,"showing":false}"#).unwrap();
        assert_eq!(read_note(&home), Some(Note { pid: 42, showing: false }));
        std::fs::write(home.join("notch.json"), "off").unwrap();
        assert_eq!(read_note(&home), None);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_pointer_is_the_islands_only_over_the_island() {
        let island = Rect { x: 90.0, y: 0.0, w: 540.0, h: 200.0 };
        assert!(island.holds(360.0, 100.0) && island.holds(86.0, 204.0));
        assert!(!island.holds(60.0, 100.0) && !island.holds(360.0, 230.0));
        assert!(!Rect::default().holds(0.0, 0.0), "with nothing drawn nothing is taken");
    }

    #[test]
    fn the_page_is_given_names_and_counts_and_no_more() {
        let snapshot = serde_json::json!({
            "access": { "grant_choices": [{ "for": "", "label": "Just once" }], "late_seconds": 1800, "wide_request": 10, "policy": "x" },
            "store": { "keys": ["A", "B"], "path": "/somewhere" },
            "catalog": { "workspace_rows": [{ "id": "main", "has_password": true }, { "id": "bare", "has_password": false }] },
        });
        let told = facts(&snapshot, true, Some("Touch ID"));
        assert_eq!(told["passwords"], serde_json::json!(["main"]));
        assert_eq!(told["storeSize"], 2);
        assert!(!told.to_string().contains("somewhere") && !told.to_string().contains("policy"));
        assert_eq!(home_line(&snapshot, Some(&serde_json::json!({ "unlocked": true }))), serde_json::json!({ "keys": 2, "unlocked": true }));
        assert_eq!(home_line(&snapshot, None)["unlocked"], Value::Null);
    }
}
