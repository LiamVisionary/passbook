//! A waiting request, made visible by PassBook itself.
//!
//! The window posts a macOS notification for every new request, and until 1.10.92 that banner was the
//! only thing that told anybody. macOS may take a banner and show nothing: while the display is shared,
//! mirrored or being captured ("Allow notifications when mirroring or sharing the display" is off by
//! default), while a Focus is on, or with the app's notifications switched off. Measured 2026-12-21 on two
//! Macs: with an agent capturing the screen, every PassBook banner for five hours was resolved as
//! "muted by display state (displayShared)" with no sound, and every request made while the window was
//! out of sight ran out its ninety seconds unanswered. PassBook cannot read any of those states, so it
//! cannot know a banner was shown. What it can do is not depend on one.
//!
//! Two steps, neither of which macOS mutes and neither of which takes the keyboard:
//!
//! 1. At once: the Dock icon bounces until PassBook is looked at, and carries the number waiting.
//! 2. If the request is still unanswered a little later (`forward`, decided by the page): the window is
//!    put in front of other apps' windows without being made active. Whatever was being typed into keeps
//!    the keyboard; the request card is simply there to be clicked.
//!
//!    Not while PassBook's notch has the request on the screen (notch.rs): it is in front already.
//!
//! When nothing is unseen any more (answered, expired, or PassBook was brought forward by its owner),
//! everything this did is undone: the bounce stops, and a window that was hidden or minimised and never
//! touched goes back to that. The badge stays for as long as anything waits.

use std::sync::Mutex;

use tauri::Manager;

#[derive(Default)]
struct Shown {
    /// What `requestUserAttention` answered, to cancel it with. macOS only.
    bounce: Option<isize>,
    /// The window as it was before it was put in front, to put it back.
    raised: Option<Before>,
}

#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct Before {
    hidden: bool,
    minimised: bool,
    /// Its window was closed, with the app still running in the notch.
    closed: bool,
    level: isize,
    behaviour: usize,
}

static SHOWN: Mutex<Shown> = Mutex::new(Shown { bounce: None, raised: None });

/// `waiting` requests are in the queue, for the badge. `unseen` of them have not been in front of their
/// owner yet (the page decides: the window has not had the focus since they arrived), and those are what
/// is asked about. `forward` asks for the second step.
pub fn set(app: &tauri::AppHandle, waiting: u32, unseen: u32, forward: bool) {
    let handle = app.clone();
    // AppKit is main-thread only, and a command runs on a worker.
    let _ = app.run_on_main_thread(move || apply(&handle, waiting, unseen, forward));
}

fn apply(app: &tauri::AppHandle, waiting: u32, unseen: u32, forward: bool) {
    let Some(window) = app.get_webview_window("main") else { return };
    let _ = window.set_badge_count((waiting > 0).then_some(i64::from(waiting)));
    let Ok(mut shown) = SHOWN.lock() else { return };
    if unseen == 0 {
        // Answered, expired, or looked at. A window its owner brought forward stays where they put it.
        let engaged = platform::active(&window);
        // "Looked at" is the page's word, and a page can be wrong about having the focus (a hidden app's
        // page still claims it). While something waits, only an app that really is in front counts.
        if waiting > 0 && !engaged {
            return;
        }
        platform::settle(&window, &mut shown, engaged);
        return;
    }
    platform::bounce(&window, &mut shown);
    if forward && !crate::notch::showing() {
        platform::raise(&window, &mut shown);
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{Before, Shown};
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};

    /// `NSCriticalRequest`: the Dock icon bounces until the app is made active or the request is cancelled.
    const CRITICAL: usize = 0;
    /// `NSFloatingWindowLevel`, above every app's ordinary windows.
    const FLOATING: isize = 3;
    const CAN_JOIN_ALL_SPACES: usize = 1 << 0;
    /// Shown on whichever Space is in front, not the one the window was left on.
    const MOVE_TO_ACTIVE_SPACE: usize = 1 << 1;
    /// Allowed beside another app's full-screen window.
    const FULL_SCREEN_AUXILIARY: usize = 1 << 8;

    fn shared() -> *mut AnyObject {
        unsafe { msg_send![class!(NSApplication), sharedApplication] }
    }

    fn ns_window(window: &tauri::WebviewWindow) -> Option<*mut AnyObject> {
        window.ns_window().ok().map(|pointer| pointer.cast::<AnyObject>()).filter(|pointer| !pointer.is_null())
    }

    pub fn active(_window: &tauri::WebviewWindow) -> bool {
        unsafe { msg_send![shared(), isActive] }
    }

    pub fn bounce(_window: &tauri::WebviewWindow, shown: &mut Shown) {
        if shown.bounce.is_none() {
            let id: isize = unsafe { msg_send![shared(), requestUserAttention: CRITICAL] };
            shown.bounce = Some(id);
        }
    }

    pub fn raise(window: &tauri::WebviewWindow, shown: &mut Shown) {
        if shown.raised.is_some() {
            return;
        }
        let Some(ns) = ns_window(window) else { return };
        unsafe {
            let app = shared();
            let before = Before {
                hidden: msg_send![app, isHidden],
                minimised: msg_send![ns, isMiniaturized],
                closed: !window.is_visible().unwrap_or(true),
                level: msg_send![ns, level],
                behaviour: msg_send![ns, collectionBehavior],
            };
            if before.hidden {
                let _: () = msg_send![app, unhideWithoutActivation];
            }
            if before.minimised {
                let _: () = msg_send![ns, deminiaturize: std::ptr::null::<AnyObject>()];
            }
            let mut behaviour = before.behaviour | FULL_SCREEN_AUXILIARY;
            if behaviour & CAN_JOIN_ALL_SPACES == 0 {
                behaviour |= MOVE_TO_ACTIVE_SPACE;
            }
            let _: () = msg_send![ns, setCollectionBehavior: behaviour];
            let _: () = msg_send![ns, setLevel: FLOATING];
            // In front of other apps' windows, with the key window and the active app left as they are.
            let _: () = msg_send![ns, orderFrontRegardless];
            shown.raised = Some(before);
        }
    }

    /// Undo `bounce` and `raise`. `engaged` is whether its owner brought PassBook forward: a window they
    /// are using stays where it is, and one nobody touched goes back to hidden or minimised.
    pub fn settle(window: &tauri::WebviewWindow, shown: &mut Shown, engaged: bool) {
        if let Some(id) = shown.bounce.take() {
            let _: () = unsafe { msg_send![shared(), cancelUserAttentionRequest: id] };
        }
        let Some(before) = shown.raised.take() else { return };
        let Some(ns) = ns_window(window) else { return };
        unsafe {
            let _: () = msg_send![ns, setLevel: before.level];
            let _: () = msg_send![ns, setCollectionBehavior: before.behaviour];
            if engaged {
                return;
            }
            if before.minimised {
                let _: () = msg_send![ns, miniaturize: std::ptr::null::<AnyObject>()];
            } else if before.closed && !before.hidden {
                let _: () = msg_send![ns, orderOut: std::ptr::null::<AnyObject>()];
            }
            if before.hidden {
                let _: () = msg_send![shared(), hide: std::ptr::null::<AnyObject>()];
            }
        }
    }
}

/// Windows flashes the taskbar button and Linux marks the window urgent. The window is not moved there:
/// neither has a way to put a window in front that does not also take the keyboard.
#[cfg(not(target_os = "macos"))]
mod platform {
    use super::Shown;

    pub fn active(window: &tauri::WebviewWindow) -> bool {
        window.is_focused().unwrap_or(false)
    }

    pub fn bounce(window: &tauri::WebviewWindow, shown: &mut Shown) {
        if shown.bounce.is_none() {
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
            shown.bounce = Some(0);
        }
    }

    pub fn raise(_window: &tauri::WebviewWindow, _shown: &mut Shown) {}

    pub fn settle(window: &tauri::WebviewWindow, shown: &mut Shown, _engaged: bool) {
        if shown.bounce.take().is_some() {
            let _ = window.request_user_attention(None);
        }
    }
}
