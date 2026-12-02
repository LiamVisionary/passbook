// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rizzma, Inc.
//! The vault's device key, in a keychain item only this app may read.
//!
//! Touch ID in this window used to rest on a key the command line had put in the login keychain with
//! `/usr/bin/security`. An item made that way trusts `security`, so `security find-generic-password -w` printed
//! the key for any program running as the owner, with no prompt: with it and the vault file, every credential
//! opened without the password. The prompt in this window was a lock on the window and nothing else.
//!
//! An item this app makes itself trusts this app. macOS records the code signature of the program that
//! created it and asks the person at the screen, with the keychain password, before handing the secret to any
//! other program. So the key is made here, kept here, and leaves only as one line on the stdin of the app's own
//! command line, on its way to the app's own service (`key_command` in main.rs).
//!
//! The item's secret is `{"key": …, "unattended": …}`. `unattended` says the owner chose "open at login", and it
//! lives inside the secret because nothing beside it would hold: a second item, or a file, is something any
//! program can write. A program that overwrites this item to set the flag has also overwritten the key.
//!
//! What this does not do: bind the key to a fingerprint. That needs the data-protection keychain, which a
//! Developer ID app reaches only with a provisioning profile. The prompt before a sign-in is still this app's
//! own (`passbook_biometric`).

use zeroize::Zeroizing;

/// What a system prompt and Keychain Access call the item.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const SERVICE: &str = "PassBook vault key";

/// The key as it is kept, and whether its owner lets it be used with nobody at the screen.
pub struct Held {
    pub key: Zeroizing<String>,
    pub unattended: bool,
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// URL-safe base64 with no padding: what the command line reads a key as.
fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (place, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if place <= chunk.len() {
                out.push(ALPHABET[((word >> shift) & 63) as usize] as char);
            }
        }
    }
    out
}

/// A new 32-byte key, as text.
pub fn new_key() -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(raw.as_mut_slice()).map_err(|error| format!("No random bytes: {error}"))?;
    Ok(Zeroizing::new(encode(raw.as_slice())))
}

/// A name for a new factor: the keychain item's account, and the factor's id in the vault file.
pub fn new_factor_id() -> Result<String, String> {
    let mut raw = [0u8; 9];
    getrandom::fill(&mut raw).map_err(|error| format!("No random bytes: {error}"))?;
    Ok(encode(&raw))
}

fn pack(key: &str, unattended: bool) -> Zeroizing<String> {
    Zeroizing::new(serde_json::json!({ "key": key, "unattended": unattended }).to_string())
}

fn unpack(secret: &[u8]) -> Option<Held> {
    let parsed: serde_json::Value = serde_json::from_slice(secret).ok()?;
    let key = parsed.get("key")?.as_str()?;
    if key.is_empty() {
        return None;
    }
    Some(Held {
        key: Zeroizing::new(key.to_string()),
        unattended: parsed.get("unattended").and_then(serde_json::Value::as_bool).unwrap_or(false),
    })
}

/// Whether this platform has a keychain whose items belong to the program that made them.
pub fn available() -> bool {
    cfg!(target_os = "macos")
}

/// Keep `key` for the factor called `factor`, replacing what was kept under that name.
pub fn store(factor: &str, key: &str, unattended: bool) -> Result<(), String> {
    let secret = pack(key, unattended);
    native::write(factor, secret.as_bytes())
}

/// The key kept for `factor`, or `None` when there is none.
///
/// `interactive` is whether macOS may put a question on the screen. At login nobody is there to answer one, and
/// a question nobody answers is a login that hangs: with it off, an item this app may not read is an error.
pub fn read(factor: &str, interactive: bool) -> Result<Option<Held>, String> {
    match native::read(factor, interactive)? {
        None => Ok(None),
        Some(secret) => unpack(&secret)
            .map(Some)
            .ok_or_else(|| "The key PassBook kept for this vault is not one it wrote.".to_string()),
    }
}

/// Drop the key kept for `factor`. Not finding one is not a failure.
pub fn forget(factor: &str) -> Result<(), String> {
    native::delete(factor)
}

#[cfg(not(target_os = "macos"))]
mod native {
    use zeroize::Zeroizing;

    const NOWHERE: &str = "This platform has no keychain PassBook can keep a key of its own in.";

    pub fn write(_factor: &str, _secret: &[u8]) -> Result<(), String> {
        Err(NOWHERE.to_string())
    }

    pub fn read(_factor: &str, _interactive: bool) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Err(NOWHERE.to_string())
    }

    pub fn delete(_factor: &str) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::c_void;
    use std::os::raw::c_char;
    use std::ptr;

    use zeroize::Zeroizing;

    use super::SERVICE;

    type OSStatus = i32;
    type ItemRef = *mut c_void;

    const NOT_FOUND: OSStatus = -25300;
    const NO_INTERACTION: OSStatus = -25308;
    const DENIED: OSStatus = -25293;
    const CANCELLED: OSStatus = -128;

    // The file-based keychain, deliberately: its items carry an access list naming the program that made them,
    // and a Developer ID app needs no entitlement to use it. Apple marks these calls deprecated in favour of
    // SecItem; they are still how an item's default access is "the app that made it" without a profile.
    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecKeychainAddGenericPassword(
            keychain: *const c_void,
            service_length: u32,
            service: *const c_char,
            account_length: u32,
            account: *const c_char,
            secret_length: u32,
            secret: *const c_void,
            item: *mut ItemRef,
        ) -> OSStatus;
        fn SecKeychainFindGenericPassword(
            keychain_or_array: *const c_void,
            service_length: u32,
            service: *const c_char,
            account_length: u32,
            account: *const c_char,
            secret_length: *mut u32,
            secret: *mut *mut c_void,
            item: *mut ItemRef,
        ) -> OSStatus;
        fn SecKeychainItemFreeContent(attributes: *mut c_void, data: *mut c_void) -> OSStatus;
        fn SecKeychainItemDelete(item: ItemRef) -> OSStatus;
        fn SecKeychainSetUserInteractionAllowed(state: u8) -> OSStatus;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(object: *const c_void);
    }

    fn said(status: OSStatus) -> String {
        match status {
            NO_INTERACTION => "macOS would have to ask before PassBook reads its own key, and nobody is here to \
                               answer. Open PassBook and unlock it there."
                .to_string(),
            DENIED | CANCELLED => "PassBook was not allowed to read its key from the keychain.".to_string(),
            other => format!("The keychain refused (error {other})."),
        }
    }

    /// The item for `factor`, without its secret: finding one asks nobody anything.
    fn find(factor: &str) -> Result<Option<ItemRef>, OSStatus> {
        let mut item: ItemRef = ptr::null_mut();
        // SAFETY: both names are live for the call and passed with their lengths; the secret out-parameters
        // are null, which this call documents as "do not fetch it"; `item` is a valid out-pointer.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                factor.len() as u32,
                factor.as_ptr().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            )
        };
        match status {
            0 if !item.is_null() => Ok(Some(item)),
            0 | NOT_FOUND => Ok(None),
            other => Err(other),
        }
    }

    /// Always a new item. One already under this name is removed first and never written into: an item keeps
    /// the access list it was made with, and one some other program left here would hand on whatever this
    /// app put in it.
    pub fn write(factor: &str, secret: &[u8]) -> Result<(), String> {
        delete(factor)?;
        // SAFETY: as in `find`; the secret pointer and length describe `secret`, which outlives the call; no
        // item reference is asked for, so there is nothing to release.
        let status = unsafe {
            SecKeychainAddGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                factor.len() as u32,
                factor.as_ptr().cast(),
                secret.len() as u32,
                secret.as_ptr().cast(),
                ptr::null_mut(),
            )
        };
        if status == 0 { Ok(()) } else { Err(said(status)) }
    }

    pub fn read(factor: &str, interactive: bool) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if !interactive {
            // For this process, which in this mode opens the vault and leaves. SAFETY: takes a Boolean.
            let _ = unsafe { SecKeychainSetUserInteractionAllowed(0) };
        }
        let mut length: u32 = 0;
        let mut data: *mut c_void = ptr::null_mut();
        // SAFETY: names as in `find`; `length` and `data` are valid out-pointers, and what they receive is
        // copied and then freed with the call the framework pairs with this one.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                factor.len() as u32,
                factor.as_ptr().cast(),
                &mut length,
                &mut data,
                ptr::null_mut(),
            )
        };
        match status {
            NOT_FOUND => Ok(None),
            0 if !data.is_null() => {
                // SAFETY: on success `data` points at `length` bytes owned by the framework until freed.
                let copy = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length as usize) }.to_vec();
                // SAFETY: wipe the framework's copy before handing it back, then free it as documented.
                unsafe {
                    ptr::write_bytes(data.cast::<u8>(), 0, length as usize);
                    SecKeychainItemFreeContent(ptr::null_mut(), data);
                }
                Ok(Some(Zeroizing::new(copy)))
            }
            0 => Ok(None),
            other => Err(said(other)),
        }
    }

    pub fn delete(factor: &str) -> Result<(), String> {
        match find(factor).map_err(said)? {
            None => Ok(()),
            Some(item) => {
                // SAFETY: `item` came from `find`; deleting does not consume the reference, so it is released.
                let status = unsafe { SecKeychainItemDelete(item) };
                unsafe { CFRelease(item.cast_const()) };
                if status == 0 || status == NOT_FOUND { Ok(()) } else { Err(said(status)) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_encoding_is_the_one_the_command_line_reads() {
        // RFC 4648 section 10, in the URL-safe alphabet with the padding left off.
        for (plain, text) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"),
                              ("fooba", "Zm9vYmE"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(encode(plain.as_bytes()), text);
        }
        assert_eq!(encode(&[0xfb, 0xff, 0xbe]), "-_--");
    }

    #[test]
    fn a_key_is_32_bytes_and_a_name_is_one_the_vault_accepts() {
        let key = new_key().unwrap();
        assert_eq!(key.len(), 43, "32 bytes are 43 characters with no padding");
        let name = new_factor_id().unwrap();
        assert_eq!(name.len(), 12);
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_ne!(*new_key().unwrap(), *key);
    }

    #[test]
    fn the_flag_travels_inside_the_secret() {
        let held = unpack(pack("abc", true).as_bytes()).unwrap();
        assert_eq!(*held.key, "abc");
        assert!(held.unattended);
        assert!(!unpack(pack("abc", false).as_bytes()).unwrap().unattended);
    }

    #[test]
    fn a_secret_this_app_did_not_write_is_not_a_key() {
        // What `security add-generic-password -w <anything>` leaves, and an item with the flag and no key.
        for other in ["", "abc", "{}", r#"{"unattended":true}"#, r#"{"key":"","unattended":true}"#, r#"{"key":5}"#] {
            assert!(unpack(other.as_bytes()).is_none(), "{other}");
        }
        // A missing flag is "no": the flag has to have been written.
        assert!(!unpack(br#"{"key":"abc"}"#).unwrap().unattended);
    }

    /// Against the real login keychain: run on request only.
    ///   cargo test keychain -- --ignored
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn an_item_is_written_read_changed_and_forgotten() {
        let name = format!("test-{}", new_factor_id().unwrap());
        assert!(read(&name, false).unwrap().is_none());
        store(&name, "first", false).unwrap();
        let held = read(&name, false).unwrap().unwrap();
        assert_eq!((held.key.as_str(), held.unattended), ("first", false));
        store(&name, "first", true).unwrap();
        assert!(read(&name, false).unwrap().unwrap().unattended);
        forget(&name).unwrap();
        assert!(read(&name, false).unwrap().is_none());
        forget(&name).unwrap();
    }

    /// Leaves one item behind for `security find-generic-password` to be tried against from outside.
    ///   PASSBOOK_KEYCHAIN_PROBE=name cargo test keychain::tests::leave -- --ignored
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn leave_an_item_for_another_program_to_ask_for() {
        let name = std::env::var("PASSBOOK_KEYCHAIN_PROBE").expect("name the item");
        store(&name, "not-a-real-key", false).unwrap();
        assert!(read(&name, false).unwrap().is_some());
    }
}
