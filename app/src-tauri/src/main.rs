// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rizzma, Inc.
// PassBook — a native front end for the credential store this machine shares.
//
// This app deliberately holds no logic of its own. Every question it answers and
// every change it makes goes through the PassBook CLI, which is the same code
// path an app, a script or a terminal uses. Reimplementing any of it in Rust
// would create a second source of truth about who may read what — and the first
// time the two disagreed, the disagreement would be invisible.
//
// It is also not a dependency. Nothing on this machine needs PassBook installed
// to read the store; this is the surface with the strongest guarantees, not a
// gate in front of everything else.
//
// Values never cross this boundary. `passbook state` returns key names, modes,
// unlocks and receipts — the store's contents are read by the process that needs
// them, never by a window someone might be screen-sharing.
//
// Two things do cross it, and it is worth being exact about them rather than
// leaving the sentence above sounding absolute. `reveal_key` returns one value,
// on purpose, because a credential manager that cannot show you your own
// credential is not one. And a vault password travels from the sign-in screen
// to the CLI's stdin, because the sign-in has to happen somewhere and this is
// the window whose job it is. Neither is written down on the way through, and
// neither ever appears in an argument list where `ps` would show it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::Command;

use zeroize::Zeroizing;
use std::sync::OnceLock;

use tauri::{Emitter, Manager};

use serde_json::Value;

/// Where the app's own copy of the CLI lives, learned from Tauri at startup.
///
/// Read through a `OnceLock` rather than threaded through every caller: the
/// resource directory is fixed for the life of the process, and `run` is
/// reached from places that have no `AppHandle` to pass one.
static RESOURCES: OnceLock<PathBuf> = OnceLock::new();

/// The user's home, by whichever name this platform gives it.
///
/// Windows does not set `HOME`. Reading only that name meant the branch below
/// silently became `.local/bin/passbook` — a relative path, matched nothing,
/// and the fallback that was supposed to exist did not.
fn home() -> Option<PathBuf> {
    for name in ["HOME", "USERPROFILE"] {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() {
                return Some(PathBuf::from(value));
            }
        }
    }
    None
}

/// The folder this account's apps share: `$HIVE_HOME`, else `~/.hivemindos`.
fn shared_home() -> Option<PathBuf> {
    match std::env::var("HIVE_HOME") {
        Ok(value) if !value.is_empty() => Some(PathBuf::from(value)),
        _ => home().map(|home| home.join(".hivemindos")),
    }
}

/// Could another account on this machine have written this program?
///
/// The window pipes the vault password to the CLI it finds, so a CLI somebody
/// else could replace is somebody else's keyboard. A file is passed over when
/// it (after following links) or the folder it sits in belongs to a third
/// account, or can be written by everyone. Owned by this account or by root is
/// the ordinary case and is taken.
///
/// This is about OTHER accounts. A program running as this account can replace
/// this account's own files, and nothing here claims otherwise.
#[cfg(unix)]
fn others_could_have_written(program: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let me = my_uid();
    let foreign = |at: &Path, is_folder: bool| match std::fs::metadata(at) {
        Ok(found) => {
            let owner = found.uid();
            // A sticky folder (/tmp) lets everyone add files and nobody replace
            // another's, so there it is the file's own owner that decides.
            let open = found.mode() & 0o002 != 0 && !(is_folder && found.mode() & 0o1000 != 0);
            (owner != me && owner != 0) || open
        }
        Err(_) => true,
    };
    let resolved = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
    foreign(&resolved, false) || resolved.parent().is_some_and(|folder| foreign(folder, true))
}

#[cfg(not(unix))]
fn others_could_have_written(_program: &Path) -> bool {
    false
}

/// The account this process runs as.
#[cfg(unix)]
fn my_uid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes nothing, cannot fail and touches no memory.
    unsafe { geteuid() }
}

/// The first entry on PATH that names an executable file.
///
/// `Command::new("passbook")` defers this to spawn time, which is fine when
/// there is nothing to fall back to. There is now, so the question has to be
/// answered before choosing.
fn on_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    // On Windows a bare name is resolved through PATHEXT, and the extension
    // that matters here is `.cmd`: that is what the shipped shims are, and
    // Rust will not spawn one without an explicit extension.
    #[cfg(windows)]
    let suffixes: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
        .split(';')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect();
    #[cfg(not(windows))]
    let suffixes: Vec<String> = vec![String::new()];

    for directory in std::env::split_paths(&path) {
        for suffix in &suffixes {
            let candidate = directory.join(format!("{program}{suffix}"));
            if candidate.is_file() && !others_could_have_written(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// The app's own interpreter, when this build carries one. Every release does (scripts/stage-runtime.py).
fn private_python(resources: &Path) -> Option<PathBuf> {
    let private = resources.join(if cfg!(windows) { "runtime/python.exe" } else { "runtime/bin/python3" });
    private.is_file().then_some(private)
}

/// The Python that runs the bundled modules: the app's own, or failing that one found on this machine.
///
/// A build with no interpreter of its own is a developer's (`cargo run`), or somebody's own packaging. On
/// Windows there is nothing else to find, which is how a release once opened on "program not found".
fn bundled_python(resources: &Path) -> Option<PathBuf> {
    if let Some(private) = private_python(resources) {
        return Some(private);
    }
    #[cfg(not(windows))]
    {
        // macOS and Linux always have one. Named in falling order of how
        // likely it is to be a real interpreter rather than a stub.
        for name in ["python3", "python"] {
            if let Some(found) = on_path(name) {
                return Some(found);
            }
        }
        let _ = resources;
    }
    None
}

/// Where Python may keep compiled copies of the bundled modules.
///
/// Python runs what it finds there without asking who put it there: a compiled
/// file whose header matches the source's size and time is loaded as that
/// source. This was `<temp>/passbook-pycache`, and on Linux `<temp>` is `/tmp`,
/// which every account can write to. Another account could make that folder
/// first and leave a compiled `passbook_cli` in it, and it would run as whoever
/// next opened this app, holding their vault password.
///
/// So the folder is under this account's own home, made for this account only,
/// and used only if it is still this account's and closed to everyone else.
/// (macOS and Windows hand each account its own temp folder, so this changes
/// where the cache is there, not who could reach it.)
fn pycache() -> Option<PathBuf> {
    let folder = home()?.join(".cache").join("passbook").join("pycache");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder);
        // `symlink_metadata`: a link planted where the folder should be is not the folder.
        let found = std::fs::symlink_metadata(&folder).ok()?;
        if !found.is_dir() || found.uid() != my_uid() {
            return None;
        }
        if found.mode() & 0o077 != 0 {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).ok()?;
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&folder).ok()?;
    }
    Some(folder)
}

/// Must this variable be kept from the app's own interpreter?
///
/// The window types the vault's password into the program it starts. That program is inside the signed app,
/// but what it loads is decided partly by its environment, and the environment of an app is something any
/// program running as the owner can set before the app starts (`launchctl setenv`, a login item, a wrapper).
/// So what could make the interpreter load code from somewhere else never reaches it: Python's own switches
/// (`PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, …), the loader's (`DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`,
/// `LD_LIBRARY_PATH`), and the launcher override macOS's framework Python reads.
///
/// In a release, PassBook's own switches are kept out too. Some of them turn a check off
/// (`PASSBOOK_RULES_CHECK`, `PASSBOOK_OWNER_CHECK`), name a program to run (`PASSBOOK_TAILSCALE_CLI`) or a
/// place to install from (`PASSBOOK_SOURCE`), and none is something the window needs from its surroundings.
/// `HIVE_HOME` and the workspace are not switches and still pass: they say which store, and a different
/// store is opened by this same code with its own vault.
fn unsafe_for_own_runtime(name: &str, release: bool) -> bool {
    let name = name.to_ascii_uppercase();
    name.starts_with("PYTHON") || name.starts_with("DYLD_") || name.starts_with("LD_")
        || name == "__PYVENV_LAUNCHER__"
        || (release && (name.starts_with("PASSBOOK_") || name.starts_with("HIVE_ENV_")))
}

/// Start the app's own interpreter with nothing from outside the app able to add code to it.
///
/// Beyond the variables that are removed, three are set, and every Python process the CLI starts in turn (the
/// broker above all, which holds the vault's key) inherits them:
///
///   * `PYTHONPATH` is the app's own `cli/` folder, so the modules are found without anything else being;
///   * `PYTHONSAFEPATH` keeps the current folder and the script's folder off the import path, so a file
///     named `json.py` wherever the app happened to be started is not what `import json` finds;
///   * `PYTHONNOUSERSITE` keeps the owner's own site-packages out, where a `usercustomize.py` or a `.pth`
///     file runs at every start of every Python that looks there.
fn seal_environment(command: &mut Command, modules: &Path) {
    for (name, _) in std::env::vars_os() {
        if unsafe_for_own_runtime(&name.to_string_lossy(), !cfg!(debug_assertions)) {
            command.env_remove(&name);
        }
    }
    command.env("PYTHONPATH", modules).env("PYTHONSAFEPATH", "1").env("PYTHONNOUSERSITE", "1");
}

/// The copy of the CLI carried inside this app, if it is there and runnable.
fn bundled_command() -> Option<Command> {
    command_from(RESOURCES.get()?)
}

/// `bundled_command`, for the app whose resources are at `resources`.
fn command_from(resources: &Path) -> Option<Command> {
    let entry = resources.join("cli/passbook_cli.py");
    if !entry.is_file() {
        return None;
    }
    let python = bundled_python(resources)?;
    let own = private_python(resources).is_some();
    let mut command = Command::new(python);
    command.arg(entry);
    if own {
        seal_environment(&mut command, &resources.join("cli"));
        // No cache folder at all. Python runs a compiled file from one if its header matches the source's size and
        // time, both of which anyone can read, so any program running as you could leave a `passbook_vault` there
        // and it would run here and in the service, with your password passing through. Seen working on
        // 2026-11-29 against this interpreter. The compiled files the app runs are made when it is built, checked
        // against each source by hash, and sealed inside it (scripts/stage-runtime.py), so nothing is written.
        command.env("PYTHONDONTWRITEBYTECODE", "1");
        return Some(command);
    }
    // A Python that is not the app's (a debug build, or a copy with no interpreter of its own): Python writes
    // `__pycache__` next to whatever it imports, which is inside the installed app, read-only under Program Files
    // and sealed on macOS. Somewhere else, then. This path protects nothing a program running as you could not
    // change anyway: the interpreter itself is theirs to replace.
    match pycache() {
        Some(folder) => command.env("PYTHONPYCACHEPREFIX", folder),
        // Nowhere private to keep one: compile each time instead of trusting
        // a folder somebody else could fill.
        None => command.env("PYTHONDONTWRITEBYTECODE", "1"),
    };
    Some(command)
}

/// The command line this window runs: its own, on its own interpreter.
///
/// The window types the vault's password into this program, and reads revealed values back from it. It used
/// to prefer the copy in the owner's home folder (`~/.local/bin/passbook`), then one on PATH, and only then
/// its own, run by whichever `python3` was found. Any program running as the owner can replace all three,
/// and the next sign-in in the window would have handed it the password (a review, 2026-11-29; Liam, asked
/// whether to bundle a runtime: "whatever is best for longterm"). The app's own copy and interpreter are
/// inside the signed bundle, which macOS will not let another program change without asking.
///
/// So a release runs those and nothing else. Two things follow, both deliberate:
///
///   * the window's command line is always the app's own version, whatever is installed for the terminal.
///     The page and the commands it calls can no longer drift apart;
///   * `PASSBOOK_CLI` names a stand-in only in a debug build, where the tests use it.
///
/// A build that carries no interpreter (a developer's `cargo run`) finds one the old way, in the old order.
/// Every variable `passbook_access.agent_runtime` reads (`AGENT_ENV_MARKERS` there;
/// tests/test_passbook_app_contract.py holds the two lists equal). This window is
/// driven by its owner, so nothing it runs may claim to be inside a coding agent:
/// started from an agent's shell it inherited `CLAUDECODE`, and every Allow its
/// owner pressed was refused as "a coding agent's own session" (2026-11-30).
const AGENT_ENV_MARKERS: [&str; 6] = [
    "PASSBOOK_AGENT", "CLAUDECODE", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
    "CURSOR_TRACE_ID", "GEMINI_CLI",
];

fn passbook_command() -> Command {
    let mut command = located_passbook_command();
    for name in AGENT_ENV_MARKERS {
        command.env_remove(name);
    }
    command
}

fn located_passbook_command() -> Command {
    // A release-mode test must never fall through to the user's installed CLI.
    #[cfg(test)]
    if let Some(script) = window_tests::CLI.with(|slot| slot.borrow().clone()) {
        return Command::new(script);
    }
    if cfg!(debug_assertions) {
        if let Ok(explicit) = std::env::var("PASSBOOK_CLI") {
            return Command::new(explicit);
        }
    }
    if let Some(own) = RESOURCES.get().filter(|resources| private_python(resources).is_some())
        .and_then(|resources| command_from(resources))
    {
        return own;
    }
    if let Some(installed) = home().map(|home| home.join(".local/bin/passbook")) {
        if installed.is_file() && !others_could_have_written(&installed) {
            return Command::new(installed);
        }
    }
    if let Some(found) = on_path("passbook") {
        // A `.cmd` cannot be executed directly; it is a script for the command
        // interpreter, and Rust stopped pretending otherwise in 1.77.
        #[cfg(windows)]
        if found.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("cmd")
            || ext.eq_ignore_ascii_case("bat"))
        {
            let mut command = Command::new("cmd");
            command.arg("/C").arg(found);
            return command;
        }
        return Command::new(found);
    }
    if let Some(bundled) = bundled_command() {
        return bundled;
    }
    // Nothing found. Returning the bare name keeps the failure honest: the
    // error the window shows names the thing that is missing.
    Command::new("passbook")
}

/// The command line the vault's device key may be handed to: the app's own, on the app's own interpreter.
///
/// `passbook_command` falls back to a copy in the owner's home folder or on PATH when the app carries no
/// interpreter. Any program running as the owner can replace those, and the key on its stdin opens every
/// credential, so a release has no fallback here: no interpreter of its own, no key leaves the keychain.
/// A debug build has no interpreter of its own and nothing worth keeping, and runs what the tests name.
fn key_command() -> Result<Command, String> {
    let own = RESOURCES.get().filter(|resources| private_python(resources).is_some())
        .and_then(|resources| command_from(resources));
    match own {
        Some(mut command) => {
            for name in AGENT_ENV_MARKERS {
                command.env_remove(name);
            }
            Ok(command)
        }
        None if cfg!(debug_assertions) => Ok(passbook_command()),
        None => Err("This copy of PassBook carries no runtime of its own, so it will not hand the vault's key \
                     to another program. Reinstall PassBook, or unlock with your password.".to_string()),
    }
}

/// Run `command` with `input` on its stdin, and return what it printed or what it complained of.
fn feed(mut command: Command, args: &[&str], input: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    {
        let stdin = child.stdin.as_mut().ok_or("Could not write to PassBook")?;
        stdin.write_all(input.as_bytes()).map_err(|error| format!("Could not write to PassBook: {error}"))?;
    }
    let output = child.wait_with_output().map_err(|error| format!("PassBook did not finish: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(if detail.is_empty() { "PassBook could not do that, and did not say why.".to_string() }
                   else { detail.to_string() });
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

// ── the device key this app keeps ─────────────────────────────────────────
//
// What Touch ID in this window opens the vault with. The key is made here, kept in a keychain item only this
// app may read (src/keychain.rs), and handed to the app's own command line on stdin when its owner has
// answered the prompt. `passbook signin --device` from any other program finds nothing to open the vault with.

/// The workspace a restart opens: the machine's own vault, whichever workspace the window is showing.
const ROOT_WORKSPACE: &str = "main";

struct DeviceFactor {
    id: String,
    in_app: bool,
    /// The owner's own key, still in the keystore: the one to move. A connected app's background access is a
    /// keystore factor too, with its own label, and stays where that app's connection expects it.
    movable: bool,
}

/// A workspace's device factors and who keeps each key. No key material: `passbook profile device --json`.
fn device_factors(workspace: &str) -> Result<Vec<DeviceFactor>, String> {
    let mut args = vec!["profile", "device", "--json"];
    if !workspace.is_empty() {
        args.push("--workspace");
        args.push(workspace);
    }
    let listed = run_json(&args)?;
    Ok(listed["factors"].as_array().map(|rows| rows.iter().filter_map(|row| {
        let id = row["id"].as_str()?.to_string();
        let in_app = row["holder"].as_str() == Some("app");
        Some(DeviceFactor { id, in_app, movable: !in_app && row["label"].as_str() == Some("this device") })
    }).collect()).unwrap_or_default())
}

fn with_workspace<'a>(mut args: Vec<&'a str>, workspace: &'a str) -> Vec<&'a str> {
    if !workspace.is_empty() {
        args.push("--workspace");
        args.push(workspace);
    }
    args
}

/// Open the vault with a key from this app's keychain item.
fn sign_in_with_key(factor: &str, key: &str, workspace: &str) -> Result<(), String> {
    let line = Zeroizing::new(format!("{factor} {key}\n"));
    feed(key_command()?, &with_workspace(vec!["signin", "--device-key-stdin"], workspace), line.as_str())
        .map(|_| ())
        .map_err(|why| {
            // A service started before this version does not know a key can be handed to it: it looks in the
            // keystore, finds nothing, and says so. The words are its own (passbook_vault.unlock_with_device).
            if why.contains("no device factor on this machine") {
                "PassBook's background service is from an older version and cannot take this Mac's key yet. \
                 Unlock with your password this once. Touch ID works after the service next restarts.".to_string()
            } else {
                why
            }
        })
}

/// Make a key, keep it, and have the vault wrapped under it. Returns the new factor's name and the key.
///
/// With a password, that is what proves the owner. With none, the vault is opened one last time with the
/// keystore copy this replaces (`--from-device`): anything could already do that, which is the reason to
/// replace it, and the copy is forgotten in the same step. The keychain item is written first, so a factor
/// never exists whose key is nowhere, and taken back if the vault did not accept it.
fn adopt_device_key(workspace: &str, password: Option<&str>, unattended: bool)
    -> Result<(String, Zeroizing<String>), String>
{
    let command = key_command()?;
    let factor = keychain::new_factor_id()?;
    let key = keychain::new_key()?;
    keychain::store(&factor, &key, unattended)?;
    let mut args = vec!["profile", "trust-device", "--yes", "--app-key"];
    args.push(if password.is_some() { "--password-stdin" } else { "--from-device" });
    let input = Zeroizing::new(match password {
        Some(password) => format!("{password}\n{factor} {}\n", key.as_str()),
        None => format!("{factor} {}\n", key.as_str()),
    });
    match feed(command, &with_workspace(args, workspace), input.as_str()) {
        Ok(printed) => {
            // The factors this one replaced. One of them may have been an earlier key of this app's.
            if let Ok(answer) = serde_json::from_str::<Value>(printed.trim()) {
                for retired in answer["retired"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    let _ = keychain::forget(retired);
                }
            }
            Ok((factor, key))
        }
        Err(why) => {
            let _ = keychain::forget(&factor);
            Err(why)
        }
    }
}

/// Whether a key in the keystore may be moved into this app now.
///
/// Not while the service's own login agent is what opens this Mac's vault at a restart: that agent reads the
/// keystore copy, and moving it would leave the next restart shut with nobody having chosen that. Turning
/// "open at restart" off and on in this window moves it.
fn may_move_keystore_key() -> bool {
    run_json(&["vault", "--json"]).map(|vault| vault["stay_open"]["agent"].as_str() != Some("service"))
        .unwrap_or(false)
}

/// Open `workspace` with its device factor, moving the key into this app on the way if it is not there yet.
/// The caller has already asked the person at the screen.
fn sign_in_with_device(workspace: &str) -> Result<(), String> {
    let legacy = || run(&with_workspace(vec!["signin", "--device"], workspace)).map(|_| ());
    if !keychain::available() {
        return legacy();
    }
    let factors = device_factors(workspace)?;
    let in_keystore = factors.iter().any(|factor| !factor.in_app);
    if let Some(own) = factors.iter().find(|factor| factor.in_app) {
        match keychain::read(&own.id, true)? {
            Some(held) => return sign_in_with_key(&own.id, &held.key, workspace),
            None => {
                // The vault names a key this Mac's keychain does not have: restored from a copy, or the item
                // was deleted. The factor opens nothing here, so it goes, and Touch ID can be turned on again.
                let _ = run(&with_workspace(
                    vec!["profile", "untrust-device", "--yes", "--factor", own.id.as_str()], workspace));
                if !in_keystore {
                    return Err("This Mac no longer has the key Touch ID opened this vault with. Unlock with \
                                your password, then turn Touch ID on again.".to_string());
                }
            }
        }
    }
    if !in_keystore {
        return Err("This vault has no device key on this Mac. Unlock with your password.".to_string());
    }
    if factors.iter().any(|factor| factor.movable) && may_move_keystore_key() {
        if let Ok((factor, key)) = adopt_device_key(workspace, None, false) {
            return sign_in_with_key(&factor, &key, workspace);
        }
    }
    // Could not be moved (or must not be yet): open it the way it opened before, and try again next time.
    legacy()
}

/// At start: move any device key still in the keystore into this app, without asking anything.
///
/// Nothing is opened by this and nothing is asked, so it does not wait for the next time the vault is locked:
/// until it has run, `security find-generic-password` still prints the key.
fn move_keystore_keys() {
    if !keychain::available() || key_command().is_err() || !may_move_keystore_key() {
        return;
    }
    let Ok(state) = run_json(&["state"]) else { return };
    let rows = state["catalog"]["workspace_rows"].as_array().cloned().unwrap_or_default();
    for row in rows {
        if row["device_holder"].as_str() != Some("keystore") {
            continue;
        }
        let Some(workspace) = row["id"].as_str() else { continue };
        let Ok(factors) = device_factors(workspace) else { continue };
        if factors.iter().any(|factor| factor.movable) {
            let _ = adopt_device_key(workspace, None, false);
        }
    }
}

/// `--open-vault`: this binary, started by the login agent, opening the vault with the key it keeps.
///
/// No window, and nothing on the screen: at login nobody is watching for a question. It runs only when the
/// owner turned "open at restart" on, which is written inside the keychain item's secret beside the key
/// (src/keychain.rs), so starting the app with this flag on a Mac where it is off opens nothing.
///
/// Returns whether this was such a run, so `main` can leave before Tauri starts.
fn opened_vault_at_login() -> bool {
    if !std::env::args().any(|argument| argument == "--open-vault") {
        return false;
    }
    // Tauri is not running to say where the resources are. In a bundle they sit beside the program's folder.
    if let Some(resources) = std::env::current_exe().ok()
        .and_then(|program| Some(program.parent()?.parent()?.join("Resources")))
    {
        let _ = RESOURCES.set(resources);
    }
    let outcome = (|| {
        let factors = device_factors(ROOT_WORKSPACE)?;
        let own = factors.iter().find(|factor| factor.in_app)
            .ok_or("PassBook keeps no key for this vault.")?;
        let held = keychain::read(&own.id, false)?.ok_or("PassBook's key for this vault is not in the keychain.")?;
        if !held.unattended {
            return Err("Opening at login is off for this vault.".to_string());
        }
        sign_in_with_key(&own.id, &held.key, ROOT_WORKSPACE)
    })();
    if let Err(why) = &outcome {
        eprintln!("{why}");
    }
    std::process::exit(i32::from(outcome.is_err()));
}

// Manual recovery and automatic migration share one switch. Only the latter
// waits for idle. The command runs in the newly installed app, so it always
// starts the service from the same bundle the window is using.
static SERVICE_SWITCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
static SERVICE_NOTE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn service_behind(running: &str, installed: &str) -> bool {
    let numbers = |v: &str| v.trim().split('.').map(str::parse::<u64>).collect::<Result<Vec<_>, _>>();
    matches!((numbers(running), numbers(installed)), (Ok(a), Ok(b)) if a < b)
}

fn schedule_service_update(app: tauri::AppHandle) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static SCHEDULED: AtomicBool = AtomicBool::new(false);
    if SCHEDULED.swap(true, Ordering::AcqRel) { return; }
    std::thread::spawn(move || {
        let version = app.package_info().version.to_string();
        loop {
            let (message, retry) = match bring_service_to(&app, &version) {
                Ok(None) => ("Waiting for active calls and approvals to finish.".to_string(), true),
                Ok(Some(result)) => (result, false),
                Err(why) => (format!("Service update pending. {why}"), true),
            };
            if let Ok(mut note) = SERVICE_NOTE.lock() {
                if *note != message {
                    *note = message.clone();
                    let _ = app.emit("passbook://service-update", &message);
                }
            }
            if !retry { break; }
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
        SCHEDULED.store(false, Ordering::Release);
    });
}

fn collector_marker(app: &tauri::AppHandle) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") { return None; }
    app.path().app_config_dir().ok().map(|dir| dir.join("pending-collector-refresh"))
}

fn queue_collector_refresh(app: &tauri::AppHandle) {
    if let Some(file) = collector_marker(app) {
        if let Some(dir) = file.parent() { let _ = std::fs::create_dir_all(dir); }
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let _ = std::fs::write(file, since.as_millis().to_string());
    }
}

fn bring_service_to(app: &tauri::AppHandle, version: &str) -> Result<Option<String>, String> {
    let Ok(_switch) = SERVICE_SWITCH.try_lock() else { return Ok(None) };
    let status = run_json(&["broker", "maintenance"])?;
    let running = status["version"].as_str().unwrap_or_default();
    if status["running"] == false && status["idle"] != true {
        return Err("Could not reach the background service.".into());
    }
    let mut note = String::new();
    if service_behind(running, version) {
        if collector_marker(app).is_some_and(|p| !p.exists()) { queue_collector_refresh(app); }
        if status["idle"] != true { return Ok(None); }
        let Some(pid) = status["pid"].as_u64() else { return Ok(None) };
        if !restart_service(Some(pid), version)? { return Ok(None); }
        queue_collector_refresh(app);
        note = "Background service updated.".into();
    }
    if let Some(message) = finish_collector_refresh(app, status["running"] == true)? {
        note = message;
    }
    Ok(Some(note))
}

// Called under SERVICE_SWITCH. launchd may have replaced the collector
// before the vault reopened. Check its parent, not just its health endpoint.
fn finish_collector_refresh(app: &tauri::AppHandle, running: bool) -> Result<Option<String>, String> {
    let Some(file) = collector_marker(app).filter(|p| p.is_file()) else { return Ok(None) };
    if !running {
        std::fs::remove_file(file).map_err(|e| e.to_string())?;
        return Ok(None);
    }
    let since = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let result = run_json(&["broker", "maintenance", "--refresh-since", &since])?;
    let message = match result["collector"].as_str() {
        Some("refreshed" | "current") => Some("The local collector is connected to PassBook.".into()),
        Some("off") => None,
        Some("standalone") => Some("The collector is running without a PassBook connection.".into()),
        Some("locked") => return Err("The collector will reconnect after sign-in.".into()),
        Some("busy") => return Err("The collector will reconnect when idle.".into()),
        _ => return Err("Could not verify the local collector. PassBook will retry.".into()),
    };
    std::fs::remove_file(file).map_err(|e| e.to_string())?;
    Ok(message)
}

#[test]
fn service_upgrade_only_when_older() {
    assert!(service_behind("1.10.9", "1.10.10"));
    assert!(!service_behind("1.10.11", "1.10.10"));
    assert!(!service_behind("1.10.10", "1.10.10"));
    assert!(!service_behind("", "1.10.10"));
}

/// Keep the owner's existing device-key and Touch ID requirements. A vault
/// that was locked stays locked. The window refreshes its lock state afterwards.
fn restart_service(when_idle: Option<u64>, version: &str) -> Result<bool, String> {
    let open: Vec<String> = run_json(&["vault", "--json"])
        .ok()
        .filter(|vault| vault["unlocked"].as_bool().unwrap_or(false))
        .map(|vault| {
            let listed: Vec<String> = vault["unlocked_workspaces"].as_array().map(|rows| rows.iter()
                .filter_map(|row| row.as_str().map(str::to_string).or_else(|| row["id"].as_str().map(str::to_string)))
                .collect()).unwrap_or_default();
            if listed.is_empty() { vec![ROOT_WORKSPACE.to_string()] } else { listed }
        })
        .unwrap_or_default();
    if let Some(pid) = when_idle {
        std::thread::sleep(std::time::Duration::from_secs(1));
        if run(&["broker", "restart", "--when-idle", &pid.to_string()])?.trim() == "busy" {
            return Ok(false);
        }
    } else {
        run(&["broker", "restart"])?;
    }
    let fresh = run_json(&["broker", "maintenance"])?;
    if fresh["running"] != true || (!cfg!(debug_assertions) && fresh["version"] != version) {
        return Err("The new service did not report the installed version.".into());
    }
    for workspace in &open {
        let silently = keychain::available()
            && device_factors(workspace).ok()
                .and_then(|factors| factors.into_iter().find(|factor| factor.in_app))
                .and_then(|own| keychain::read(&own.id, false).ok().flatten().filter(|held| held.unattended)
                    .map(|held| (own.id, held)))
                .map(|(id, held)| sign_in_with_key(&id, &held.key, workspace).is_ok())
                .unwrap_or(false);
        if !silently { let _ = sign_in_with_device(workspace); }
    }
    Ok(true)
}

/// Run a PassBook subcommand and return its stdout.
///
/// A failure is returned as an error string rather than swallowed: a management
/// surface that silently shows stale state is worse than one that says it could
/// not reach the thing it manages.
fn run(args: &[&str]) -> Result<String, String> {
    let output = passbook_command()
        .args(args)
        .output()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(if detail.is_empty() {
            format!("PassBook exited with status {}", output.status)
        } else {
            detail.to_string()
        });
    }
    settle_rules(&String::from_utf8_lossy(&output.stderr));
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

// ── the rules in force, and proof of the owner ────────────────────────────
//
// While the vault is open, a change to the policy is a proposal until its owner puts it in force with the
// vault's password (passbook_rules.py). The window is where most rules are changed, and asking for the password
// at every toggle would teach people to stop reading the box. So after one password the broker hands back a
// ticket that stands in for it for fifteen minutes, and this process keeps it.
//
// It is kept here and nowhere else: not in the page, where a script that got in could read it, not in a file or
// an environment variable, where any program running as the owner could. It reaches the CLI on stdin.
static OWNER_TICKET: std::sync::Mutex<Option<Zeroizing<String>>> = std::sync::Mutex::new(None);

fn owner_ticket() -> Option<Zeroizing<String>> {
    OWNER_TICKET.lock().ok().and_then(|held| held.clone())
}

/// The digest of the change a command left waiting, from the line the CLI writes for this (`_settle_rules`).
fn waiting_change(stderr: &str) -> Option<&str> {
    stderr.lines().find_map(|line| line.trim().strip_prefix("@rules-pending "))
        .map(str::trim)
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A command this window just ran left a change to the rules waiting: put exactly that change in force, if
/// this window holds a ticket. Without one nothing happens here, and the page asks for the password.
///
/// `--expect` names the change by its digest, so a ticket never puts in force anything but what this
/// command wrote: if the file changed again in between, the broker refuses and the page shows what is there.
fn settle_rules(stderr: &str) {
    let (Some(digest), Some(ticket)) = (waiting_change(stderr), owner_ticket()) else { return };
    let line = Zeroizing::new(format!("{}\n", ticket.as_str()));
    let ran = run_with_stdin(&["policy", "--accept", "--ticket-stdin", "--expect", digest, "--json"], line.as_str());
    let refused = match ran {
        Ok((_, out, _)) => serde_json::from_str::<Value>(&out).ok()
            .is_some_and(|answer| answer.get("code").and_then(Value::as_str) == Some("owner-required")),
        Err(_) => false,
    };
    if refused {
        // It ran out. Forget it, and let the page ask.
        if let Ok(mut held) = OWNER_TICKET.lock() { *held = None; }
    }
}

/// Does this window hold a ticket? The page asks so it knows whether to draw a password box. Never the ticket.
#[tauri::command(async)]
fn rules_ticket() -> bool {
    owner_ticket().is_some()
}

/// Put the waiting change in force: with this window's ticket when it holds one and no password was typed,
/// otherwise with the password, which also earns the ticket for what follows.
#[tauri::command(async)]
fn rules_confirm(password: String, expect: String) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    if !is_digest(&expect) {
        return Err("That change is no longer the one waiting. Look at what is there now.".into());
    }
    let (args, line): (Vec<&str>, Zeroizing<String>) = match (password.is_empty(), owner_ticket()) {
        (true, Some(ticket)) => (vec!["policy", "--accept", "--ticket-stdin", "--expect", expect.as_str(), "--json"],
                                 Zeroizing::new(format!("{}\n", ticket.as_str()))),
        (true, None) => return Err("Type your PassBook password to approve the change.".into()),
        (false, _) => (vec!["policy", "--accept", "--password-stdin", "--want-ticket", "--expect", expect.as_str(), "--json"],
                       Zeroizing::new(format!("{}\n", password.as_str()))),
    };
    put_rules_in_force(&args, line.as_str())
}

/// The same, with a passkey the page has just exercised: its PRF output opens the vault in the broker, as
/// for sign-in. Reached only where the page can run the ceremony (`passkeysPossible`), as pairing is.
#[tauri::command(async)]
fn rules_confirm_passkey(credential_id: String, prf_secret: String, expect: String) -> Result<Value, String> {
    let prf_secret = Zeroizing::new(prf_secret);
    if !is_digest(&expect) {
        return Err("That change is no longer the one waiting. Look at what is there now.".into());
    }
    if credential_id.trim().is_empty() || prf_secret.trim().is_empty() {
        return Err("That passkey returned nothing to approve with.".into());
    }
    let line = Zeroizing::new(format!("{}\n", prf_secret.trim()));
    put_rules_in_force(&["policy", "--accept", "--passkey", credential_id.trim(), "--want-ticket",
                         "--expect", expect.as_str(), "--json"], line.as_str())
}

/// The same, with Touch ID, asked here before anything is run. The broker cannot see the prompt; it takes
/// `--touch-id` only from a command this signed app started itself (passbook_broker `_owner_proof`), the
/// footing a standing approval given in this window already stands on (`resolve`).
#[tauri::command(async)]
async fn rules_confirm_touch_id(expect: String) -> Result<Value, String> {
    if !is_digest(&expect) {
        return Err("That change is no longer the one waiting. Look at what is there now.".into());
    }
    if !passbook_biometric::status().available {
        return Err("Touch ID is not available on this Mac. Type your PassBook password to approve the change.".into());
    }
    tauri::async_runtime::spawn_blocking(|| passbook_biometric::authenticate("change the rules your keys are used by"))
        .await
        .map_err(|error| format!("Could not wait for {error}"))??;
    tauri::async_runtime::spawn_blocking(move || {
        put_rules_in_force(&["policy", "--accept", "--touch-id", "--want-ticket", "--expect", expect.as_str(), "--json"], "")
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))?
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Run one `policy --accept`, keep the ticket it earns on this side, and hand the page the new state.
fn put_rules_in_force(args: &[&str], line: &str) -> Result<Value, String> {
    let (_, out, complaint) = run_with_stdin(args, line)?;
    let mut answer: Value = serde_json::from_str(&out)
        .map_err(|_| if complaint.is_empty() { "PassBook did not answer.".to_string() } else { complaint })?;
    // The ticket stays on this side. The page learns only that the change is in force.
    if let Some(ticket) = answer.as_object_mut().and_then(|fields| fields.remove("ticket")) {
        if let (Some(text), Ok(mut held)) = (ticket.as_str(), OWNER_TICKET.lock()) {
            *held = Some(Zeroizing::new(text.to_string()));
        }
    }
    if answer.get("ok").and_then(Value::as_bool) != Some(true) {
        if answer.get("code").and_then(Value::as_str) == Some("owner-required") {
            if let Ok(mut held) = OWNER_TICKET.lock() { *held = None; }
        }
        return Err(answer.get("error").and_then(Value::as_str).unwrap_or("Not approved.").to_string());
    }
    state()
}

/// Throw the waiting change away. The rules in force stay as they are, so this asks for nothing.
#[tauri::command(async)]
fn rules_discard() -> Result<Value, String> {
    run_json(&["policy", "--discard", "--json"])?;
    state()
}

/// `run`, for the calls whose output is a credential.
///
/// The difference is the whole reason it exists: `run` leaves the value in a
/// `Vec<u8>` from `Command::output`, then in a `String::from_utf8_lossy` copy,
/// then in the `to_string` after it, and none of the three are overwritten when
/// they drop. That was invisible while the value was on its way to the webview
/// — which could not erase anything either — and became worth fixing the moment
/// this side started being the only side that holds it.
///
/// Both intermediates are wrapped, so the bytes are overwritten on the way out
/// whatever this returns.
fn run_secret(args: &[&str]) -> Result<Zeroizing<String>, String> {
    let output = passbook_command()
        .args(args)
        .output()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(if detail.is_empty() {
            format!("PassBook exited with status {}", output.status)
        } else {
            detail.to_string()
        });
    }
    Ok(Zeroizing::new(String::from_utf8_lossy(&stdout).trim_end_matches('\n').to_string()))
}

fn run_json(args: &[&str]) -> Result<Value, String> {
    let raw = run(args)?;
    serde_json::from_str(&raw).map_err(|error| format!("PassBook returned something unreadable: {error}"))
}

// ── what the window asks for ───────────────────────────────────────────────

// Every command here is `(async)`, and none of them are `async fn`.
//
// That combination is deliberate and it is the difference between a window that
// responds and one that does not. A bare `#[tauri::command(async)]` is dispatched on
// the main thread; every command in this file shells out to the PassBook CLI,
// so each one froze the webview for the length of a Python start plus whatever
// it asked for — around 200ms for a reveal. The spinner added for that wait
// could never be drawn, because the thread that would have drawn it was the
// thread doing the waiting, and CSS animation stops with it.
//
// `(async)` on a sync function runs it on Tauri's blocking pool instead
// (`sync_threadpool` in the macro). Nothing here becomes `async fn`: these are
// blocking subprocess calls, and an `async fn` full of blocking work would move
// the jam onto the async runtime rather than removing it.

#[tauri::command(async)]
fn sync_live() -> Result<Value, String> {
    run_json(&["sync", "--live", "--apply", "--json"])
}

#[tauri::command(async)]
fn request_queue(app: tauri::AppHandle) -> Result<Value, String> {
    let queue = run_json(&["approve", "--json", "--with-sync"])?;
    // The notch draws from what the window read, so the queue is read once for both (notch.rs).
    let _ = app.emit_to(notch::LABEL, "passbook://queue", &queue);
    Ok(queue)
}

/// `waiting` requests are in the queue and `unseen` of them have not been looked at: say so in a way macOS
/// does not mute (attention.rs). `forward` is the page saying one has gone unseen long enough to put the
/// window in front.
#[tauri::command(async)]
fn request_attention(app: tauri::AppHandle, waiting: u32, unseen: u32, forward: bool) {
    attention::set(&app, waiting, unseen, forward);
}

#[tauri::command(async)]
fn state() -> Result<Value, String> {
    run_json(&["state"])
}

#[tauri::command(async)]
fn set_reads(mode: String) -> Result<Value, String> {
    // The one switch that changes what every caller on the machine gets, so it
    // is its own command rather than a flag on `set_mode`: "does this change
    // who may read anything?" stays answerable by reading the name.
    if mode != "open" && mode != "sealed" {
        return Err("reads are either open or sealed".into());
    }
    run(&["policy", "--reads", mode.as_str()])?;
    state()
}

#[tauri::command(async)]
fn set_mode(app: String, key: String, mode: String) -> Result<Value, String> {
    let mut args = vec!["policy", "--mode", mode.as_str()];
    if !app.is_empty() {
        args.extend_from_slice(&["--app", app.as_str()]);
    }
    if !key.is_empty() {
        args.extend_from_slice(&["--key", key.as_str()]);
    }
    run(&args)?;
    state()
}

/// Whether an agent's own chat may answer a request: never, or once for the
/// command it shows. Anything longer is answered in this window. One setting
/// for the whole store. "short" and "full" are older names for "once".
#[tauri::command(async)]
fn set_chat_answers(mode: String) -> Result<Value, String> {
    if !matches!(mode.as_str(), "off" | "once" | "short" | "full") {
        return Err("That is not a setting for answering in chat.".into());
    }
    run(&["policy", "--chat", mode.as_str()])?;
    state()
}

#[tauri::command(async)]
fn unlock(duration: String, reason: String) -> Result<Value, String> {
    run(&["unlock", "--for", duration.as_str(), "--reason", reason.as_str()])?;
    state()
}

#[tauri::command(async)]
fn lock(id: Option<String>) -> Result<Value, String> {
    // One grant, when the row it was pressed on names it: ending "Claude Code may
    // use this key for a month" must not also end everything else that is open.
    if let Some(id) = id.as_deref().map(str::trim).filter(|id| !id.is_empty()) {
        if !id.chars().all(|c| c.is_ascii_hexdigit()) || id.len() > 32 {
            return Err("That is not something PassBook can end.".into());
        }
        run(&["lock", id])?;
        return state();
    }
    // Whatever is on screen was decrypted before the lock and would outlive it
    // by up to the hold. A lock that leaves a readable value behind it is the
    // kind of thing this app has already been wrong about once: the sidebar
    // said "Vault locked" while the eye icon beside every key still worked.
    veil::forget_all();
    run(&["lock"])?;
    state()
}

/// Said when a request is allowed on a device without Touch ID and no password was typed.
/// The page matches on its start to draw the password box, so the words are fixed.
const NEEDS_PASSWORD: &str = "Type your PassBook password to allow this.";

/// Answer a waiting request from the window. What an Allow has to prove, and what Touch ID says, are decided in
/// answer.rs, for this window and for the apps that hand a request over alike: from the service's own list, never
/// from what the page said about the request.
#[tauri::command(async)]
async fn resolve(id: String, approve: bool, remember: String, password: Option<String>) -> Result<Value, String> {
    let password = Zeroizing::new(password.unwrap_or_default());
    let mut proved_by_password = false;
    if approve {
        let (asked, span) = (id.clone(), remember.clone());
        let (proof, prompt) = tauri::async_runtime::spawn_blocking(move || {
            state().map(|snapshot| answer::owner_check(&snapshot, &asked, &span, passbook_biometric::status().available))
        })
        .await
        .map_err(|error| format!("Could not wait for {error}"))??
        .ok_or("That request is not waiting any more.")?;
        match proof {
            answer::Proof::TouchId => {
                tauri::async_runtime::spawn_blocking(move || passbook_biometric::authenticate(&prompt))
                    .await
                    .map_err(|error| format!("Could not wait for {error}"))??;
            }
            answer::Proof::Password if password.is_empty() => return Err(NEEDS_PASSWORD.into()),
            answer::Proof::Password => proved_by_password = true,
            answer::Proof::Press => {}
        }
    }
    // `--by window` is recorded beside the answer, so the record says where it was given.
    let mut args = vec!["approve", id.as_str(), "--by", "PassBook window"];
    if !approve {
        args.push("--deny");
    } else if !remember.is_empty() {
        args.extend_from_slice(&["--for", remember.as_str()]);
    }
    if proved_by_password {
        // Checked by the broker against the vault, not here: a wrong one is refused there and recorded.
        args.push("--password-stdin");
        run_with_password(&args, password.as_str())?;
    } else {
        run(&args)?;
    }
    state()
}

#[tauri::command(async)]
fn broker(app: tauri::AppHandle, action: String) -> Result<Value, String> {
    match action.as_str() {
        "start" => run(&["broker", "start"])?,
        "stop" => run(&["broker", "stop"])?,
        "restart" => {
            let _switch = SERVICE_SWITCH.lock().map_err(|_| "Could not restart the service.")?;
            restart_service(None, &app.package_info().version.to_string())?;
            queue_collector_refresh(&app);
            let result = finish_collector_refresh(&app, true);
            drop(_switch);
            let note = result.unwrap_or_else(|message| {
                schedule_service_update(app.clone());
                Some(message)
            });
            let mut next = state()?;
            next["collectorNote"] = serde_json::json!(note);
            return Ok(next);
        }
        "finish-update" => {
            schedule_service_update(app);
            String::new()
        }
        _ => return Err("Unknown broker action".into()),
    };
    state()
}

#[tauri::command(async)]
fn revoke(did: String) -> Result<Value, String> {
    run(&["link", "revoke", did.as_str()])?;
    state()
}

// ── adding a computer (`passbook join`) ───────────────────────────────────
//
// The window chooses what the new machine gets and shows the one line to run there; the CLI makes
// the invite, answers the join, and keeps the machine current. Names only cross here: an invite
// carries no credential, and `link complete` seals the keys to the joining machine itself.

#[tauri::command(async)]
fn link_choices() -> Result<Value, String> {
    run_json(&["link", "choices"])
}

/// Each list becomes repeated flags. Names arrive as separate arguments, never through a shell.
fn invite_args(selection: &Value, advanced: &Value) -> Vec<String> {
    let mut args: Vec<String> = ["link", "invite", "--json", "--no-wait"].iter().map(|s| s.to_string()).collect();
    args.extend(selection_flags(selection, advanced));
    args
}

/// What an invite carries, as flags: which keys, and the limits that travel with them. `link invite`
/// (a computer) and `team invite` (a person) take the same ones, so both are built from this.
fn selection_flags(selection: &Value, advanced: &Value) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    if selection.get("all").and_then(Value::as_bool).unwrap_or(false) {
        args.push("--all".into());
    }
    let lists = [(selection, "keys", "--keys"), (selection, "groups", "--group"), (selection, "projects", "--project"),
                 (selection, "umbrellas", "--umbrella"), (advanced, "hosts", "--host"), (advanced, "commands", "--command"),
                 (advanced, "apps", "--app")];
    for (source, field, flag) in lists {
        let items: Vec<String> = source.get(field).and_then(Value::as_array).map(|items| items.iter()
            .filter_map(Value::as_str).map(str::trim).filter(|item| !item.is_empty() && !item.starts_with('-'))
            .map(str::to_string).collect()).unwrap_or_default();
        if !items.is_empty() {
            args.push(flag.into());
            args.extend(items);
        }
    }
    if let Some(days) = advanced.get("days").and_then(Value::as_u64) {
        args.push("--days".into());
        args.push(days.clamp(1, 365).to_string());
    }
    if advanced.get("fixed").and_then(Value::as_bool).unwrap_or(false) {
        args.push("--fixed".into());
    }
    args
}

#[tauri::command(async)]
fn link_invite(selection: Value, advanced: Value) -> Result<Value, String> {
    let args = invite_args(&selection, &advanced);
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_json(&borrowed)
}

#[tauri::command(async)]
fn link_complete() -> Result<Value, String> {
    run_json(&["link", "complete", "--json"])
}

#[tauri::command(async)]
fn link_cancel(id: String) -> Result<Value, String> {
    run(&["link", "cancel", id.as_str()])?;
    Ok(Value::Bool(true))
}

/// Keeps joined machines current; the window calls it on its ten-minute tick.
#[tauri::command(async)]
fn link_refresh() -> Result<Value, String> {
    run_json(&["link", "refresh", "--json"])
}

// ── giving an agent access (`passbook agent`) ─────────────────────────────
//
// The window makes a one-time message for an agent, waits while the agent pairs with it, shows the
// three numbers, and saves the agent once its owner has picked the one the agent shows and proved
// they are here. The handshake is the CLI's (`passbook agent ...`): every call here is one command,
// with its arguments checked first and passed as separate arguments, never through a shell. The
// message is a secret for its fifteen minutes, so it goes to the page to be copied and is kept
// nowhere on this side.
//
// These answer with the command's own `--json`, including when it says no (`{ok: false, code}`), so
// the page can tell a wrong number from a broken relay.

/// The number an agent shows its owner: two digits.
fn is_pair_number(number: u32) -> bool {
    (10..=99).contains(&number)
}

/// Who a paired agent is: `did:key:z` and its base58 key.
fn is_agent_did(did: &str) -> bool {
    did.strip_prefix("did:key:z").is_some_and(|rest| {
        (40..=60).contains(&rest.len())
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
    })
}

/// `passbook agent <action> ... --json`, read whether it said yes or no.
fn agent_json(args: &[&str], input: &str) -> Result<Value, String> {
    json_or_complaint(run_with_stdin(args, input)?)
}

/// What `--keys` is given: `all`, or only the keys named.
fn chosen_keys(keys: &[String]) -> Result<String, String> {
    let names: Vec<&str> = keys.iter().map(|name| name.trim()).filter(|name| !name.is_empty()).collect();
    if let Some(bad) = names.iter().find(|name| !is_key_name(name)) {
        return Err(format!("{bad} is not the name of a key."));
    }
    Ok(if names.is_empty() { "all".to_string() } else { names.join(",") })
}

/// A message for an agent, for every key or only the keys named.
#[tauri::command(async)]
fn agent_invite(keys: Vec<String>) -> Result<Value, String> {
    let chosen = chosen_keys(&keys)?;
    agent_json(&["agent", "invite", "--keys", chosen.as_str(), "--json"], "")
}

/// Where Claude or ChatGPT adds PassBook, opened in the browser if asked. The command line holds the addresses, so the
/// page here can open these two and nothing else.
#[tauri::command(async)]
fn agent_app(app: String, open: bool) -> Result<Value, String> {
    if app != "claude" && app != "chatgpt" {
        return Err("Which app?".into());
    }
    let mut args = vec!["agent", "app", app.as_str(), "--json"];
    if open { args.push("--open"); }
    agent_json(&args, "")
}

/// The PassBook plugin's request to connect, if a link just brought one: which app, and where its answer goes.
#[tauri::command(async)]
fn pending_agent_connect() -> Result<Option<Value>, String> { plugin::take() }

/// Answer it with these keys (none named is all). What follows is `agent_invite_status`, as for a message.
#[tauri::command(async)]
fn agent_connect(request_id: String, relay: String, keys: Vec<String>) -> Result<Value, String> {
    if !is_relay_id(request_id.trim()) || !relay.starts_with("https://") {
        return Err("Which request?".into());
    }
    let chosen = chosen_keys(&keys)?;
    agent_json(&["agent", "connect", request_id.trim(), "--relay", relay.trim(), "--keys", chosen.as_str(), "--json"], "")
}

/// Where a message stands. Asking also moves the handshake on, so the page asks every second and a half.
#[tauri::command(async)]
fn agent_invite_status(invite_id: String) -> Result<Value, String> {
    if !is_relay_id(invite_id.trim()) {
        return Err("Which request?".into());
    }
    agent_json(&["agent", "invite-status", invite_id.trim(), "--json"], "")
}

/// Turn the agent away: "Don't allow", or a number that is not the one it shows.
#[tauri::command(async)]
fn agent_decline(invite_id: String) -> Result<Value, String> {
    if !is_relay_id(invite_id.trim()) {
        return Err("Which request?".into());
    }
    agent_json(&["agent", "decline", invite_id.trim(), "--json"], "")
}

/// Is the tapped number the one the agent shows? A wrong one ends the pairing in the command line.
#[tauri::command(async)]
fn agent_check(invite_id: String, number: u32) -> Result<Value, String> {
    if !is_relay_id(invite_id.trim()) || !is_pair_number(number) {
        return Err("Which request?".into());
    }
    let number = number.to_string();
    agent_json(&["agent", "check", invite_id.trim(), "--number", &number, "--json"], "")
}

/// Take the message back before any agent used it.
#[tauri::command(async)]
fn agent_cancel(invite_id: String) -> Result<Value, String> {
    if !is_relay_id(invite_id.trim()) {
        return Err("Which request?".into());
    }
    agent_json(&["agent", "cancel", invite_id.trim(), "--json"], "")
}

/// Save the agent, after Touch ID. The prompt names the agent as the CLI has it, not as the page says,
/// and nothing is asked unless that request is the one waiting for a number. `approve` is run as this
/// app's own child, which is what the service checks before it takes the presence check as given.
#[tauri::command(async)]
async fn agent_approve(invite_id: String, number: u32) -> Result<Value, String> {
    let invite_id = invite_id.trim().to_string();
    if !is_relay_id(&invite_id) || !is_pair_number(number) {
        return Err("Which request?".into());
    }
    if !passbook_biometric::status().available {
        return Err("Touch ID is not available on this Mac. Use your password instead.".into());
    }
    let asked = invite_id.clone();
    let waiting = tauri::async_runtime::spawn_blocking(move || {
        agent_json(&["agent", "invite-status", asked.as_str(), "--json"], "")
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))??;
    if waiting["status"].as_str() != Some("matching") {
        return Err("This request is no longer waiting for a number. Start again.".into());
    }
    let name = answer::clean(waiting["agentName"].as_str().unwrap_or(""), 120);
    let prompt = if name.is_empty() { "let an agent use your keys".to_string() }
                 else { format!("let {name} use your keys") };
    tauri::async_runtime::spawn_blocking(move || passbook_biometric::authenticate(&prompt))
        .await
        .map_err(|error| format!("Could not wait for {error}"))??;
    tauri::async_runtime::spawn_blocking(move || {
        let number = number.to_string();
        agent_json(&["agent", "approve", invite_id.as_str(), "--number", number.as_str(), "--json"], "")
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))?
}

/// The same, proved with the vault's password instead. It reaches the CLI on stdin, never an argument.
#[tauri::command(async)]
fn agent_approve_password(invite_id: String, number: u32, password: String) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    let invite_id = invite_id.trim();
    if !is_relay_id(invite_id) || !is_pair_number(number) {
        return Err("Which request?".into());
    }
    if password.is_empty() {
        return Err("Type your PassBook password to allow this.".into());
    }
    let line = Zeroizing::new(format!("{}\n", password.as_str()));
    let number = number.to_string();
    agent_json(&["agent", "approve", invite_id, "--number", number.as_str(), "--password-stdin", "--json"],
               line.as_str())
}

// ── sharing one key with an agent ─────────────────────────────────────────
//
// The owner's yes comes first here, so everything `agent_approve` holds to is held to before the message exists:
// Touch ID (or the password) names the key and how long, and only then is `agent share` run, as this app's own
// child, which is what the service checks. The message goes straight to the clipboard, marked as a secret.

/// How long a key may be shared for, and how Touch ID says it. Nothing else is passed on.
fn share_span(span: &str) -> Option<&'static str> {
    match span {
        "once" => Some("for one request"),
        "1h" => Some("for 1 hour"),
        "24h" => Some("for 1 day"),
        "7d" => Some("for 1 week"),
        "30d" => Some("for 1 month"),
        "forever" => Some("until you end it"),
        _ => None,
    }
}

/// Put a share's message on the clipboard and say so in the answer. The page shows the message when it could not.
fn share_made(app: &tauri::AppHandle, mut answer: Value) -> Value {
    let message = answer["message"].as_str().unwrap_or("").to_string();
    if answer["ok"].as_bool() != Some(true) || message.is_empty() {
        return answer;
    }
    #[cfg(target_os = "macos")]
    let copied = {
        let _ = app;
        match pasteboard::put(&message) {
            Some(change) => {
                std::thread::spawn(move || {
                    // As long as its code is good for, and only if nothing was copied since.
                    std::thread::sleep(std::time::Duration::from_secs(15 * 60));
                    pasteboard::clear_if_unchanged(change);
                });
                true
            }
            None => false,
        }
    };
    #[cfg(not(target_os = "macos"))]
    let copied = {
        use tauri_plugin_clipboard_manager::ClipboardExt;
        app.clipboard().write_text(message).is_ok()
    };
    answer["copied"] = Value::Bool(copied);
    answer
}

/// Share a key for a while, after Touch ID.
#[tauri::command(async)]
async fn agent_share(app: tauri::AppHandle, key: String, span: String) -> Result<Value, String> {
    let (key, span) = (key.trim().to_string(), span.trim().to_string());
    if !is_key_name(&key) {
        return Err("Choose a valid key.".into());
    }
    let how_long = share_span(&span).ok_or("Choose how long to share it for.")?;
    if !passbook_biometric::status().available {
        return Err("Touch ID is not available on this Mac. Use your password instead.".into());
    }
    let prompt = format!("let an agent use {key} {how_long}");
    tauri::async_runtime::spawn_blocking(move || {
        passbook_biometric::authenticate(&prompt)?;
        let answer = agent_json(&["agent", "share", key.as_str(), "--for", span.as_str(), "--json"], "")?;
        Ok(share_made(&app, answer))
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))?
}

/// The same, proved with the vault's password instead. It reaches the CLI on stdin, never an argument.
#[tauri::command(async)]
fn agent_share_password(app: tauri::AppHandle, key: String, span: String, password: String) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    let (key, span) = (key.trim(), span.trim());
    if !is_key_name(key) {
        return Err("Choose a valid key.".into());
    }
    share_span(span).ok_or("Choose how long to share it for.")?;
    if password.is_empty() {
        return Err("Type your PassBook password to share this.".into());
    }
    let line = Zeroizing::new(format!("{}\n", password.as_str()));
    let answer = agent_json(&["agent", "share", key, "--for", span, "--password-stdin", "--json"], line.as_str())?;
    Ok(share_made(&app, answer))
}

/// Has an agent used the message yet, and which.
#[tauri::command(async)]
fn agent_share_status(invite_id: String) -> Result<Value, String> {
    if !is_relay_id(invite_id.trim()) {
        return Err("Which share?".into());
    }
    agent_json(&["agent", "share-status", invite_id.trim(), "--json"], "")
}

/// Take the message back before any agent used it.
#[tauri::command(async)]
fn agent_share_cancel(invite_id: String) -> Result<Value, String> {
    if !is_relay_id(invite_id.trim()) {
        return Err("Which share?".into());
    }
    agent_json(&["agent", "share-cancel", invite_id.trim(), "--json"], "")
}

/// The agents paired with this PassBook: names, keys and times, never a value.
#[tauri::command(async)]
fn agent_list() -> Result<Value, String> {
    agent_json(&["agent", "list", "--json"], "")
}

/// End one agent's access.
#[tauri::command(async)]
fn agent_end(did: String) -> Result<Value, String> {
    if !is_agent_did(did.trim()) {
        return Err("Which agent?".into());
    }
    agent_json(&["agent", "end", did.trim(), "--json"], "")
}

#[cfg(test)]
mod invite_tests {
    use super::invite_args;
    use serde_json::json;

    #[test]
    fn a_selection_becomes_flags_and_nothing_can_pass_for_one() {
        let args = invite_args(&json!({"groups": ["AI", " "], "keys": ["--all", "OPENAI_API_KEY"]}),
                               &json!({"hosts": ["api.openai.com"], "days": 900, "fixed": true}));
        assert_eq!(args, ["link", "invite", "--json", "--no-wait", "--keys", "OPENAI_API_KEY", "--group", "AI",
                          "--host", "api.openai.com", "--days", "365", "--fixed"]);
    }
}

// ── plans, the backup on the relay, a phone, and people ───────────────────
//
// The relay sells what is beyond the free plan: more computers, an encrypted backup it keeps, answering
// requests from a phone, and sharing keys with other people. Every command below is the CLI's own
// (`passbook plan`, `backup`, `phone`, `team`) and returns what it printed. Nothing here opens an
// address: paying and billing happen in the person's browser, which the CLI opens, the way
// `balances open` does. A passphrase reaches the CLI on stdin and never as an argument.
//
// What the window sends is checked before it becomes an argument, and anything that is not a flag goes
// after `--`: an id is 22 URL-safe characters, and one of those can begin with a dash.

fn url_safe(text: &str, least: usize, most: usize) -> bool {
    (least..=most).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// An id the relay made, for a backup, a phone or an invite.
fn is_relay_id(id: &str) -> bool {
    url_safe(id, 22, 22)
}

/// Who a person is to PassBook: `did:key:z` and the letters and digits after it.
fn is_member_did(did: &str) -> bool {
    did.strip_prefix("did:key:z")
        .is_some_and(|rest| (1..=128).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The code a backup is restored with on a machine that has nothing: `pbb1.<id>.<secret>`, and
/// sometimes a fourth part naming the relay.
fn is_backup_code(code: &str) -> bool {
    let parts: Vec<&str> = code.split('.').collect();
    matches!(parts.len(), 3 | 4)
        && parts[0] == "pbb1"
        && is_relay_id(parts[1])
        && url_safe(parts[2], 20, 64)
        && parts.get(3).map_or(true, |tail| url_safe(tail, 4, 200))
}

/// Run a command that reads a passphrase from stdin and answers in JSON.
///
/// The passphrase is one line on stdin, like a vault password, and the copy made to add the line
/// ending is overwritten on the way out.
fn run_json_with_passphrase(args: &[&str], passphrase: &str) -> Result<Value, String> {
    let line = Zeroizing::new(format!("{passphrase}\n"));
    let (worked, printed, complaint) = run_with_stdin(args, line.as_str())?;
    if !worked {
        return Err(if complaint.is_empty() {
            "PassBook could not do that, and did not say why.".to_string()
        } else {
            complaint
        });
    }
    serde_json::from_str(printed.trim()).map_err(|error| format!("PassBook returned something unreadable: {error}"))
}

/// The plan this PassBook is on, what it includes, and how much of it is used.
#[tauri::command(async)]
fn plan_status() -> Result<Value, String> {
    run_json(&["plan", "--json"])
}

/// Start paying for a plan, or change the one already paid for. The CLI opens the payment page in the
/// person's browser; the window is only told that it did.
#[tauri::command(async)]
fn plan_subscribe(plan: String, yearly: bool, seats: Option<u32>) -> Result<Value, String> {
    let mut args: Vec<String> = vec!["plan".into(), "subscribe".into()];
    match plan.as_str() {
        "sync" => {
            args.push("sync".into());
            if yearly {
                args.push("--yearly".into());
            }
        }
        "teams" => {
            if yearly {
                return Err("PassBook Teams is paid by the month.".into());
            }
            let seats = seats.filter(|count| (2..=50).contains(count))
                .ok_or("A team is between 2 and 50 people.")?;
            args.push("teams".into());
            args.push("--seats".into());
            args.push(seats.to_string());
        }
        _ => return Err("Which plan?".into()),
    }
    args.push("--json".into());
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_json(&borrowed)
}

/// Stop the plan renewing. It stays until the date already paid for.
#[tauri::command(async)]
fn plan_cancel() -> Result<Value, String> {
    run_json(&["plan", "cancel", "--json"])
}

/// Undo a cancel that has not taken effect yet.
#[tauri::command(async)]
fn plan_resume() -> Result<Value, String> {
    run_json(&["plan", "resume", "--json"])
}

/// Change how many people a Teams plan covers.
#[tauri::command(async)]
fn plan_seats(seats: u32) -> Result<Value, String> {
    if !(2..=50).contains(&seats) {
        return Err("A team is between 2 and 50 people.".into());
    }
    let count = seats.to_string();
    run_json(&["plan", "seats", count.as_str(), "--json"])
}

/// Open the page where the card and the invoices are, in the person's browser.
#[tauri::command(async)]
fn plan_billing() -> Result<Value, String> {
    run_json(&["plan", "billing", "--json"])
}

/// The backups the relay keeps for this PassBook: a label, a size and a date each.
#[tauri::command(async)]
fn backup_list() -> Result<Value, String> {
    run_json(&["backup", "list", "--json"])
}

/// A passphrase PassBook made for a backup: 125 random bits, for a password manager. The backup's
/// passphrase is all that protects a copy kept on the relay, so the window offers this one first
/// and a person's own second. It protects nothing until `backup_store` is called with it.
#[tauri::command(async)]
fn backup_passphrase() -> Result<Value, String> {
    run_json(&["backup", "passphrase", "--json"])
}

/// Encrypt the store under a passphrase and keep the copy on the relay. What comes back includes the
/// code that restores it on a machine that has nothing: shown once, never kept by this app.
#[tauri::command(async)]
fn backup_store(passphrase: String) -> Result<Value, String> {
    let passphrase = Zeroizing::new(passphrase);
    // The CLI holds the same floor; said here too so a short one is refused before a process starts.
    if passphrase.chars().count() < 16 {
        return Err("A backup passphrase needs at least 16 characters, or let PassBook make one.".into());
    }
    run_json_with_passphrase(&["backup", "store", "--password-stdin", "--json"], passphrase.as_str())
}

/// Read a backup into this store, or with `dry_run` only say what it would add. Names, never values.
#[tauri::command(async)]
fn backup_restore(code: String, passphrase: String, dry_run: bool) -> Result<Value, String> {
    let passphrase = Zeroizing::new(passphrase);
    let code = code.trim();
    if !is_backup_code(code) && !is_relay_id(code) {
        return Err("That is not a backup code. It starts with pbb1 and has no spaces.".into());
    }
    if passphrase.is_empty() {
        return Err("Enter the passphrase this backup was made with.".into());
    }
    let mut args: Vec<&str> = vec!["backup", "restore", "--password-stdin", "--json"];
    if dry_run {
        args.push("--dry-run");
    }
    args.push("--");
    args.push(code);
    run_json_with_passphrase(&args, passphrase.as_str())
}

/// Delete one backup from the relay.
#[tauri::command(async)]
fn backup_remove(id: String) -> Result<Value, String> {
    if !is_relay_id(id.trim()) {
        return Err("Which backup?".into());
    }
    run_json(&["backup", "remove", "--json", "--", id.trim()])
}

/// Make the link a phone opens to become the one that answers requests.
#[tauri::command(async)]
fn phone_add() -> Result<Value, String> {
    run_json(&["phone", "add", "--json"])
}

/// Whether a phone has opened that link yet, and what it calls itself.
#[tauri::command(async)]
fn phone_check(id: String) -> Result<Value, String> {
    if !is_relay_id(id.trim()) {
        return Err("Which phone?".into());
    }
    run_json(&["phone", "check", "--json", "--", id.trim()])
}

/// Accept the phone that opened the link. Only ever called from the person pressing Confirm.
#[tauri::command(async)]
fn phone_confirm(id: String) -> Result<Value, String> {
    if !is_relay_id(id.trim()) {
        return Err("Which phone?".into());
    }
    run_json(&["phone", "confirm", "--json", "--", id.trim()])
}

#[tauri::command(async)]
fn phone_list() -> Result<Value, String> {
    run_json(&["phone", "list", "--json"])
}

/// Unlink a phone, or turn away one that opened the link and was not recognized.
#[tauri::command(async)]
fn phone_remove(id: String) -> Result<Value, String> {
    if !is_relay_id(id.trim()) {
        return Err("Which phone?".into());
    }
    run_json(&["phone", "remove", "--json", "--", id.trim()])
}

/// The arguments for `team invite`: who, what they may do with the keys, and the same choice of keys
/// an invite for a computer takes. The name rides as `--name=…`, so one that begins with a dash is
/// still a name.
fn team_invite_args(name: &str, role: &str, selection: &Value, advanced: &Value) -> Result<Vec<String>, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err("Give this person a name, up to 60 characters.".into());
    }
    if role != "use" && role != "read" {
        return Err("Choose whether they can use the keys or also see them.".into());
    }
    let mut args: Vec<String> = vec!["team".into(), "invite".into(), format!("--name={name}"),
                                     "--role".into(), role.to_string()];
    args.extend(selection_flags(selection, advanced));
    args.push("--json".into());
    args.push("--no-wait".into());
    Ok(args)
}

/// Make an invite for a person. Whether they joined is asked with `link_complete`, as for a computer.
#[tauri::command(async)]
fn team_invite(name: String, role: String, selection: Value, advanced: Value) -> Result<Value, String> {
    let args = team_invite_args(&name, &role, &selection, &advanced)?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_json(&borrowed)
}

/// The people keys are shared with, and how many seats the plan has.
#[tauri::command(async)]
fn team_list() -> Result<Value, String> {
    run_json(&["team", "list", "--json"])
}

/// Stop sharing with one person. The answer names the keys worth replacing at their provider.
#[tauri::command(async)]
fn team_remove(did: String) -> Result<Value, String> {
    if !is_member_did(did.trim()) {
        return Err("Which person?".into());
    }
    run_json(&["team", "remove", "--json", "--", did.trim()])
}

/// What the people keys are shared with did with them: names and times, never a value.
#[tauri::command(async)]
fn team_activity() -> Result<Value, String> {
    run_json(&["team", "activity", "--json"])
}

#[cfg(test)]
mod plan_tests {
    use super::{is_backup_code, is_member_did, is_relay_id, team_invite_args};
    use serde_json::json;

    #[test]
    fn only_what_the_relay_makes_passes_for_an_id_a_person_or_a_code() {
        let id = "AbCdEfGhIjKlMnOpQrStU-";
        assert!(is_relay_id(id) && !is_relay_id("short") && !is_relay_id("AbCdEfGhIjKlMnOpQrSt U"));
        assert!(is_member_did("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"));
        assert!(!is_member_did("did:key:z") && !is_member_did("--all") && !is_member_did("did:key:z6Mk haX"));
        assert!(is_backup_code(&format!("pbb1.{id}.{}", "s".repeat(32))));
        assert!(is_backup_code(&format!("pbb1.{id}.{}.{}", "s".repeat(20), "relay")));
        assert!(!is_backup_code(&format!("pbb1.{id}.short")) && !is_backup_code(&format!("pbj1.{id}.{}", "s".repeat(32))));
        assert!(!is_backup_code(&format!("pbb1.{id}.{}.", "s".repeat(32))));
    }

    #[test]
    fn a_person_is_invited_with_the_same_choice_of_keys_as_a_computer() {
        let args = team_invite_args(" -Ada ", "use", &json!({"groups": ["AI"]}), &json!({"days": 30})).unwrap();
        assert_eq!(args, ["team", "invite", "--name=-Ada", "--role", "use", "--group", "AI", "--days", "30",
                          "--json", "--no-wait"]);
        assert!(team_invite_args("Ada", "own", &json!({}), &json!({})).is_err());
        assert!(team_invite_args("  ", "read", &json!({}), &json!({})).is_err());
    }
}

/// Run `passbook add --stdin --sync`, answer as soon as the keys are written, and say afterward how
/// sending them to the other machines went.
///
/// `add --sync` does two things: it writes the keys to this machine's store, and then it sends them to
/// every other machine on the tailnet. The first takes a tenth of a second. The second takes as long as
/// the slowest machine takes to answer, or to time out. The window waited for both, with its Add button
/// grayed and nothing else to look at: the likeliest reading of "adding a key also has a delay
/// sometimes" (Liam, 2026-11-24). The sending itself was not timed against his machines; asking the same
/// machines for their status (`passbook sync --status`) took 23 to 48 seconds that day.
///
/// The CLI prints what it wrote and flushes before it sends anything, so the first thing readable on its
/// stdout means the store has the keys. This returns then, with what was printed. The process is left
/// to finish on a thread of its own, and what it went on to say goes to the window as `passbook://sent`
/// (names and machine names, never a value). Still one command and still `--sync`: nothing about what
/// is sent, or to which machines, is decided here.
///
/// A CLI from before the flush says nothing until it has finished, so with one of those this waits as
/// long as it always did and reports the same things.
fn add_then_send(app: &tauri::AppHandle, args: &[&str], input: &str, keys: Vec<String>) -> Result<String, String> {
    let mut command = passbook_command();
    command.args(args);
    let (wrote, sending) = add_written(command, input)?;
    if let Some(sending) = sending {
        let said = wrote.clone();
        let app = app.clone();
        std::thread::spawn(move || {
            let (ok, rest, problem) = sending.finish();
            let _ = app.emit("passbook://sent", serde_json::json!({
                "keys": keys,
                "ok": ok,
                "out": format!("{said}{rest}").trim(),
                "problem": problem,
            }));
        });
    }
    Ok(wrote)
}

/// An `add` that has said what it wrote and has not finished: whatever it is still doing (sending the
/// keys to the other machines), and whatever it has yet to say about it.
struct Sending {
    child: std::process::Child,
    stdout: std::process::ChildStdout,
}

impl Sending {
    /// Wait for it to end: whether it ended well, the rest of what it printed, and what it complained of.
    fn finish(mut self) -> (bool, String, String) {
        use std::io::Read;

        let mut rest = String::new();
        let _ = self.stdout.read_to_string(&mut rest);
        match self.child.wait_with_output() {
            Ok(output) => (output.status.success(), rest, String::from_utf8_lossy(&output.stderr).trim().to_string()),
            Err(error) => (false, rest, format!("PassBook did not finish: {error}")),
        }
    }
}

/// Start an `add`, hand it its keys on stdin, and return as soon as it says it has written them: what
/// it said, and the rest of the run to wait for elsewhere. `None` for the rest when it had already ended.
fn add_written(mut command: Command, input: &str) -> Result<(String, Option<Sending>), String> {
    use std::io::{Read, Write};
    use std::process::Stdio;

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    {
        // Taken, so that it closes here: the CLI reads stdin to its end before it writes anything.
        let mut stdin = child.stdin.take().ok_or("Could not write to PassBook")?;
        stdin
            .write_all(input.as_bytes())
            .map_err(|error| format!("Could not write to PassBook: {error}"))?;
    }
    let mut stdout = child.stdout.take().ok_or("Could not read from PassBook")?;
    let mut first = [0u8; 4096];
    let got = stdout.read(&mut first).unwrap_or(0);
    if got == 0 {
        // It ended without saying it wrote anything: a refusal, and stderr has the reason.
        let output = child
            .wait_with_output()
            .map_err(|error| format!("PassBook did not finish: {error}"))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let detail = detail.trim();
            return Err(if detail.is_empty() { "PassBook could not add that.".into() } else { detail.to_string() });
        }
        return Ok((String::new(), None));
    }
    Ok((String::from_utf8_lossy(&first[..got]).to_string(), Some(Sending { child, stdout })))
}

#[cfg(test)]
mod describing_a_sign_in {
    use super::*;

    #[test]
    fn nothing_typed_into_the_form_is_read_as_an_option() {
        let args = oauth_add_args("Google", "--keep-tokens", " id-123 ", true, "", "", "").unwrap();
        assert_eq!(args, ["oauth", "add", "--client-id=id-123", "--client-secret-stdin", "--", "google", "--keep-tokens"]);
        let args = oauth_add_args("custom", "", "-x", false, "https://a.example/auth", "https://a.example/token", "read").unwrap();
        assert_eq!(args, ["oauth", "add", "--client-id=-x", "--authorize-url=https://a.example/auth",
                          "--token-url=https://a.example/token", "--scope=read", "--", "custom"]);
    }

    #[test]
    fn a_form_missing_what_the_provider_needs_is_refused_with_what_is_missing() {
        assert!(oauth_add_args("myspace", "", "id", false, "", "", "").unwrap_err().contains("provider"));
        assert!(oauth_add_args("google", "", "  ", false, "", "", "").unwrap_err().contains("client ID"));
        assert!(oauth_add_args("custom", "", "id", false, "https://a", "", "").unwrap_err().contains("token address"));
        assert!(oauth_add_args("google", "work\nx", "id", false, "", "", "").unwrap_err().contains("line break"));
    }
}

#[cfg(all(test, unix))]
mod checking_devices {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn cli(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    /// Each step reaches the window while the check is still running, not all at once at the end.
    #[test]
    fn each_step_arrives_as_it_happens_and_stdout_is_the_answer() {
        let started = Instant::now();
        let seen: Arc<Mutex<Vec<(String, Duration)>>> = Arc::default();
        let log = seen.clone();
        let answer = status_watched(
            cli(r#"echo '@progress {"stage":"asking","hosts":["a","b"]}' >&2
                   echo '@progress {"stage":"answered","host":"a","ok":true}' >&2
                   sleep 1
                   echo '@progress {"stage":"answered","host":"b","ok":false}' >&2
                   echo '{"devices":[]}'"#),
            move |step| log.lock().unwrap().push((step.to_string(), started.elapsed())),
        ).expect("the check answers");
        assert_eq!(answer, serde_json::json!({ "devices": [] }));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[1].0.contains("\"host\":\"a\""));
        assert!(seen[1].1 < Duration::from_millis(900), "the first answer waited for the last: {:?}", seen[1].1);
        assert!(seen[2].1 >= Duration::from_secs(1));
    }

    /// A failure says why, without the progress lines mixed into the reason.
    #[test]
    fn a_failed_check_fails_with_the_reason_alone() {
        let failed = status_watched(
            cli(r#"echo '@progress {"stage":"finding"}' >&2; echo 'No tailnet here.' >&2; exit 1"#),
            |_| {},
        );
        assert_eq!(failed.err().as_deref(), Some("No tailnet here."));
    }
}

#[cfg(all(test, unix))]
mod adding {
    use super::*;
    use std::time::{Duration, Instant};

    /// A stand-in for `passbook add --stdin --sync`: a shell script, given the keys on stdin.
    fn cli(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    /// The reason this exists. The store has the key in a tenth of a second; the other machines take as
    /// long as the slowest of them. The window is answered after the first and told about the second.
    #[test]
    fn an_add_answers_when_the_key_is_written_and_not_when_it_has_been_sent() {
        let started = Instant::now();
        let (wrote, sending) = add_written(
            cli("cat >/dev/null; echo 'added: SLOW_PEERS'; sleep 2; echo 'sent to 1 machine(s): other-mac'"),
            "SLOW_PEERS=a-value\n",
        ).expect("the add starts");
        let answered = started.elapsed();
        assert_eq!(wrote.trim(), "added: SLOW_PEERS");
        assert!(answered < Duration::from_millis(1500), "answered after {answered:?}: it waited for the sending");

        let (ok, rest, problem) = sending.expect("still sending").finish();
        assert!(started.elapsed() >= Duration::from_secs(2), "the sending was not waited for at all");
        assert!(ok);
        assert_eq!(rest.trim(), "sent to 1 machine(s): other-mac");
        assert_eq!(problem, "");
    }

    /// A machine that did not take the key is a complaint about the sending, not a failed add.
    #[test]
    fn a_machine_that_was_not_reached_is_reported_after_the_add_has_answered() {
        let (wrote, sending) = add_written(
            cli("cat >/dev/null; echo 'replaced: KEY'; echo '  not sent to mac-mini (timed out); queued' >&2"),
            "KEY=a-value\n",
        ).expect("the add starts");
        assert_eq!(wrote.trim(), "replaced: KEY");
        let (ok, _, problem) = sending.expect("still sending").finish();
        assert!(ok);
        assert_eq!(problem, "not sent to mac-mini (timed out); queued");
    }

    /// Nothing written: the reason comes back as the failure, as it always did.
    #[test]
    fn a_refused_add_fails_with_the_reason() {
        let refused = add_written(cli("cat >/dev/null; echo 'The vault is locked.' >&2; exit 1"), "KEY=a-value\n");
        assert_eq!(refused.err().as_deref(), Some("The vault is locked."));
    }

    /// A CLI from before the flush says nothing until it has finished. Then everything arrives at once,
    /// the wait is what it always was, and nothing is lost.
    #[test]
    fn an_older_cli_that_says_everything_at_the_end_still_works() {
        let (wrote, sending) = add_written(
            cli("cat >/dev/null; sleep 1; printf 'added: OLD\\nsent to 2 machine(s): a, b\\n'"),
            "OLD=a-value\n",
        ).expect("the add starts");
        assert!(wrote.starts_with("added: OLD") && wrote.contains("sent to 2 machine(s)"));
        let (ok, rest, _) = sending.expect("it had printed, so there is a run to finish").finish();
        assert!(ok && rest.is_empty());
    }

    /// The keys go in on stdin and the pipe is closed, or a CLI that reads to the end never starts.
    #[test]
    fn the_keys_arrive_on_stdin_and_stdin_is_closed() {
        let (wrote, _) = add_written(cli("wc -l | tr -d ' '"), "A=1\nB=2\n").expect("the add starts");
        assert_eq!(wrote.trim(), "2");
    }
}

/// Adding a key is the one action that carries a secret, so it is passed to the
/// CLI on stdin rather than as an argument — an argument would be visible to
/// `ps` for as long as the process lived.
#[tauri::command(async)]
fn add_key(app: tauri::AppHandle, name: String, value: String, replace: bool) -> Result<Value, String> {
    if name.trim().is_empty() || value.trim().is_empty() {
        return Err("A key needs a name and a value.".into());
    }
    // `--sync`: a key a person adds in this window goes to their other machines now, as one typed at a
    // terminal does. Piped adds stay local by default (that is how a peer applies a push), and this is a
    // piped add, so until 1.10.11 a key added here never left the machine: the other machines could only
    // pull it, and a collector serves from the grant it started with, which predates the key.
    let mut args = vec!["add", "--stdin", "--sync"];
    if replace {
        args.push("--replace");
    }
    let wrote = add_then_send(&app, &args, &format!("{}={}\n", name.trim(), value.trim()), vec![name.trim().to_string()])?;
    // An add of a name that is already here changes nothing and exits 0, and the window used to answer
    // it with a green "Added". The window now asks to replace when it can see the name is taken; this is
    // for the name that was taken in the moment between its looking and its asking.
    let kept = wrote.lines().any(|line| line.starts_with("already set, unchanged:"));
    let written = wrote.lines().any(|line| line.starts_with("added:") || line.starts_with("replaced:"));
    if !replace && kept && !written {
        return Err(format!("{} is already here, and its value was left as it was. Choose Replace value to change it.", name.trim()));
    }
    state()
}

/// A key's name as the store spells one: letters, digits and underscores, not starting with a digit.
fn is_key_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 128
}

/// Pipe text to a PassBook command's stdin: (whether it succeeded, what it printed, what it complained
/// of). For the commands that take a secret: stdin, never an argument, for the reason `add_key` gives.
fn run_with_stdin(args: &[&str], input: &str) -> Result<(bool, String, String), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = passbook_command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    {
        let stdin = child.stdin.as_mut().ok_or("Could not write to PassBook")?;
        stdin
            .write_all(input.as_bytes())
            .map_err(|error| format!("Could not write to PassBook: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("PassBook did not finish: {error}"))?;
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).trim().to_string(),
    ))
}

/// A `--json` answer from a command that also reports failure inside it: read the answer when there is
/// one (it says what went wrong), and fall back to what the command complained of when there is not.
fn json_or_complaint(ran: (bool, String, String)) -> Result<Value, String> {
    let (_, printed, complaint) = ran;
    match serde_json::from_str::<Value>(printed.trim()) {
        Ok(answer) => Ok(answer),
        Err(_) if !complaint.is_empty() => Err(complaint),
        Err(error) => Err(format!("PassBook returned something unreadable: {error}")),
    }
}

/// Add several keys pasted as `NAME=value` lines (a `.env` block), in one go, sent to the other machines
/// like any key added here. Every line is checked first: one that is not a name and a value stops the
/// whole paste, so half of a block is never added.
#[tauri::command(async)]
fn add_pasted(app: tauri::AppHandle, text: String, replace: bool) -> Result<Value, String> {
    let mut lines = String::new();
    let mut names: Vec<String> = Vec::new();
    let mut count = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((name, value)) = line.split_once('=') else {
            return Err("Every line needs to be NAME=value.".into());
        };
        let (name, value) = (name.trim(), value.trim());
        if !is_key_name(name) {
            return Err(format!("{name} is not a name a key can have."));
        }
        if value.is_empty() {
            return Err(format!("{name} has no value."));
        }
        lines.push_str(&format!("{name}={value}\n"));
        names.push(name.to_string());
        count += 1;
    }
    if count == 0 {
        return Err("Nothing to add.".into());
    }
    let mut args = vec!["add", "--stdin", "--sync"];
    if replace {
        args.push("--replace");
    }
    add_then_send(&app, &args, &lines, names)?;
    state()
}

// ── where keys are, between machines ───────────────────────────────────────

/// Which machines have which keys, and when keys last moved (`passbook sync --status`). Names and counts.
///
/// The check asks every other machine and can take most of a minute, and the Devices page said only
/// "Checking the other devices…" for all of it. So the CLI is asked to report each step as it happens,
/// and each step is passed on as `passbook://sync-progress`: which machines are being asked, and when
/// each answers. A CLI too old to know `--progress` is asked again without it.
#[tauri::command(async)]
fn sync_status(app: tauri::AppHandle) -> Result<Value, String> {
    let mut command = passbook_command();
    command.args(["sync", "--status", "--json", "--progress"]);
    match status_watched(command, |step| {
        let _ = app.emit("passbook://sync-progress", step);
    }) {
        Err(problem) if problem.contains("unrecognized arguments: --progress") => {
            run_json(&["sync", "--status", "--json"])
        }
        answer => answer,
    }
}

/// Run a status command that reports its steps as `@progress {json}` lines on stderr: each step goes
/// to `step` as it arrives, the rest of stderr is the error if it fails, and stdout is the answer.
fn status_watched(mut command: Command, step: impl Fn(Value)) -> Result<Value, String> {
    use std::io::{BufRead, Read};
    use std::process::Stdio;

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    let mut stdout = child.stdout.take().ok_or("Could not read PassBook")?;
    // stdout is read on its own thread: a large answer must not fill its pipe while stderr is read.
    let answer = std::thread::spawn(move || {
        let mut raw = String::new();
        let _ = stdout.read_to_string(&mut raw);
        raw
    });
    let mut detail = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
            match line.strip_prefix("@progress ").map(serde_json::from_str::<Value>) {
                Some(Ok(said)) => step(said),
                _ => detail.push(line),
            }
        }
    }
    let raw = answer.join().unwrap_or_default();
    let status = child.wait().map_err(|error| format!("PassBook did not finish: {error}"))?;
    if !status.success() {
        let detail = detail.join("\n");
        let detail = detail.trim();
        return Err(if detail.is_empty() { format!("PassBook exited with status {status}") } else { detail.to_string() });
    }
    serde_json::from_str(&raw).map_err(|error| format!("PassBook returned something unreadable: {error}"))
}

/// Exchange keys with the other machines now: what the collectors do by themselves every ten minutes,
/// done at once (`passbook sync --maintenance --apply`). Answers with where things stand afterwards.
#[tauri::command(async)]
fn sync_now(app: tauri::AppHandle) -> Result<Value, String> {
    let ran = run_json(&["sync", "--maintenance", "--apply", "--json"])?;
    let mut status = sync_status(app)?;
    if let Some(map) = status.as_object_mut() {
        map.insert("ran".into(), serde_json::json!({
            "guardedSync": ran.get("guardedSync"),
            "note": ran.get("note"),
            "pulled": ran.get("pulled").cloned().unwrap_or(Value::Null),
            "sent": ran.get("sent").cloned().unwrap_or(Value::Null),
            "unreachable": ran.get("unreachable").cloned().unwrap_or(Value::Null),
        }));
    }
    Ok(status)
}

// ── rotating a key ─────────────────────────────────────────────────────────
//
// The verb is `passbook rotate`: replace, push to every service that holds the key, keep the old value
// until the new one is confirmed, roll back if it is not. These are that verb, one step each, for the
// window's guided flow. The new value goes in on stdin and nothing here ever returns a value.

#[tauri::command(async)]
fn rotate_status(key: String) -> Result<Value, String> {
    let key = key.trim();
    if !is_key_name(key) {
        return Err("Which key?".into());
    }
    run_json(&["rotate", key, "--status"])
}

#[tauri::command(async)]
fn rotate_start(key: String, value: String) -> Result<Value, String> {
    let key = key.trim();
    if !is_key_name(key) {
        return Err("Which key?".into());
    }
    if value.trim().is_empty() {
        return Err("Type the new value.".into());
    }
    json_or_complaint(run_with_stdin(&["rotate", key, "--stdin", "--json", "--app", "passbook-app"], value.trim())?)
}

#[tauri::command(async)]
fn rotate_finish(key: String, action: String) -> Result<Value, String> {
    let key = key.trim();
    if !is_key_name(key) {
        return Err("Which key?".into());
    }
    let flag = match action.as_str() {
        "confirm" => "--confirm",
        "rollback" => "--rollback",
        _ => return Err("Confirm the new value, or roll it back.".into()),
    };
    json_or_complaint(run_with_stdin(&["rotate", key, flag, "--json", "--app", "passbook-app"], "")?)
}

/// Ask the key's own provider whether the value now in the store works: one fresh balance reading for
/// that provider. `ready` means it answered; a rejected key says so. Only a provider id leaves here.
#[tauri::command(async)]
fn rotate_verify(provider: String) -> Result<Value, String> {
    let provider = provider.trim();
    if provider.is_empty() || !provider.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err("Which provider?".into());
    }
    let read = run_json(&["balances", "list", provider, "--fresh", "--json", "--app", "passbook-app"])?;
    let row = read.get("providers").and_then(Value::as_array).and_then(|rows| rows.first()).cloned().unwrap_or(Value::Null);
    Ok(serde_json::json!({
        "status": row.get("status").cloned().unwrap_or(Value::Null),
        "message": row.get("message").cloned().unwrap_or(Value::Null),
        "rejected": row.get("providerError").is_some(),
    }))
}

// ── whose account a key is in ──────────────────────────────────────────────
//
// `passbook account` (passbook_accounts.py): the sign-in email, how the account signs in, and its name, kept
// on this machine only. Each field goes as `--field=value`, so a value that starts with a dash stays a value.

/// Keep what the owner typed about KEY's account. A field left empty is cleared.
#[tauri::command(async)]
fn account_set(key: String, email: String, via: String, account: String, note: String) -> Result<Value, String> {
    let key = key.trim();
    if !is_key_name(key) {
        return Err("Which key?".into());
    }
    let fields = [("--email", email), ("--via", via), ("--account", account), ("--note", note)];
    let given: Vec<String> = fields.iter().map(|(flag, value)| format!("{flag}={}", value.trim())).collect();
    let mut args = vec!["account", "set", key, "--json", "--app", "passbook-app"];
    args.extend(given.iter().map(String::as_str));
    json_or_complaint(run_with_stdin(&args, "")?)
}

/// Ask the key's provider who owns it, for a provider that will say. Only the key's name leaves here.
#[tauri::command(async)]
fn account_lookup(key: String) -> Result<Value, String> {
    let key = key.trim();
    if !is_key_name(key) {
        return Err("Which key?".into());
    }
    run_json(&["account", "lookup", key, "--fresh", "--json", "--app", "passbook-app"])
}

/// Delete a key from the store.
///
/// The one operation here that can break something else on this machine, so it
/// is its own command rather than a flag on another — and the window asks
/// before calling it.
#[tauri::command(async)]
fn remove_key(name: String) -> Result<Value, String> {
    if name.trim().is_empty() {
        return Err("Which key?".into());
    }
    run(&["remove", name.trim()])?;
    state()
}

/// Show one value — as a picture, and never as a string in the window.
///
/// A credential manager that cannot show you your own credential is not one:
/// you keep keys in order to paste them somewhere eventually. What changed is
/// where "show" happens. This used to return the value, and the window put it
/// in an `<input>`, which meant two things nobody could undo afterwards — the
/// string could not be erased from the JavaScript heap, and its text was
/// published to the platform accessibility tree, where an agent reads it with
/// no screenshot involved. src/veil.rs is the long version.
///
/// So the value stops here. It goes behind a token, the token goes to the
/// window, and the window fetches a PNG of it from the loopback server. The
/// return type is the guarantee, and it is checkable by reading the signature:
/// there is no longer any command in this file that hands a credential to the
/// webview.
///
/// `--confirm` carries the answer to the CLI's own question. `reveal` refuses a
/// caller whose output is being captured — which is what an agent shelling out
/// looks like, and also what this is — so the window has to say that a person
/// asked. It is a hurdle rather than a boundary, exactly as the CLI documents:
/// what actually cannot be revealed is a guarded key, and no flag reaches that.
#[derive(serde::Serialize)]
struct Veiled {
    token: String,
    /// So the window can size the row before the picture arrives, and so a
    /// value that is empty can be said to be empty rather than drawn as
    /// nothing. Character count, not the value.
    length: usize,
    /// How long the window has before the token stops answering.
    hold_ms: u64,
}

#[tauri::command(async)]
fn reveal_key(app: tauri::AppHandle, name: String, px: f32, scale: f32, ink: String, prove: Option<bool>,
              workspace: Option<String>, profile: Option<String>) -> Result<Veiled, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Which key?".into());
    }
    if !veil::can_draw() {
        // Fails closed. The alternative — falling back to handing the string to
        // the window — would quietly undo the entire point on exactly the
        // machines least able to notice.
        return Err("This machine has no monospace font PassBook can draw with, \
                    so a value cannot be shown here. Use it instead:  \
                    passbook run -- <command>".into());
    }
    let ask = veil::Ask { px, scale, ink: veil::hex_ink(&ink).unwrap_or([0x16, 0x17, 0x1a]) };

    // Where the drawing happens depends on what this machine promises.
    //
    // A machine that seals reads has said values go only into processes the
    // broker started. This one was not, so it must not hold the plaintext even
    // for a moment — the drawing is done by a child the broker spawns, and what
    // comes back here is pixels. On a machine that has not sealed reads there
    // is nothing to honour and the extra process would only be ceremony, so the
    // value is read and drawn here and dropped on the next line.
    //
    // A key kept to certain sites or commands (`passbook guard`) is never printed by the command line, whoever asks.
    // Its owner can still see it: Touch ID, then the same road Copy takes. The page only picks the road (`prove`).
    // Say it wrongly and the command line refuses, as it does everybody.
    let (picture, length) = if prove.unwrap_or(false) && !sealed_reads() {
        let value = owner_reveal(&app, name, workspace.as_deref().unwrap_or(""), profile.as_deref().unwrap_or(""))?;
        (veil::draw(&value, &ask)?, value.chars().count())
    } else if sealed_reads() {
        draw_through_broker(name, &ask)?
    } else {
        let value = run_secret(&["reveal", name, "--confirm", name])?;
        (veil::draw(&value, &ask)?, value.chars().count())
    };

    Ok(Veiled {
        token: veil::hold(picture),
        length,
        hold_ms: veil::HOLD.as_millis() as u64,
    })
}

/// Whether this machine hands values to callers the broker did not start.
///
/// Cached for a few seconds, because it sat on the hot path: asking the CLI
/// costs a Python start and a broker round trip — 47ms measured — and the
/// window paid it before every single reveal, on top of the reveal itself.
///
/// Caching a policy answer is only safe because this one is not a boundary. It
/// picks which *path* the app takes, and both paths end somewhere the CLI
/// decides again: guess "open" on a sealed machine and `reveal` is refused with
/// a reason; guess "sealed" on an open one and the brokered draw works anyway.
/// The seal is enforced where it always was, and this is a hint about which
/// door to knock on.
fn sealed_reads() -> bool {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const FRESH: Duration = Duration::from_secs(5);
    static SEEN: Mutex<Option<(bool, Instant)>> = Mutex::new(None);

    // The lock is taken twice and held across neither subprocess call. Commands
    // run on a pool now rather than one at a time on the main thread, so a lock
    // held across `run` would turn two concurrent reveals into a queue — the
    // exact serialisation this whole change is undoing, moved somewhere less
    // obvious. The cost of two windows racing here is one redundant `grants`.
    if let Some((answer, at)) = *SEEN.lock().unwrap_or_else(|e| e.into_inner()) {
        if at.elapsed() < FRESH {
            return answer;
        }
    }
    let answer = run(&["grants"]).map(|out| out.contains("reads: sealed")).unwrap_or(false);
    *SEEN.lock().unwrap_or_else(|e| e.into_inner()) = Some((answer, Instant::now()));
    answer
}

/// Draw a credential in a process the broker started, and read back the picture.
///
/// The child is this same binary in `--draw` mode. It is given the value the way
/// every other brokered child is — in its environment, by `passbook run` — and
/// it writes a PNG to a path this side chose. Nothing is written to its stdout,
/// deliberately: `passbook run` pumps a child's output through a redactor that
/// decodes it as UTF-8 with replacement, so a PNG sent that way would arrive
/// with every non-UTF-8 byte replaced. The file is the only clean channel, and
/// it holds pixels rather than a credential.
fn draw_through_broker(name: &str, ask: &veil::Ask) -> Result<(Vec<u8>, usize), String> {
    let out = veil::scratch_path(name)?;
    let me = std::env::current_exe()
        .map_err(|error| format!("PassBook could not find its own binary: {error}"))?;
    let ink = ask.ink.iter().map(|byte| format!("{byte:02x}")).collect::<String>();

    let status = passbook_command()
        .args(["run", "--only", name, "--app", "passbook-app", "--"])
        .arg(&me)
        .arg("--draw")
        .args([name, &out.to_string_lossy(), &ask.px.to_string(), &ask.scale.to_string(), &ink])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;

    let picture = std::fs::read(&out);
    // Gone before this returns, whether or not it was readable. A picture of a
    // credential is not something to leave lying in a temp directory because an
    // error path forgot about it.
    let _ = std::fs::remove_file(&out);

    let picture = picture.map_err(|_| {
        let detail = String::from_utf8_lossy(&status.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            "PassBook could not draw that value.".to_string()
        } else {
            detail.to_string()
        }
    })?;
    // The length is not knowable on this side any more, and inventing one would
    // be worse than saying so: the window uses it only to tell an empty value
    // from a drawn one, and an empty value draws an empty file.
    let length = if picture.is_empty() { 0 } else { 1 };
    if picture.is_empty() {
        return Err("That value is empty.".into());
    }
    Ok((picture, length))
}

/// `--draw KEY OUT PX SCALE INK` — this binary, as the child of a broker.
///
/// Reads the value out of the environment the broker put it there, draws it,
/// writes the PNG, and prints nothing. It never opens a window and never talks
/// to the store: everything it is allowed to have already arrived in its env.
///
/// Returns whether this was a draw run, so `main` can leave before Tauri starts.
fn drew() -> bool {
    let argv: Vec<String> = std::env::args().collect();
    let Some(at) = argv.iter().position(|a| a == "--draw") else { return false };
    let rest = &argv[at + 1..];
    if rest.len() < 5 {
        eprintln!("--draw needs KEY OUT PX SCALE INK");
        std::process::exit(2);
    }
    let (key, out) = (&rest[0], &rest[1]);
    let ask = veil::Ask {
        px: rest[2].parse().unwrap_or(12.0),
        scale: rest[3].parse().unwrap_or(1.0),
        ink: veil::hex_ink(&rest[4]).unwrap_or([0x16, 0x17, 0x1a]),
    };
    let value = Zeroizing::new(std::env::var(key).unwrap_or_default());
    if value.is_empty() {
        // An empty file is how the parent is told the value was empty. Exiting
        // non-zero here would be reported to the person as a failure to draw.
        let _ = std::fs::write(out, b"");
        std::process::exit(0);
    }
    match veil::draw(&value, &ask) {
        Ok(png) => {
            if let Err(error) = veil::write_private(out, &png) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

/// What this platform actually gave the window, for the window to say so.
///
/// Two of the three protections are conditional — capture exclusion does not
/// exist on Linux, and drawing needs a font this machine might not have — and
/// a UI that claimed them unconditionally would be lying on exactly the
/// machines where it mattered. So the window asks rather than assumes.
#[derive(serde::Serialize)]
struct Protection {
    /// `NSWindowSharingType::None` / `WDA_EXCLUDEFROMCAPTURE`. Compile-time:
    /// tao implements this on macOS and Windows and compiles it out elsewhere.
    capture: bool,
    /// Whether a value can be drawn at all on this machine.
    drawing: bool,
}

// ── appearance ─────────────────────────────────────────────────────────────
//
// The window has always had a dark palette, but only the operating system could pick it. Somebody who
// keeps macOS light and wants this window dark had no way to say so (Liam, 2026-10-13: "also add a dark
// mode please"). The choice is System, Light or Dark, kept in a one-word file in the app's own config
// folder: it is about this window and nothing in the credential store.
//
// It is applied twice on purpose. Here the native window is given the theme, so the title bar, the
// scrollbars and the system's own controls match, and so the window opens in the right colours instead of
// flashing the other ones first. The page also switches its own dark rules (`applyAppearance` in
// index.html), which is what is checked in tests and does not depend on how a platform's webview follows
// its window.

fn appearance_path(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|folder| folder.join("appearance"))
}

/// "system", "light" or "dark". Anything else on disk, or nothing, is "system".
fn saved_appearance(app: &tauri::AppHandle) -> String {
    let kept = appearance_path(app).and_then(|path| std::fs::read_to_string(path).ok()).unwrap_or_default();
    match kept.trim() {
        "light" => "light".into(),
        "dark" => "dark".into(),
        _ => "system".into(),
    }
}

fn theme_for(choice: &str) -> Option<tauri::Theme> {
    match choice {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        _ => None,
    }
}

#[tauri::command(async)]
fn appearance(app: tauri::AppHandle) -> String {
    saved_appearance(&app)
}

#[tauri::command(async)]
fn set_appearance(app: tauri::AppHandle, choice: String) -> Result<String, String> {
    if !matches!(choice.as_str(), "system" | "light" | "dark") {
        return Err("Appearance is system, light or dark.".into());
    }
    if let Some(path) = appearance_path(&app) {
        if let Some(folder) = path.parent() {
            let _ = std::fs::create_dir_all(folder);
        }
        std::fs::write(&path, &choice).map_err(|error| format!("Could not keep that choice: {error}"))?;
    }
    if let Some(window) = app.get_webview_window("main") {
        // Not being able to restyle the native frame is not a reason to refuse: the page restyles itself.
        let _ = window.set_theme(theme_for(&choice));
    }
    Ok(choice)
}

#[tauri::command(async)]
fn capture_protection() -> Protection {
    Protection {
        capture: cfg!(any(target_os = "macos", target_os = "windows")),
        drawing: veil::can_draw(),
    }
}

/// Forget a revealed value now, rather than when its hold runs out.
///
/// The window calls this when the eye is clicked again, when its own auto-hide
/// fires, and when the row goes away. None of those are load-bearing — the hold
/// in veil.rs expires regardless — but a value that is on screen for four
/// seconds should not sit in this process for forty-five.
#[tauri::command(async)]
fn forget_reveal(token: String) -> bool {
    veil::forget(&token)
}

/// Fetch exactly one authenticated copy directly into native memory. The kernel
/// identifies this signed app as the socket peer. The CLI checks the other end
/// on the very same connection and exits before a request or response exists.
#[cfg(target_os = "macos")]
fn owner_copy(name: &str, workspace: &str, profile: &str, purpose: &str) -> Result<Zeroizing<String>, String> {
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;
    use std::time::Duration;

    let service = run_json(&["broker", "--json"])?;
    let unavailable = "Could not verify the PassBook service. Check Settings → Updates.";
    let path = service["path"].as_str().ok_or(unavailable)?;
    let mut stream = UnixStream::connect(path).map_err(|_| unavailable)?;
    stream.set_read_timeout(Some(Duration::from_secs(6))).map_err(|_| unavailable)?;
    stream.set_write_timeout(Some(Duration::from_secs(2))).map_err(|_| unavailable)?;
    let socket = OwnedFd::from(stream.try_clone().map_err(|_| unavailable)?);
    if !passbook_command().arg("--verify-copy-channel").stdin(Stdio::from(socket))
        .stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
        return Err(unavailable.into());
    }
    let request = serde_json::json!({"op":"owner-copy", "workspace":workspace, "profile":profile, "name":name,
                                    "purpose":purpose});
    writeln!(stream, "{request}").map_err(|_| unavailable)?;
    let mut bytes = Zeroizing::new(Vec::new());
    stream.take(1024 * 1024).read_to_end(&mut bytes).map_err(|_| unavailable)?;
    let mut answer: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable)?;
    if answer["ok"] != true {
        return Err(answer["error"].as_str().unwrap_or(unavailable).to_string());
    }
    match answer["value"].take() {
        Value::String(text) if !text.is_empty() => Ok(Zeroizing::new(text)),
        _ => Err(unavailable.into()),
    }
}

/// A key's value for its owner to look at, after Touch ID.
#[cfg(target_os = "macos")]
fn owner_reveal(app: &tauri::AppHandle, name: &str, workspace: &str, profile: &str) -> Result<Zeroizing<String>, String> {
    if !is_key_name(name) {
        return Err("Choose a valid key.".into());
    }
    if workspace.is_empty() || profile.is_empty() {
        return Err("Unlock this vault first.".into());
    }
    if !app.get_webview_window("main").is_some_and(|w| w.is_focused().unwrap_or(false)) {
        return Err("Bring PassBook to the front first.".into());
    }
    passbook_biometric::authenticate(&format!("show {name}"))?;
    owner_copy(name, workspace, profile, "show")
}

#[cfg(not(target_os = "macos"))]
fn owner_reveal(_app: &tauri::AppHandle, name: &str, _workspace: &str, _profile: &str) -> Result<Zeroizing<String>, String> {
    run_secret(&["reveal", name, "--confirm", name])
}

/// The webview supplies the row identity, never proof. One OS prompt per
/// copy, including keyboard copies. No reusable sign-in or policy tickets.
#[tauri::command(async)]
fn copy_key(app: tauri::AppHandle, name: String, workspace: String, profile: String) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    use tauri_plugin_clipboard_manager::ClipboardExt;

    let name = name.trim();
    if !is_key_name(name) {
        return Err("Choose a valid key.".into());
    }
    if sealed_reads() {
        return Err("This device’s read policy prohibits clipboard access.".into());
    }
    #[cfg(target_os = "macos")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static COPYING: AtomicBool = AtomicBool::new(false);
        struct CopyGuard;
        impl Drop for CopyGuard {
            fn drop(&mut self) { COPYING.store(false, Ordering::Release); }
        }
        if COPYING.swap(true, Ordering::AcqRel) {
            return Err("Finish the current copy first.".into());
        }
        let _guard = CopyGuard;
        if workspace.is_empty() || profile.is_empty() {
            return Err("Unlock this vault before copying.".into());
        }
        if !app.get_webview_window("main").is_some_and(|w| w.is_focused().unwrap_or(false)) {
            return Err("Bring PassBook to the front before copying.".into());
        }
        passbook_biometric::authenticate(&format!("copy {name} from PassBook to this Mac’s clipboard"))?;
        let value = owner_copy(name, &workspace, &profile, "copy")?;
        let change = pasteboard::put(value.as_str()).ok_or("Could not reach the clipboard.")?;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(CLIPBOARD_SECONDS));
            pasteboard::clear_if_unchanged(change);
        });
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (workspace, profile);
        let value = run_secret(&["reveal", name, "--confirm", name])?;
        app.clipboard()
            .write_text(value.as_str())
            .map_err(|error| format!("Could not reach the clipboard: {error}"))?;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(CLIPBOARD_SECONDS));
            // Only if it is still what was put there: whatever was copied since is not this app's to clear.
            if app.clipboard().read_text().map(|now| now == value.as_str()).unwrap_or(false) {
                let _ = app.clipboard().clear();
            }
        });
        Ok(())
    }
}

/// How long a copied value stays on the clipboard before PassBook takes it off again.
const CLIPBOARD_SECONDS: u64 = 60;

/// The macOS pasteboard, used directly so a copied credential can be marked as one.
///
/// The plugin's `write_text` puts plain text there and nothing else: every clipboard manager keeps it in its
/// history, Universal Clipboard hands it to the owner's other devices, and it stays until something else is
/// copied. Three things change that, none of which the plugin offers:
///
///   * `NSPasteboardContentsCurrentHostOnly`, so it is not offered to other devices;
///   * the `org.nspasteboard.ConcealedType` marker, the convention clipboard managers honour for passwords;
///   * it is cleared after `CLIPBOARD_SECONDS`, if nothing else has been copied since (the change count says).
///
/// What this does not change: while it is there, any program running as you can read it.
#[cfg(target_os = "macos")]
mod pasteboard {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};
    use objc2_foundation::NSString;

    const CURRENT_HOST_ONLY: usize = 1;

    /// Put `value` on the general pasteboard, concealed and for this Mac only. Returns its change count.
    pub fn put(value: &str) -> Option<isize> {
        unsafe {
            let board: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if board.is_null() {
                return None;
            }
            let _: isize = msg_send![board, prepareForNewContentsWithOptions: CURRENT_HOST_ONLY];
            let text = NSString::from_str(value);
            let plain = NSString::from_str("public.utf8-plain-text");
            let written: bool = msg_send![board, setString: &*text, forType: &*plain];
            if !written {
                return None;
            }
            let concealed = NSString::from_str("org.nspasteboard.ConcealedType");
            let nothing = NSString::from_str("");
            let _: bool = msg_send![board, setString: &*nothing, forType: &*concealed];
            let change: isize = msg_send![board, changeCount];
            Some(change)
        }
    }

    /// Clear the pasteboard if it still holds what `put` left there.
    pub fn clear_if_unchanged(change: isize) -> bool {
        unsafe {
            let board: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if board.is_null() {
                return false;
            }
            let now: isize = msg_send![board, changeCount];
            if now != change {
                return false;
            }
            let _: isize = msg_send![board, clearContents];
            true
        }
    }

    /// Against the real pasteboard, so it replaces whatever this Mac has copied: run on request only.
    ///   cargo test pasteboard -- --ignored
    #[cfg(test)]
    mod tests {
        use super::*;

        fn held(kind: &str) -> Option<String> {
            unsafe {
                let board: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
                let kind = NSString::from_str(kind);
                let found: *mut NSString = msg_send![board, stringForType: &*kind];
                if found.is_null() { None } else { Some((*found).to_string()) }
            }
        }

        #[test]
        #[ignore = "replaces this Mac's clipboard"]
        fn a_copied_value_is_marked_secret_and_taken_off_again() {
            let change = put("passbook-clipboard-check").expect("the pasteboard");
            assert_eq!(held("public.utf8-plain-text").as_deref(), Some("passbook-clipboard-check"));
            assert!(held("org.nspasteboard.ConcealedType").is_some(), "not marked as a secret");

            assert!(clear_if_unchanged(change), "it was still ours and was not cleared");
            assert_eq!(held("public.utf8-plain-text"), None);

            // Something copied since is not this app's to clear.
            let ours = put("passbook-clipboard-check").expect("the pasteboard");
            let later = put("copied afterwards").expect("the pasteboard");
            assert!(!clear_if_unchanged(ours));
            assert_eq!(held("public.utf8-plain-text").as_deref(), Some("copied afterwards"));
            assert!(clear_if_unchanged(later));
        }
    }
}

// ── sign-ins ───────────────────────────────────────────────────────────────
//
// An OAuth grant is a credential with a clock on it. The window shows whether
// each one is still live and can renew or forget one; connecting opens a
// browser, so it is spawned rather than awaited — a Tauri command that blocked
// for three minutes waiting on a person would freeze the window.

#[tauri::command(async)]
fn oauth_state() -> Result<Value, String> {
    run_json(&["oauth", "--json"])
}

/// Balances (`passbook balances`, passbook_balances.py): off until turned on, then what each service account
/// has left. The CLI reads the providers and keeps the numbers for two minutes; `fresh` asks them again now.
#[tauri::command(async)]
fn balances_state(fresh: Option<bool>) -> Result<Value, String> {
    let status = run_json(&["balances", "status", "--json"])?;
    if !status.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(serde_json::json!({ "enabled": false, "providers": [] }));
    }
    if fresh.unwrap_or(false) {
        run_json(&["balances", "--fresh", "--json", "--app", "passbook-app"])
    } else {
        run_json(&["balances", "--json", "--app", "passbook-app"])
    }
}

/// Turn the Balances page on (and read once) or off (and forget the last readings).
#[tauri::command(async)]
fn balances_enable(on: bool) -> Result<Value, String> {
    run(&["balances", if on { "enable" } else { "disable" }, "--json"])?;
    if on {
        balances_state(Some(true))
    } else {
        Ok(serde_json::json!({ "enabled": false, "providers": [] }))
    }
}

/// Each provider's own logo, from its own site, as `data:` addresses (passbook_logos.py). Asked apart from
/// the numbers because the first time visits every site; kept for a month after that. Nothing while off.
#[tauri::command(async)]
fn balances_icons() -> Result<Value, String> {
    let status = run_json(&["balances", "status", "--json"])?;
    if !status.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(serde_json::json!({ "icons": {} }));
    }
    run_json(&["balances", "icons", "--json"])
}

/// What "full" is for a provider's meter, or `None` to go back to the last top-up seen. The window sends
/// an id and a number; the CLI checks the id against its catalog.
#[tauri::command(async)]
fn balances_full(id: String, amount: Option<f64>) -> Result<Value, String> {
    let id = id.trim();
    // A second account's row is `provider/KEY_NAME` (`fal/FAL_KEY_BACKUP`); it starts as a provider id
    // does, so it can never read as an option.
    let first_ok = id.chars().next().map_or(false, |c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !first_ok || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '_')) {
        return Err("Which provider?".into());
    }
    let amount = match amount {
        Some(amount) if amount.is_finite() && amount > 0.0 && amount < 1e12 => format!("{amount}"),
        Some(_) => return Err("Type what a full account holds, as a number.".into()),
        None => "clear".to_string(),
    };
    run(&["balances", "full", id, amount.as_str()])?;
    balances_state(Some(false))
}

/// The credit balance a person read in a provider's console, for one that reports only spend (OpenAI,
/// Anthropic): PassBook takes off what is spent after. `None` clears it. The CLI checks the id against its
/// catalog and reads the account once, so what today had already cost is not taken off.
#[tauri::command(async)]
fn balances_known(id: String, amount: Option<f64>) -> Result<Value, String> {
    let id = id.trim();
    let first_ok = id.chars().next().map_or(false, |c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !first_ok || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '_')) {
        return Err("Which account?".into());
    }
    let amount = match amount {
        Some(amount) if amount.is_finite() && amount >= 0.0 && amount < 1e12 => format!("{amount}"),
        Some(_) => return Err("Type the balance as a number, like 247.57.".into()),
        None => "clear".to_string(),
    };
    run(&["balances", "known", id, amount.as_str(), "--app", "passbook-app"])?;
    balances_state(Some(false))
}

/// Credits a plan adds each month (Claude plans that include API credits), and the day of the month they
/// refill: the row's meter then counts what is spent since each refill against them. `None` clears it.
#[tauri::command(async)]
fn balances_monthly(id: String, amount: Option<f64>, day: Option<u32>) -> Result<Value, String> {
    let id = id.trim();
    let first_ok = id.chars().next().map_or(false, |c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !first_ok || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '_')) {
        return Err("Which account?".into());
    }
    let day = day.unwrap_or(1);
    if !(1..=31).contains(&day) {
        return Err("Say the day of the month the credits refill, 1 to 31.".into());
    }
    let day = day.to_string();
    match amount {
        Some(amount) if amount.is_finite() && amount > 0.0 && amount < 1e12 => {
            let amount = format!("{amount}");
            run(&["balances", "monthly", id, amount.as_str(), day.as_str(), "--app", "passbook-app"])?;
        }
        Some(_) => return Err("Type the monthly credits as a number, like 200.".into()),
        None => {
            run(&["balances", "monthly", id, "clear", "--app", "passbook-app"])?;
        }
    }
    balances_state(Some(false))
}

/// Sign in to a provider's own web console so Balances can read the credit figure it shows (Anthropic shows
/// credits nowhere else). A private window of its own opens on the console's sign-in page: it keeps nothing
/// after it closes, and it is not `main`, so the capability gives it no PassBook command. When the console's
/// sign-in cookie appears, the window's cookies go to the CLI on stdin (`balances console-save`), which keeps
/// them sealed, for the balance readers only, and never sends them to another machine; then it closes.
#[tauri::command]
async fn console_signin(app: tauri::AppHandle, provider: String) -> Result<Value, String> {
    use std::io::Write;
    use std::process::Stdio;
    use std::time::Duration;

    let provider = provider.trim().to_string();
    if provider.is_empty() || !provider.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
        return Err("Which console?".into());
    }
    let asked = provider.clone();
    let info = tauri::async_runtime::spawn_blocking(move || run_json(&["balances", "console-login", asked.as_str()]))
        .await
        .map_err(|error| format!("Could not wait for {error}"))??;
    let text = |name: &str| info.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
    let (login, cookie_url, cookie_name, title) = (text("login"), text("cookieUrl"), text("cookie"), text("name"));
    // Google will not sign in to a window that does not say it is a browser (it reads an embedded view as
    // unsafe), and the console's "Continue with Google" opens a pop-up: both are handled below.
    let agent = text("userAgent");
    let login: tauri::Url = login.parse().map_err(|_| "The console's address could not be read.".to_string())?;
    let target: tauri::Url = cookie_url.parse().map_err(|_| "The console's address could not be read.".to_string())?;

    let label = format!("console-{provider}");
    if let Some(open) = app.get_webview_window(&label) {
        let _ = open.set_focus();
        return Err("The sign-in window is already open.".into());
    }
    // A pop-up (Google's sign-in) opens as a window of its own that shares this window's private session, so
    // what it signs in to is what this window then holds. 1.10.19 let pop-ups open in a session of their own,
    // and Google sign-in ended in "There was an error logging you in" (Liam, 2026-10-19).
    let popups = app.clone();
    let popup_base = label.clone();
    let popup_agent = agent.clone();
    let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut builder = tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::External(login))
        .title(format!("Sign in to {title} · PassBook"))
        .inner_size(520.0, 760.0)
        .incognito(true)
        .on_new_window(move |_url, features| {
            let n = opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut child = tauri::WebviewWindowBuilder::new(&popups, format!("{popup_base}-popup-{n}"),
                    tauri::WebviewUrl::External("about:blank".parse().expect("a fixed address")))
                .window_features(features)
                .title("Sign in · PassBook");
            if !popup_agent.is_empty() {
                child = child.user_agent(&popup_agent);
            }
            match child.build() {
                Ok(window) => tauri::webview::NewWindowResponse::Create { window },
                Err(_) => tauri::webview::NewWindowResponse::Deny,
            }
        });
    if !agent.is_empty() {
        builder = builder.user_agent(&agent);
    }
    builder.build().map_err(|error| format!("Could not open the sign-in window: {error}"))?;

    // Cookie reads stay off the main thread (they deadlock there on Windows). Fifteen minutes to sign in.
    let handle = app.clone();
    let waiting = label.clone();
    let header = tauri::async_runtime::spawn_blocking(move || -> Result<Zeroizing<String>, String> {
        for _ in 0..900 {
            std::thread::sleep(Duration::from_secs(1));
            let Some(window) = handle.get_webview_window(&waiting) else {
                return Err("The sign-in window was closed before signing in.".into());
            };
            // All of the window's cookies, kept to the console's host. `cookies_for_url` answered none on macOS
            // while `cookies()` held the signed-in cookie (measured in a real build, 2026-10-19), so 1.10.19's
            // window waited forever.
            let host = target.host_str().unwrap_or_default().to_string();
            let ours = |cookie: &tauri::webview::Cookie<'static>| {
                cookie.domain().map_or(false, |domain| {
                    let domain = domain.trim_start_matches('.');
                    host == domain || host.ends_with(&format!(".{domain}"))
                })
            };
            if let Ok(cookies) = window.cookies().map(|all| all.into_iter().filter(|cookie| ours(cookie)).collect::<Vec<_>>()) {
                if cookies.iter().any(|cookie| cookie.name() == cookie_name && !cookie.value().is_empty()) {
                    let header = Zeroizing::new(cookies.iter().map(|cookie| format!("{}={}", cookie.name(), cookie.value()))
                        .collect::<Vec<_>>().join("; "));
                    // Its pop-ups go with it.
                    for (name, other) in handle.webview_windows() {
                        if name.starts_with(&format!("{waiting}-popup-")) {
                            let _ = other.close();
                        }
                    }
                    let _ = window.close();
                    return Ok(header);
                }
            }
        }
        if let Some(window) = handle.get_webview_window(&waiting) {
            let _ = window.close();
        }
        Err("Signing in took too long; nothing was kept.".into())
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))??;

    let saving = provider.clone();
    let saved = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let mut child = passbook_command()
            .args(["balances", "console-save", saving.as_str(), "--json", "--app", "passbook-app"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("Could not run PassBook: {error}"))?;
        {
            let stdin = child.stdin.as_mut().ok_or("Could not write to PassBook")?;
            stdin.write_all(header.as_bytes()).map_err(|error| format!("Could not write to PassBook: {error}"))?;
        }
        let output = child.wait_with_output().map_err(|error| format!("PassBook did not finish: {error}"))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        serde_json::from_slice(&output.stdout).map_err(|_| "PassBook kept the sign-in but did not say so.".to_string())
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))??;
    let state = tauri::async_runtime::spawn_blocking(|| balances_state(Some(false)))
        .await
        .map_err(|error| format!("Could not wait for {error}"))??;
    Ok(serde_json::json!({ "saved": saved, "state": state }))
}

/// Telegram alerts for balances, through the owner's own bot (passbook_alerts.py): where they go, whether
/// they are on, a test message, and the chats that have written to the bot. The bot's token is a key in the
/// store; this only ever passes its NAME.
#[tauri::command(async)]
fn balances_alerts(action: String, key: Option<String>, chat: Option<String>) -> Result<Value, String> {
    if !matches!(action.as_str(), "status" | "on" | "off" | "set" | "test" | "chats") {
        return Err("Unknown alerts action".into());
    }
    let mut args = vec!["balances".to_string(), "alerts".to_string(), action, "--json".to_string(),
                        "--app".to_string(), "passbook-app".to_string()];
    if let Some(key) = key.map(|key| key.trim().to_string()).filter(|key| !key.is_empty()) {
        if !key.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            return Err("That is not a key's name.".into());
        }
        args.extend(["--key".to_string(), key]);
    }
    if let Some(chat) = chat.map(|chat| chat.trim().to_string()).filter(|chat| !chat.is_empty()) {
        if !chat.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '@') {
            return Err("A chat is a number, or a public channel's @name.".into());
        }
        // `--chat=-100…`: a group's id starts with a dash, which must not read as another option.
        args.push(format!("--chat={chat}"));
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_json(&borrowed)
}

/// Open a provider's own billing page to top up. Only a provider id goes to the CLI, which looks the address
/// up in its catalog: the window never hands it a URL to open.
#[tauri::command(async)]
fn balances_open(id: String, keys: Option<bool>) -> Result<(), String> {
    let id = id.trim();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err("Which provider?".into());
    }
    // `keys`: the provider's page for making a key (the one a balance-only key is made on), not billing.
    if keys.unwrap_or(false) {
        run(&["balances", "open", id, "--keys"])?;
    } else {
        run(&["balances", "open", id])?;
    }
    Ok(())
}

/// The Updates page: this app (update.rs), the command line it drives, and the background service.
///
/// Three things, because they are three installs. The app is replaced by Tauri's updater; the command
/// line by `passbook update`, through whatever installed it (uv, pipx, pip), or with the app when it is
/// the copy inside it; and the service keeps running the version it was started from until restarted.
///
/// These two are `async fn`, unlike every other command here, because the updater is async and a command
/// must not block on it (update.rs says what happened when one did). The CLI calls inside them are still
/// blocking, so each goes to the blocking pool rather than stalling the runtime.
#[tauri::command]
async fn update_state(app: tauri::AppHandle) -> Result<Value, String> {
    // The CLI not answering (too old to know `--json`, or missing) is shown beside the app's own answer.
    let cli = cli_update_state().await;
    let found = update::check(&app).await;
    Ok(serde_json::json!({ "app": found, "cli": cli, "releases": update::RELEASES,
        "serviceNote": SERVICE_NOTE.lock().map(|s| s.clone()).unwrap_or_default(),
        "automatic": cfg!(target_os = "macos").then(|| update::automatic(&app)) }))
}

#[tauri::command(async)]
fn set_automatic_updates(app: tauri::AppHandle, enabled: bool) -> Result<bool, String> {
    update::set_automatic(&app, enabled)
}

/// `passbook update --json`, off the async runtime.
async fn cli_update_state() -> Value {
    tauri::async_runtime::spawn_blocking(|| run_json(&["update", "--json"]))
        .await
        .map_err(|error| error.to_string())
        .and_then(|answer| answer)
        .unwrap_or_else(|error| serde_json::json!({ "error": error }))
}

/// Bring the command line and then the app to the newest release, and restart into it.
///
/// The command line goes first: the window drives it, so a new window over an old CLI can call a command
/// that is not there yet, while a new CLI under an old window is only a page it has not grown. If it
/// cannot be updated (a locked install needs `sudo passbook update`), that is said and the app is left
/// alone, unless `app_only` asks for the app regardless.
#[tauri::command]
async fn update_install(app: tauri::AppHandle, app_only: Option<bool>, automatic: Option<bool>) -> Result<Value, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static INSTALLING: AtomicBool = AtomicBool::new(false);
    struct InstallGuard;
    impl Drop for InstallGuard {
        fn drop(&mut self) { INSTALLING.store(false, Ordering::Release); }
    }
    let background = automatic.unwrap_or(false);
    if INSTALLING.swap(true, Ordering::AcqRel) {
        return Ok(serde_json::json!({"deferred": true}));
    }
    let guard = InstallGuard;
    if !background && !app_only.unwrap_or(false) {
        let cli = cli_update_state().await;
        let flag = |name: &str| cli.get(name).and_then(Value::as_bool).unwrap_or(false);
        if flag("behind") && flag("can_update") {
            tauri::async_runtime::spawn_blocking(|| run(&["update"]))
                .await
                .map_err(|error| error.to_string())
                .and_then(|answer| answer)
                .map_err(|error| format!("The command line could not be updated. {error}"))?;
        }
    }
    if let Some(version) = update::install(&app, background).await? {
        // Keep the lock until the replacement process starts.
        std::mem::forget(guard);
        queue_collector_refresh(&app);
        // Both installation paths finish the same migration on launch.
        if background { app.restart(); }
        // Answer first, so the page can say it is restarting, then restart into the new copy.
        let handle = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(900));
            handle.restart();
        });
        return Ok(serde_json::json!({ "restarting": true, "version": version }));
    }
    if background { return Ok(serde_json::json!({"deferred": true})); }
    update_state(app).await
}

#[tauri::command(async)]
fn oauth_refresh(id: String) -> Result<Value, String> {
    if id.trim().is_empty() {
        return Err("Which sign-in?".into());
    }
    run(&["oauth", "refresh", id.trim()])?;
    oauth_state()
}

#[tauri::command(async)]
fn oauth_disconnect(id: String) -> Result<Value, String> {
    if id.trim().is_empty() {
        return Err("Which sign-in?".into());
    }
    run(&["oauth", "remove", id.trim(), "--yes"])?;
    oauth_state()
}

/// The arguments for `passbook oauth add`, from what the window's form held. Every option is written
/// `--name=value` and the positionals come after `--`, so nothing typed into the form (a label that
/// starts with a dash, say) is ever read as an option.
fn oauth_add_args(provider: &str, label: &str, client_id: &str, has_secret: bool,
                  authorize_url: &str, token_url: &str, scope: &str) -> Result<Vec<String>, String> {
    let provider = provider.trim().to_lowercase();
    if !["google", "github", "microsoft", "custom"].contains(&provider.as_str()) {
        return Err("Choose a provider.".into());
    }
    let (label, client_id) = (label.trim(), client_id.trim());
    if client_id.is_empty() {
        return Err("Paste the client ID you registered with the provider.".into());
    }
    let fields = [label, client_id, authorize_url.trim(), token_url.trim(), scope.trim()];
    if fields.iter().any(|f| f.chars().any(char::is_control)) {
        return Err("A field has a line break or another control character in it.".into());
    }
    if provider == "custom" && (authorize_url.trim().is_empty() || token_url.trim().is_empty()) {
        return Err("A custom provider needs its sign-in address and its token address.".into());
    }
    let mut args = vec!["oauth".to_string(), "add".into(), format!("--client-id={client_id}")];
    if has_secret {
        args.push("--client-secret-stdin".into());
    }
    for (flag, value) in [("--authorize-url", authorize_url), ("--token-url", token_url), ("--scope", scope)] {
        if !value.trim().is_empty() {
            args.push(format!("{flag}={}", value.trim()));
        }
    }
    args.push("--".into());
    args.push(provider);
    if !label.is_empty() {
        args.push(label.to_string());
    }
    Ok(args)
}

/// Describe a sign-in from the window's form (`passbook oauth add`). A client secret goes in on stdin,
/// never as an argument, and the CLI files it in the store like any other credential.
#[tauri::command(async)]
fn oauth_add(provider: String, label: String, client_id: String, client_secret: String,
             authorize_url: String, token_url: String, scope: String) -> Result<Value, String> {
    use std::io::Write;
    use std::process::Stdio;

    let secret = Zeroizing::new(client_secret);
    let args = oauth_add_args(&provider, &label, &client_id, !secret.trim().is_empty(),
                              &authorize_url, &token_url, &scope)?;
    let mut child = passbook_command()
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        if !secret.trim().is_empty() {
            let line = Zeroizing::new(format!("{}\n", secret.trim()));
            stdin.write_all(line.as_bytes()).map_err(|error| format!("Could not write to PassBook: {error}"))?;
        }
    }
    let output = child.wait_with_output().map_err(|error| format!("PassBook did not finish: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() { format!("PassBook exited with status {}", output.status) } else { detail });
    }
    oauth_state()
}

/// Start a browser sign-in. Returns as soon as it is running; the window polls
/// `oauth_state` to find out how it went.
#[tauri::command(async)]
fn oauth_connect(id: String) -> Result<Value, String> {
    use std::process::Stdio;

    if id.trim().is_empty() {
        return Err("Which sign-in?".into());
    }
    passbook_command()
        .args(["oauth", "connect", id.trim()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("Could not start the sign-in: {error}"))?;
    Ok(Value::Bool(true))
}

// ── GitHub: a connection, and keys sent as Actions secrets ─────────────────
//
// Everything goes through `passbook github …`, like the rest of this window.
// The only value that ever crosses here is a token the person pasted, and it
// goes to the CLI's stdin, never an argument; the secrets themselves are read,
// sealed to GitHub's key and sent by the CLI, and never reach the webview.

#[tauri::command(async)]
fn github_state() -> Result<Value, String> {
    run_json(&["github", "status", "--json"])
}

/// Write `input` to a PassBook command's stdin and return its stdout, parsed.
/// A non-zero exit still returns stdout when it is JSON: `github push` reports
/// every secret, including the ones that failed.
fn run_with_input(args: &[&str], input: &str) -> Result<Value, String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = passbook_command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    {
        let stdin = child.stdin.as_mut().ok_or("Could not write to PassBook")?;
        stdin
            .write_all(input.as_bytes())
            .map_err(|error| format!("Could not write to PassBook: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("PassBook did not finish: {error}"))?;
    let stdout = Zeroizing::new(output.stdout);
    let parsed = serde_json::from_slice::<Value>(&stdout);
    if output.status.success() || parsed.is_ok() {
        return parsed.map_err(|error| format!("PassBook returned something unreadable: {error}"));
    }
    Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
}

/// Connect with a token the person pasted. It goes to stdin and is wiped here.
#[tauri::command(async)]
fn github_connect_token(token: String) -> Result<Value, String> {
    let token = Zeroizing::new(token);
    if token.trim().is_empty() {
        return Err("Paste a token first.".into());
    }
    run_with_input(&["github", "connect", "--token-stdin", "--json"], token.trim())?;
    github_state()
}

/// Copy the GitHub CLI's login. The window has already asked the person.
#[tauri::command(async)]
fn github_connect_gh() -> Result<Value, String> {
    run(&["github", "connect", "--from-gh", "--yes", "--json"])?;
    github_state()
}

/// Start a device sign-in and return at once; the code appears in
/// `github_state().pending` for the window to show while GitHub waits.
#[tauri::command(async)]
fn github_connect_device(client_id: String) -> Result<Value, String> {
    use std::process::Stdio;

    let mut args = vec!["github", "connect", "--device", "--json"];
    if !client_id.trim().is_empty() {
        args.push("--client-id");
        args.push(client_id.trim());
    }
    passbook_command()
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("Could not start the sign-in: {error}"))?;
    Ok(Value::Bool(true))
}

#[tauri::command(async)]
fn github_disconnect() -> Result<Value, String> {
    run(&["github", "disconnect", "--yes"])?;
    github_state()
}

#[tauri::command(async)]
fn github_targets() -> Result<Value, String> {
    run_json(&["github", "targets", "--json"])
}

#[tauri::command(async)]
fn github_environments(repo: String) -> Result<Value, String> {
    if repo.trim().is_empty() {
        return Err("Which repository?".into());
    }
    run_json(&["github", "environments", repo.trim(), "--json"])
}

/// Which of these names already exist at the target, and when they changed.
#[tauri::command(async)]
fn github_check(repo: String, env: String, org: String, visibility: String,
                names: Vec<String>) -> Result<Value, String> {
    if names.is_empty() {
        return Ok(serde_json::json!({ "secrets": [] }));
    }
    let mut args: Vec<&str> = vec!["github", "check"];
    args.extend(names.iter().map(|name| name.as_str()));
    for (flag, value) in [("--repo", &repo), ("--env", &env), ("--org", &org)] {
        if !value.trim().is_empty() {
            args.push(flag);
            args.push(value.trim());
        }
    }
    if !org.trim().is_empty() && !visibility.trim().is_empty() {
        args.push("--visibility");
        args.push(visibility.trim());
    }
    args.push("--json");
    run_json(&args)
}

/// Send the reviewed plan: names and a target, never a value.
#[tauri::command(async)]
fn github_push(plan: Value) -> Result<Value, String> {
    run_with_input(&["github", "push", "--plan-stdin"], &plan.to_string())
}

// ── organising the store: groups, audiences, the matrix ────────────────────
//
// These change who can read what, so they go through the same CLI every other
// surface uses rather than editing the policy file directly. A second writer
// with its own idea of the format is how two surfaces start disagreeing about
// who has access.

/// Pin keys to a group. An empty group returns them to inference from the name.
#[tauri::command(async)]
fn set_key_group(group: String, names: Vec<String>) -> Result<Value, String> {
    if names.is_empty() {
        return Err("Which keys?".into());
    }
    let mut args: Vec<&str> = vec!["group", "set", group.trim()];
    for name in &names {
        args.push(name.trim());
    }
    run(&args)?;
    state()
}

/// Set the reach of several keys at once.
///
/// The CLI loops and reports per key, so one key owned by another workspace
/// refuses without stopping the rest — and its refusal comes back verbatim,
/// because "denied" with no cause is what makes people stop using a control.
#[tauri::command(async)]
fn set_keys_scope(names: Vec<String>, scope: String) -> Result<Value, String> {
    if names.is_empty() {
        return Err("Nothing selected.".into());
    }
    let flag = match scope.as_str() {
        "workspace" => "--workspace",
        "machine" => "--machine",
        "tailnet" => "--tailnet",
        other => return Err(format!("unknown scope: {other}")),
    };
    let mut args: Vec<&str> = vec!["scope", "set"];
    for name in &names {
        args.push(name.trim());
    }
    args.push(flag);
    // A partial refusal is not a failure of the whole action: whatever changed
    // has changed, and the window needs the new state either way.
    let outcome = run(&args);
    let refreshed = state()?;
    match outcome {
        Ok(_) => Ok(refreshed),
        Err(detail) => Ok(serde_json::json!({ "state": refreshed, "partial": detail })),
    }
}

/// Delete several keys at once. The window asks first.
#[tauri::command(async)]
fn remove_keys(names: Vec<String>) -> Result<Value, String> {
    if names.is_empty() {
        return Err("Nothing selected.".into());
    }
    let mut args: Vec<&str> = vec!["remove"];
    for name in &names {
        args.push(name.trim());
    }
    run(&args)?;
    state()
}

/// How far a key reaches: this workspace, the machine, or the tailnet.
///
/// The CLI refuses when this workspace does not own the key, and that refusal is
/// shown verbatim rather than softened — "only the acme workspace can change
/// this" is the whole answer, and rewording it would lose which workspace to go
/// and ask.
#[tauri::command(async)]
fn set_key_scope(name: String, scope: String) -> Result<Value, String> {
    if name.trim().is_empty() {
        return Err("Which key?".into());
    }
    let flag = match scope.as_str() {
        "workspace" => "--workspace",
        "machine" => "--machine",
        "tailnet" => "--tailnet",
        other => return Err(format!("unknown scope: {other}")),
    };
    run(&["scope", "set", name.trim(), flag])?;
    state()
}

/// Say who a key is for: everyone, only these apps, or everyone except these.
///
/// The verb stays `agents` even though the CLI now calls it `apps`: `agents` is
/// an alias on the new CLI and the only name on an older one, and the app is
/// routinely newer than the `passbook` it shells out to.
#[tauri::command(async)]
fn set_key_audience(name: String, mode: String, agents: Vec<String>) -> Result<Value, String> {
    if name.trim().is_empty() {
        return Err("Which key?".into());
    }
    let mut args: Vec<&str> = vec!["agents", "set", name.trim()];
    match mode.as_str() {
        "all" => args.push("--everyone"),
        "include" => args.push("--only"),
        "exclude" => args.push("--block"),
        other => return Err(format!("unknown audience: {other}")),
    }
    if mode != "all" {
        if agents.is_empty() {
            return Err("Name at least one app.".into());
        }
        for agent in &agents {
            args.push(agent.trim());
        }
    }
    run(&args)?;
    state()
}

/// Which apps can read which keys. Fetched on demand: a full grid over a
/// large store is not something to ship with every background refresh.
///
/// `--agent` for the same reason as above: `--app` is the new spelling, this
/// one works on every CLI that has ever shipped.
#[tauri::command(async)]
fn access_matrix(agents: Vec<String>) -> Result<Value, String> {
    let mut args: Vec<&str> = vec!["matrix", "--json"];
    if !agents.is_empty() {
        args.push("--agent");
        for agent in &agents {
            args.push(agent.trim());
        }
    }
    run_json(&args)
}

// ── the vault: profiles, sign-in, and sealing ──────────────────────────────
//
// A sealed store is unreadable until somebody signs in, so these are the
// commands that decide whether this machine has any credentials at all right
// now. The password reaches the CLI on stdin and nowhere else — never as an
// argument, which every process listing on the machine can read.

fn run_with_password(args: &[&str], password: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = passbook_command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run PassBook: {error}"))?;
    {
        let stdin = child.stdin.as_mut().ok_or("Could not write to PassBook")?;
        writeln!(stdin, "{password}").map_err(|error| format!("Could not write to PassBook: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("PassBook did not finish: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(if detail.is_empty() {
            "That did not open the vault.".to_string()
        } else {
            detail.to_string()
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Everything a sign-in screen needs: locked or open, and who could open it.
#[tauri::command(async)]
fn vault_state() -> Result<Value, String> {
    run_json(&["vault", "--json"])
}

/// Whether a Focus mode hides a request for a key from its owner (`passbook focus`).
/// A CLI too old to know the command answers as "cannot tell", never as an error on screen.
#[tauri::command(async)]
fn focus_state() -> Value {
    run_json(&["focus", "--json"]).unwrap_or_else(|_| serde_json::json!({ "supported": false, "readable": false }))
}

/// Open the system's Focus or notification settings, where PassBook is let through.
/// Two fixed pages, named by one word each; the URLs live in passbook_focus.py.
#[tauri::command(async)]
fn open_focus_settings(page: String) -> Result<Value, String> {
    if page != "focus" && page != "notifications" {
        return Err("That is not a settings page PassBook opens.".into());
    }
    run(&["focus", "--open", page.as_str()])?;
    Ok(serde_json::json!({ "opened": page }))
}

/// The fewest characters a new vault password may have: `MIN_PASSWORD` in passbook_vault.py, which is
/// where the rule is. This is its length only, said before a command is started. The rest of it (the
/// passwords anybody tries first) is refused by the command, in the same words wherever it is typed.
const MIN_PASSWORD: usize = 12;

fn too_short_for_a_vault(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!(
            "A vault password must be at least {MIN_PASSWORD} characters. Three or four unrelated words is enough."
        ));
    }
    Ok(())
}

/// Change this vault's password, by typing the one it has.
///
/// Two lines to the command, the current password and then the new one, so neither is ever an argument.
/// The data key does not change, so nothing is re-encrypted and nobody is signed out.
#[tauri::command(async)]
fn vault_change_password(current: String, fresh: String, workspace: String) -> Result<Value, String> {
    if current.is_empty() {
        return Err("Type the password this vault has now.".into());
    }
    too_short_for_a_vault(&fresh)?;
    if current.contains('\n') || fresh.contains('\n') {
        return Err("A password cannot hold a line break.".into());
    }
    let mut args = vec!["password", "--password-stdin"];
    if !workspace.trim().is_empty() {
        args.push("--workspace");
        args.push(workspace.trim());
    }
    run_with_password(&args, &format!("{current}\n{fresh}"))?;
    vault_state()
}

/// Open the vault. An empty `duration` takes the CLI's default, which is a
/// session that lasts until somebody locks it — agents read credentials at
/// four in the morning, and a vault that closes itself overnight does not
/// protect anything, it just stops the work.
#[tauri::command(async)]
fn vault_signin(
    profile: String,
    password: String,
    duration: String,
    workspace: String,
) -> Result<Value, String> {
    if password.is_empty() {
        return Err("Enter your vault password.".into());
    }
    // The broker is what holds the opened vault, so there has to be one.
    let _ = run(&["broker", "start"]);
    let mut args = vec!["signin", "--password-stdin"];
    if !profile.trim().is_empty() {
        args.push("--profile");
        args.push(profile.trim());
    }
    if !workspace.trim().is_empty() {
        args.push("--workspace");
        args.push(workspace.trim());
    }
    if !duration.trim().is_empty() {
        args.push("--for");
        args.push(duration.trim());
    }
    run_with_password(&args, &password)?;
    let mut state = vault_state()?;
    // Only this moment knows what the password is like. A vault made under the old floor of eight
    // characters still opens; the page offers to change it (securityGroup), and that is all this is for.
    if let Some(fields) = state.as_object_mut() {
        fields.insert("password_short".into(), Value::Bool(password.chars().count() < MIN_PASSWORD));
    }
    Ok(state)
}

/// Wrap a workspace's data key with a passkey's PRF output.
///
/// The WebAuthn ceremony happens in the window, because that is the only place
/// with an authenticator; the secret it returns crosses one pipe and is used
/// once. It is never stored — storing it would make the ceremony decorative.
#[tauri::command(async)]
fn vault_add_passkey(
    workspace: String,
    credential_id: String,
    prf_secret: String,
    label: String,
    rp_id: String,
    password: String,
) -> Result<Value, String> {
    if credential_id.trim().is_empty() || prf_secret.trim().is_empty() {
        return Err("That passkey returned nothing to wrap the key with.".into());
    }
    if password.is_empty() {
        return Err("The vault password is needed once, to wrap the key.".into());
    }
    let mut args = vec![
        "passkey", "enrol",
        "--credential-id", credential_id.trim(),
        "--label", if label.trim().is_empty() { "This device" } else { label.trim() },
        "--password-stdin",
    ];
    if !rp_id.trim().is_empty() {
        args.push("--rp-id");
        args.push(rp_id.trim());
    }
    if !workspace.trim().is_empty() {
        args.push("--workspace");
        args.push(workspace.trim());
    }
    // The PRF secret first, then the password — the order `passkey enrol` reads
    // them in. Both leave this process on stdin and neither is ever an argv.
    let feed = format!("{}\n{}", prf_secret.trim(), password);
    run_with_password(&args, &feed)?;
    vault_state()
}

/// Open the vault with a passkey the window has just exercised.
///
/// The lock screen has offered "Unlock with passkey" since the gate was built
/// and nothing was listening: the button had no handler, and there was no
/// command for one to call. It did not look broken, which is the worst way for
/// a control on a lock screen to be broken.
///
/// The PRF secret goes over stdin exactly as enrolment sends it. It is a key,
/// not a name, and an argv is readable by anything on this machine.
#[tauri::command(async)]
fn vault_signin_passkey(
    workspace: String,
    credential_id: String,
    prf_secret: String,
    duration: String,
) -> Result<Value, String> {
    if credential_id.trim().is_empty() || prf_secret.trim().is_empty() {
        return Err("That passkey returned nothing to open the vault with.".into());
    }
    let wanted = if duration.trim().is_empty() { "always" } else { duration.trim() };
    let mut args = vec!["signin", "--passkey", credential_id.trim(), "--for", wanted];
    if !workspace.trim().is_empty() {
        args.push("--workspace");
        args.push(workspace.trim());
    }
    run_with_password(&args, prf_secret.trim())?;
    vault_state()
}

// ── pairing machines, for guarded keys ─────────────────────────────────────

/// Pair with another of the owner's machines, confirmed with this vault's password
/// (`passbook pair add CODE --fingerprint FP --password-stdin --json`). The code and fingerprint come from that
/// machine's card, which `sync_status` read; the four words both screens show are how a person knows it is theirs.
#[tauri::command(async)]
fn pair_add(code: String, fingerprint: String, password: String) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err("Type this vault's password to pair.".into());
    }
    run_json_with_passphrase(
        &["pair", "add", code.trim(), "--fingerprint", fingerprint.trim(), "--password-stdin", "--json"],
        password.as_str(),
    )
}

/// The same, confirmed with Touch ID: the passkey's PRF output goes to the CLI on stdin, as for sign-in.
#[tauri::command(async)]
fn pair_add_passkey(code: String, fingerprint: String, credential_id: String, prf_secret: String) -> Result<Value, String> {
    let prf_secret = Zeroizing::new(prf_secret);
    if credential_id.trim().is_empty() || prf_secret.trim().is_empty() {
        return Err("That passkey returned nothing to confirm with.".into());
    }
    run_json_with_passphrase(
        &["pair", "add", code.trim(), "--fingerprint", fingerprint.trim(), "--passkey", credential_id.trim(), "--json"],
        prf_secret.trim(),
    )
}

/// Stop sending guarded keys to a paired machine (`passbook pair remove FP`).
#[tauri::command(async)]
fn pair_remove(fingerprint: String) -> Result<Value, String> {
    run_json(&["pair", "remove", fingerprint.trim(), "--json"])
}

/// Whether this device can verify its owner, and what to call it.
///
/// Asked before anything is drawn, so the window never offers a button that
/// cannot work — which is exactly what "Add a passkey" was doing.
#[tauri::command(async)]
fn biometric_status() -> Value {
    let status = passbook_biometric::status();
    serde_json::json!({
        "available": status.available,
        "kind": status.kind.map(|kind| kind.as_str()),
        "label": status.kind.map(|kind| kind.label()),
    })
}

/// Open the vault with Touch ID.
///
/// The person is asked first, and on a yes the vault is opened with a key this app keeps in a keychain item
/// only it may read (`sign_in_with_device`, src/keychain.rs). The key used to be in the keystore, put there by
/// the command line, where `passbook signin --device` from any program opened the vault with no prompt at
/// all: the prompt here was a lock on the window and not on the key. A Mac set up that way is moved over the
/// first time it signs in here, or when the app starts.
///
/// What it still is not: a key bound to the fingerprint itself. The prompt is this app's, and the keychain
/// releases the key to this app. Another program asking the keychain for it is asked for the Mac's password.
#[tauri::command(async)]
async fn vault_signin_device(workspace: String) -> Result<Value, String> {
    let workspace = workspace.trim().to_string();
    let asking = if workspace.is_empty() {
        "unlock PassBook".to_string()
    } else {
        format!("unlock the {workspace} workspace in PassBook")
    };
    tauri::async_runtime::spawn_blocking(move || passbook_biometric::authenticate(&asking))
        .await
        .map_err(|error| format!("Could not wait for {error}"))??;
    sign_in_with_device(&workspace)?;
    vault_state()
}

/// Let this device open the vault, after proving somebody is here.
///
/// The password is needed once, to wrap the vault's key under the one this app makes and keeps. It goes over
/// stdin like every other password in this file, never an argv.
#[tauri::command(async)]
async fn vault_trust_device(password: String, workspace: Option<String>) -> Result<Value, String> {
    if password.is_empty() {
        return Err("The vault password is needed once, to wrap the key.".into());
    }
    let workspace = workspace.unwrap_or_default().trim().to_string();
    tauri::async_runtime::spawn_blocking(|| {
        passbook_biometric::authenticate("let this device open PassBook")
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))??;
    if keychain::available() {
        adopt_device_key(&workspace, Some(&password), false)?;
    } else {
        run_with_password(&["profile", "trust-device", "--yes", "--password-stdin"], &password)?;
    }
    vault_state()
}

/// Whether a restart opens this vault by itself.
///
/// On a Mac this is the app's doing: a login agent starts this program with `--open-vault`, and it opens the
/// vault with the key it keeps (`opened_vault_at_login`). Nothing goes into the keystore, so no other program
/// gains a way in. Elsewhere it is still the command line's two halves, a keystore key and something that
/// runs it at boot.
///
/// Turning it ON needs the password, because it grants this machine the power
/// to open the vault without one from here: that is the last moment anybody is
/// asked. Turning it OFF needs nothing; taking a capability away is never the
/// dangerous direction, and requiring a password to become SAFER is how a
/// setting ends up left on.
#[tauri::command(async)]
async fn set_stay_open(on: bool, password: String) -> Result<Value, String> {
    if !on {
        // The login agent goes, and so does any key in the keystore. Touch ID in this window stays.
        run(&["vault", "--stay-open", "off"])?;
        if keychain::available() {
            for own in device_factors(ROOT_WORKSPACE).unwrap_or_default().iter().filter(|factor| factor.in_app) {
                if let Ok(Some(held)) = keychain::read(&own.id, true) {
                    if held.unattended {
                        let _ = keychain::store(&own.id, &held.key, false);
                    }
                }
            }
        }
        return vault_state();
    }
    if password.is_empty() {
        return Err("The vault password is needed once, to wrap the key.".into());
    }
    tauri::async_runtime::spawn_blocking(|| {
        passbook_biometric::authenticate("let this Mac open PassBook after a restart")
    })
    .await
    .map_err(|error| format!("Could not wait for {error}"))??;
    if !keychain::available() {
        run_with_password(&["vault", "--stay-open", "on", "--yes", "--password-stdin"], &password)?;
        return vault_state();
    }
    // A new key each time this is turned on, wrapped with the password just typed: that is the check that the
    // person asking is the owner, and it retires a key the keystore held for the old way of doing this.
    let (factor, key) = adopt_device_key(ROOT_WORKSPACE, Some(&password), true)?;
    let program = std::env::current_exe().map_err(|error| format!("Could not find PassBook's own program: {error}"))?;
    let program = program.to_string_lossy().to_string();
    if let Err(why) = run(&["vault", "--stay-open", "on", "--yes", "--app-agent", program.as_str()]) {
        // The key stays, as Touch ID; what it may not do is open the vault with nobody here.
        let _ = keychain::store(&factor, &key, false);
        return Err(why);
    }
    vault_state()
}

/// Give a workspace a key of its own, and open it.
///
/// A workspace was always a separate store; until now one vault at the machine
/// root opened all of them, so "which workspace" and "whose key" were separate
/// questions. Creating one here is what makes them the same question: its own
/// library, its own key.
#[tauri::command(async)]
fn vault_create_workspace(name: String, password: String, same_as: Option<String>) -> Result<Value, String> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Give the workspace a name.".into());
    }
    // "The same password as" another workspace is that workspace's password: the CLI takes it only once it opens
    // that workspace, and does not judge it as a new one.
    let same_as = same_as.map(|other| other.trim().to_string()).filter(|other| !other.is_empty());
    if same_as.is_none() {
        too_short_for_a_vault(&password)?;
    }
    let _ = run(&["broker", "start"]);
    let mut args = vec!["profile", "create", "Owner", "--use", "--workspace", name.as_str(), "--password-stdin"];
    if let Some(other) = same_as.as_deref() {
        args.extend(["--same-as", other]);
    }
    run_with_password(&args, &password)?;
    vault_state()
}

/// Close agent access. Not the same button as locking the window.
///
/// Locking the window is a decision about who is at the keyboard; this is a
/// decision about what runs while nobody is. They were one button, so putting
/// the app away at the end of the day also stopped every agent reading
/// credentials overnight — and the way people work around that is to never
/// lock anything.
#[tauri::command(async)]
fn vault_signout(workspace: String, everything: bool) -> Result<Value, String> {
    veil::forget_all();
    let mut args = vec!["signout"];
    if everything {
        args.push("--all");
    } else if !workspace.trim().is_empty() {
        args.push("--workspace");
        args.push(workspace.trim());
    }
    run(&args)?;
    vault_state()
}

#[tauri::command(async)]
fn vault_create_profile(label: String, password: String) -> Result<Value, String> {
    if label.trim().is_empty() {
        return Err("Give the profile a name.".into());
    }
    too_short_for_a_vault(&password)?;
    run_with_password(&["profile", "create", label.trim(), "--password-stdin"], &password)?;
    vault_state()
}

#[tauri::command(async)]
fn vault_use_profile(label: String) -> Result<Value, String> {
    if label.trim().is_empty() {
        return Err("Which profile?".into());
    }
    run(&["profile", "use", label.trim()])?;
    vault_state()
}

/// Turn one change-confirmation on or off.
#[tauri::command(async)]
fn set_confirmation(op: String, required: bool) -> Result<Value, String> {
    let op = op.trim();
    if !["add", "modify", "delete"].contains(&op) {
        return Err(format!("{op} is not a change that can be confirmed"));
    }
    let mut args: Vec<&str> = vec!["confirm", op];
    if !required {
        args.push("--off");
    }
    run(&args)?;
    state()
}

/// Which projects a key is for: every one, only these, or all but these.
#[tauri::command(async)]
fn set_key_projects(name: String, mode: String, projects: Vec<String>) -> Result<Value, String> {
    if name.trim().is_empty() {
        return Err("Which key?".into());
    }
    let mut args: Vec<&str> = vec!["projects", "set", name.trim()];
    match mode.as_str() {
        "all" => args.push("--every"),
        "include" => args.push("--only"),
        "exclude" => args.push("--without"),
        other => return Err(format!("{other} is not a project rule")),
    }
    let named: Vec<String> = projects
        .iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if mode != "all" && named.is_empty() {
        return Err("Pick at least one project.".into());
    }
    for project in &named {
        args.push(project);
    }
    run(&args)?;
    state()
}

/// Write the store to a file the person picked in a save dialog.
///
/// The passphrase travels to the CLI's stdin like a vault password does, and
/// the values never enter this process: the CLI opens them, encrypts them and
/// writes the file. This side only ever sees a path and a count.
#[tauri::command(async)]
fn export_store(path: String, shape: String, passphrase: String, note: String) -> Result<Value, String> {
    if path.trim().is_empty() {
        return Err("Where should it go?".into());
    }
    let target = path.trim();
    let mut args: Vec<&str> = vec!["export", target];
    match shape.as_str() {
        "plain" => {
            args.push("--plain");
            args.push("--i-understand");
        }
        "gpg" => args.push("--gpg"),
        _ => {}
    }
    if !note.trim().is_empty() {
        args.push("--note");
        args.push(note.trim());
    }
    if shape == "plain" {
        run(&args)?;
    } else {
        if passphrase.chars().count() < MIN_PASSWORD {
            return Err(format!("An export passphrase must be at least {MIN_PASSWORD} characters. \
                                Three or four unrelated words is enough."));
        }
        args.push("--password-stdin");
        run_with_password(&args, &passphrase)?;
    }
    Ok(serde_json::json!({ "ok": true, "path": target, "shape": shape }))
}

/// Look inside an export without importing it.
#[tauri::command(async)]
fn inspect_export(path: String, passphrase: String) -> Result<Value, String> {
    if path.trim().is_empty() {
        return Err("Which file?".into());
    }
    let target = path.trim();
    let args: Vec<&str> = vec!["import", target, "--dry-run", "--password-stdin"];
    let detail = run_with_password(&args, &passphrase)?;
    Ok(serde_json::json!({ "ok": true, "detail": detail }))
}

/// Read an export into this store.
#[tauri::command(async)]
fn import_store(path: String, passphrase: String, overwrite: bool) -> Result<Value, String> {
    if path.trim().is_empty() {
        return Err("Which file?".into());
    }
    let target = path.trim();
    let mut args: Vec<&str> = vec!["import", target, "--password-stdin"];
    if overwrite {
        args.push("--overwrite");
    }
    let detail = run_with_password(&args, &passphrase)?;
    let next = state()?;
    Ok(serde_json::json!({ "ok": true, "detail": detail, "state": next }))
}

/// Mint a recovery code. Returned once, to be written down.
#[tauri::command(async)]
fn make_recovery_code(password: String) -> Result<Value, String> {
    if password.is_empty() {
        return Err("The vault password is needed to mint a recovery code.".into());
    }
    let detail = run_with_password(&["recovery", "--password-stdin"], &password)?;
    // The CLI prints the code inside a sentence; the window wants just the code.
    let code = detail
        .lines()
        .map(str::trim)
        .find(|line| line.len() >= 29 && line.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or("")
        .to_string();
    if code.is_empty() {
        return Err("A recovery code was made, but this window could not read it back. \
                    Run `passbook recovery` in a terminal instead.".into());
    }
    Ok(serde_json::json!({ "ok": true, "code": code }))
}

/// Stop counting a tailnet machine as holding this store.
#[tauri::command(async)]
fn forget_machine(host: String) -> Result<Value, String> {
    if host.trim().is_empty() {
        return Err("Which machine?".into());
    }
    run(&["forget", host.trim()])?;
    state()
}

/// Switch which workspace this machine acts for.
///
/// Written into HivemindOS's own manifest by the CLI, not a PassBook-side copy,
/// so the two apps cannot disagree about which workspace is active.
#[tauri::command(async)]
fn set_workspace(name: String) -> Result<Value, String> {
    if name.trim().is_empty() {
        return Err("Which workspace?".into());
    }
    run(&["workspace", "use", name.trim()])?;
    state()
}

/// Profile, seal, broker and sign-in in one go — the whole first run.
///
/// These four are never useful apart, and asking for the same password four
/// times is how a security feature earns a reputation for being annoying. The
/// window offered them as separate steps and there was no single action that
/// secured a machine, which is exactly the thing a first-run screen is for.
#[tauri::command(async)]
fn vault_secure(label: String, password: String) -> Result<Value, String> {
    too_short_for_a_vault(&password)?;
    let name = if label.trim().is_empty() { "Owner" } else { label.trim() };
    run_with_password(&["secure", "--profile-name", name, "--password-stdin"], &password)?;
    vault_state()
}

/// Encrypt every readable value. The action that makes the app's warning go away.
#[tauri::command(async)]
fn vault_seal(password: String) -> Result<Value, String> {
    if password.is_empty() {
        return Err("Enter your vault password.".into());
    }
    run_with_password(&["seal", "--password-stdin"], &password)?;
    vault_state()
}

/// Put it all back. Offered next to sealing so the door out is as visible as
/// the door in — a security feature nobody can reverse is one nobody turns on.
#[tauri::command(async)]
fn vault_unseal(password: String) -> Result<Value, String> {
    if password.is_empty() {
        return Err("Enter your vault password.".into());
    }
    run_with_password(&["unseal", "--password-stdin"], &password)?;
    vault_state()
}

/// What the record holds about one key, proofs included.
///
/// Re-hash the whole access record and say whether the chain holds.
///
/// On demand, for the same reason `key_history` is. This walks every row and
/// recomputes its hash, which on a six-megabyte ledger is the most expensive
/// thing the CLI does — and `state` runs every five seconds behind an open
/// window. Verifying twelve times a minute is not what makes a ledger
/// trustworthy; it is just the bill for a page nobody had open.
#[tauri::command(async)]
fn verify_record() -> Result<Value, String> {
    let full = run_json(&["state", "--verify"])?;
    Ok(full.get("record").cloned().unwrap_or(Value::Null))
}

/// Fetched on demand rather than shipped with every state refresh: a store of
/// several hundred keys would otherwise carry a history nobody asked to see.
#[tauri::command(async)]
fn key_history(name: String) -> Result<Value, String> {
    if name.trim().is_empty() {
        return Err("Which key?".into());
    }
    run_json(&["history", name.trim(), "--json", "--limit", "60"])
}

/// The window's capability, for the one origin it is served from.
///
/// `capabilities/default.json` is the list of commands, generated by
/// scripts/sync-permissions.py and checked by the tests. It names no origin and
/// is marked `"local": false`, so on its own it grants nothing to anything.
/// This is that list, granted to `http://localhost:<port>` for the port this
/// launch is really served on.
fn window_capability(port: u16) -> Result<String, String> {
    let mut capability: Value = serde_json::from_str(include_str!("../capabilities/default.json"))
        .map_err(|error| format!("the window's capability could not be read: {error}"))?;
    let fields = capability.as_object_mut().ok_or("the window's capability is not an object")?;
    fields.remove("$schema");
    fields.insert("identifier".into(), "main-window".into());
    fields.insert("local".into(), false.into());
    fields.insert("remote".into(), serde_json::json!({ "urls": [format!("http://localhost:{port}")] }));
    Ok(capability.to_string())
}

/// The notch's capability (notch.rs), for the same one origin: the waiting list, an answer to one of them, and its
/// own few commands. It cannot reveal, copy, add or change a key, and cannot ask for the whole state.
fn notch_capability(port: u16) -> String {
    serde_json::json!({
        "identifier": "notch-window",
        "windows": [notch::LABEL],
        "local": false,
        "remote": { "urls": [format!("http://localhost:{port}")] },
        "permissions": ["core:event:default", "allow-request-queue", "allow-resolve", "allow-notch-geometry", "allow-notch-shape",
                        "allow-notch-facts", "allow-notch-home", "allow-notch-open-window", "allow-notch-step-back"],
    }).to_string()
}

/// Is `to` the page this window is served from?
fn is_own_page(to: &tauri::Url, port: u16) -> bool {
    to.scheme() == "http" && to.host_str() == Some("localhost") && to.port() == Some(port)
}

#[cfg(test)]
mod window_tests {
    use super::*;

    std::thread_local! {
        pub(super) static CLI: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn commands_are_granted_to_the_windows_own_port_and_nowhere_else() {
        let made: Value = serde_json::from_str(&window_capability(17817).expect("a capability")).expect("json");
        assert_eq!(made["remote"]["urls"], serde_json::json!(["http://localhost:17817"]));
        assert_eq!(made["local"], false);
        assert_eq!(made["windows"], serde_json::json!(["main"]));
        assert!(made["permissions"].as_array().is_some_and(|list| list.iter().any(|p| p == "allow-state")));
        // The file itself grants nothing: no origin, and not the bundled pages.
        let file: Value = serde_json::from_str(include_str!("../capabilities/default.json")).expect("json");
        assert!(file.get("remote").is_none(), "the capability file names an origin again");
        assert_eq!(file["local"], false);
        // Tauri reads it the way it reads the file.
        let parsed: Result<tauri::utils::acl::capability::CapabilityFile, _> =
            window_capability(17817).expect("a capability").parse();
        assert!(parsed.is_ok(), "Tauri cannot read the capability this makes");
    }

    #[test]
    fn the_notch_may_answer_a_request_and_little_else() {
        let made = notch_capability(17817);
        let read: Value = serde_json::from_str(&made).expect("json");
        assert_eq!(read["windows"], serde_json::json!(["notch"]));
        assert_eq!(read["remote"]["urls"], serde_json::json!(["http://localhost:17817"]));
        let granted: Vec<&str> = read["permissions"].as_array().expect("a list").iter().filter_map(Value::as_str).collect();
        assert!(granted.iter().all(|name| ["core:event:default", "allow-request-queue", "allow-resolve"].contains(name)
                                   || name.starts_with("allow-notch-")), "{granted:?}");
        let parsed: Result<tauri::utils::acl::capability::CapabilityFile, _> = made.parse();
        assert!(parsed.is_ok(), "Tauri cannot read the capability this makes");
    }

    /// What the bundled CLI's compiled files are trusted from: a folder this
    /// account owns and nobody else can open. Not the shared temp folder, where
    /// on Linux another account could have left a compiled `passbook_cli`.
    #[cfg(unix)]
    #[test]
    fn compiled_python_is_kept_where_only_this_account_can_write() {
        use std::os::unix::fs::MetadataExt;
        let Some(folder) = pycache() else {
            eprintln!("no home folder here; skipping");
            return;
        };
        assert!(!folder.starts_with(std::env::temp_dir()), "{folder:?} is in the shared temp folder");
        let found = std::fs::symlink_metadata(&folder).expect("the folder");
        assert!(found.is_dir());
        assert_eq!(found.uid(), my_uid());
        assert_eq!(found.mode() & 0o077, 0, "others can open {folder:?}");
    }

    /// A CLI in a folder everyone can write to is a CLI anyone can replace.
    #[cfg(unix)]
    #[test]
    fn a_program_another_account_could_replace_is_passed_over() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("passbook-trust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("a folder");
        let program = base.join("passbook");
        std::fs::write(&program, "#!/bin/sh\n").expect("a file");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).expect("mode");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("mode");
        assert!(!others_could_have_written(&program), "this account's own program was refused");

        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o757)).expect("mode");
        assert!(others_could_have_written(&program), "a file everyone can write was taken");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("mode");

        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(others_could_have_written(&program), "a folder everyone can write was taken");
        // Sticky, like /tmp: others can add files there and cannot replace this one.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o1777)).expect("mode");
        assert!(!others_could_have_written(&program));

        assert!(others_could_have_written(&base.join("not-there")));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A release runs the command line inside the app on the interpreter inside the app, and nothing set in
    /// the app's surroundings can add code to it: not Python's switches, not the loader's, not PassBook's own.
    #[cfg(unix)]
    #[test]
    fn the_apps_own_command_line_runs_on_its_own_interpreter_with_a_sealed_environment() {
        let resources = std::env::temp_dir().join(format!("passbook-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&resources);
        std::fs::create_dir_all(resources.join("cli")).expect("a folder");
        std::fs::write(resources.join("cli/passbook_cli.py"), "").expect("a file");
        assert!(private_python(&resources).is_none(), "an interpreter was found where none was staged");

        std::fs::create_dir_all(resources.join("runtime/bin")).expect("a folder");
        std::fs::write(resources.join("runtime/bin/python3"), "").expect("a file");
        std::env::set_var("PYTHONSTARTUP", "/tmp/planted.py");
        std::env::set_var("DYLD_INSERT_LIBRARIES", "/tmp/planted.dylib");
        let command = command_from(&resources).expect("the app's own command line");
        std::env::remove_var("PYTHONSTARTUP");
        std::env::remove_var("DYLD_INSERT_LIBRARIES");

        assert_eq!(command.get_program(), resources.join("runtime/bin/python3").as_os_str());
        assert_eq!(command.get_args().collect::<Vec<_>>(), [resources.join("cli/passbook_cli.py").as_os_str()]);
        let set: std::collections::HashMap<String, Option<String>> = command.get_envs()
            .map(|(name, value)| (name.to_string_lossy().into_owned(), value.map(|v| v.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(set.get("PYTHONSTARTUP"), Some(&None), "Python's start-up file was passed on");
        assert_eq!(set.get("DYLD_INSERT_LIBRARIES"), Some(&None), "a library to insert was passed on");
        assert_eq!(set.get("PYTHONPATH"), Some(&Some(resources.join("cli").to_string_lossy().into_owned())));
        assert_eq!(set.get("PYTHONSAFEPATH"), Some(&Some("1".to_string())));
        assert_eq!(set.get("PYTHONNOUSERSITE"), Some(&Some("1".to_string())));
        // No bytecode cache it would read from: a compiled file there runs as the module it is named for.
        assert_eq!(set.get("PYTHONDONTWRITEBYTECODE"), Some(&Some("1".to_string())));
        assert!(!matches!(set.get("PYTHONPYCACHEPREFIX"), Some(Some(_))), "a bytecode folder anyone running as you can fill");
        let _ = std::fs::remove_dir_all(&resources);
    }

    #[test]
    fn what_could_add_code_to_the_interpreter_is_kept_from_it() {
        for name in ["PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "pythonpath", "DYLD_INSERT_LIBRARIES",
                     "DYLD_LIBRARY_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "__PYVENV_LAUNCHER__"] {
            assert!(unsafe_for_own_runtime(name, false), "{name} would reach the interpreter");
        }
        for name in ["PASSBOOK_RULES_CHECK", "PASSBOOK_OWNER_CHECK", "PASSBOOK_SOURCE", "PASSBOOK_TAILSCALE_CLI",
                     "HIVE_ENV_KEY"] {
            assert!(unsafe_for_own_runtime(name, true), "{name} would reach a release's interpreter");
            assert!(!unsafe_for_own_runtime(name, false), "a debug build needs {name} for its tests");
        }
        for name in ["HOME", "PATH", "TMPDIR", "LANG", "HIVE_HOME", "HIVE_WORKSPACE", "USER", "SystemRoot"] {
            assert!(!unsafe_for_own_runtime(name, true), "{name} was taken away");
        }
    }

    /// The CLI says a change is waiting with one line on stderr, and names it by its digest. Anything else on
    /// that line is not a digest, and is not passed to a command.
    #[test]
    fn a_waiting_change_is_read_from_the_line_the_cli_writes_for_it() {
        let digest = "a".repeat(64);
        let said = format!("Agents now ask.\n@rules-pending {digest}\nSaved, and waiting for the owner");
        assert_eq!(waiting_change(&said), Some(digest.as_str()));
        assert_eq!(waiting_change("nothing is waiting"), None);
        assert_eq!(waiting_change("@rules-pending --password-stdin"), None);
        assert_eq!(waiting_change(&format!("@rules-pending {}", "z".repeat(64))), None);
    }

    /// The whole of what this window does with the owner's proof, against a stand-in for the command line:
    /// a password earns a ticket, the ticket never reaches the page, the next change is put in force with it
    /// and names the change it is for, and a ticket the broker no longer honours is forgotten.
    #[cfg(unix)]
    #[test]
    fn a_password_earns_a_ticket_that_stays_on_this_side_and_is_dropped_when_refused() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("passbook-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).expect("a folder");
        let script = folder.join("passbook");
        let log = folder.join("calls.log");
        std::fs::write(&script, format!(r#"#!/bin/sh
echo "$*" >> "{log}"
case "$1" in
  state) echo '{{"access":{{"rules":{{"sealed":true,"pending":false}}}}}}'; exit 0;;
esac
read line
case "$*" in
  *--password-stdin*) [ "$line" = "the password" ] && echo '{{"ok":true,"changed":true,"ticket":"TICKET-1"}}' && exit 0;;
  *--ticket-stdin*) [ "$line" = "TICKET-1" ] && [ ! -f "{folder}/expired" ] && echo '{{"ok":true,"changed":true}}' && exit 0;;
esac
echo '{{"ok":false,"code":"owner-required","error":"That is not the password for this vault, so nothing was changed."}}'
exit 1
"#, log = log.display(), folder = folder.display())).expect("a script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
        CLI.with(|slot| slot.replace(Some(script.clone())));
        let digest = "b".repeat(64);

        assert!(!rules_ticket());
        assert!(rules_confirm(String::new(), digest.clone()).is_err(), "nothing typed and no ticket");
        let refused = rules_confirm("a guess".into(), digest.clone()).expect_err("a wrong password");
        assert!(refused.contains("not the password"), "{refused}");
        assert!(!rules_ticket());

        let page_got = rules_confirm("the password".into(), digest.clone()).expect("the right password");
        assert!(rules_ticket(), "the ticket was not kept");
        assert!(!page_got.to_string().contains("TICKET-1"), "the ticket reached the page");

        // A change this window makes next is put in force with the ticket, and named by its digest.
        settle_rules(&format!("@rules-pending {digest}\nSaved, and waiting for the owner"));
        let calls = std::fs::read_to_string(&log).expect("the log");
        assert!(calls.lines().any(|line| line == format!("policy --accept --ticket-stdin --expect {digest} --json")), "{calls}");
        assert!(!calls.contains("the password") && !calls.contains("TICKET-1"), "a secret was passed as an argument");
        assert!(rules_ticket());

        // The broker stops honouring it (fifteen minutes, or the vault was locked): forgotten here too.
        std::fs::write(folder.join("expired"), "").expect("a file");
        settle_rules(&format!("@rules-pending {digest}"));
        assert!(!rules_ticket(), "a refused ticket was kept");

        CLI.with(|slot| slot.replace(None));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn the_window_stays_on_its_own_page() {
        let at = |text: &str| is_own_page(&text.parse().expect("a url"), 17817);
        assert!(at("http://localhost:17817/?steady=1"));
        assert!(!at("http://localhost:17818/"));
        assert!(!at("http://localhost:3000/"));
        assert!(!at("http://127.0.0.1:17817/"));
        assert!(!at("https://localhost:17817/"));
        assert!(!at("http://localhost.example.com:17817/"));
        assert!(!at("https://example.com/"));
    }
}

/// The window's own web server, and why a credential app runs one.
///
/// Tauri serves a window from its own scheme, `tauri://localhost`. That is
/// fine for everything except one thing: a passkey is bound to a domain, and a
/// custom scheme has none, so WebAuthn refuses the ceremony before anything is
/// drawn. Measured here: an origin with no domain in it comes back in about a
/// millisecond with SecurityError "This is an invalid domain", while
/// `http://localhost` starts the ceremony and waits on the authenticator.
///
/// So the window is served over `http://localhost` on a loopback port instead.
/// This is the same shape HivemindOS's desktop app ends up with — its embedded
/// Next server means its webview is already on an http origin — and it needs
/// no entitlement of any kind. What it does need is the matching grant in
/// `capabilities/default.json`, because Tauri will not expose IPC to a page it
/// did not serve itself.
///
/// Only the two files that make up the window are served, only to loopback,
/// and only to a request that asked for this host. They contain no credential:
/// the store is read over IPC by the process that needs it, never over this.
mod answer;
mod ask;
mod attention;
mod authorize;
mod keychain;
mod notch;
mod plugin;
mod signin;
mod update;
mod veil;
mod weblink;

mod ui {
    use std::io::{Read, Write};
    use std::sync::OnceLock;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};

    const INDEX: &[u8] = include_bytes!("../../ui/index.html");
    const AUTHORIZE: &[u8] = include_bytes!("../../ui/authorize.js");
    const WEBLINK: &[u8] = include_bytes!("../../ui/weblink.js");
    const RULES: &[u8] = include_bytes!("../../ui/rules.js");
    // Every script index.html loads has to be embedded AND routed below. `adddevice.js` shipped in
    // 1.10.28 with neither, so the window asked for it, got "404 not here", and stopped at the first
    // line that used it. tests/test_passbook_app_contract.py now checks both for every script tag.
    const ADDDEVICE: &[u8] = include_bytes!("../../ui/adddevice.js");
    const ADDAGENT: &[u8] = include_bytes!("../../ui/addagent.js");
    const SHAREKEY: &[u8] = include_bytes!("../../ui/sharekey.js");
    const PLAN: &[u8] = include_bytes!("../../ui/plan.js");
    const REQUEST: &[u8] = include_bytes!("../../ui/request.js");
    const NOTCH_PAGE: &[u8] = include_bytes!("../../ui/notch.html");
    const NOTCH: &[u8] = include_bytes!("../../ui/notch.js");
    const MARK: &[u8] = include_bytes!("../../ui/mark.png");
    // The logo of the coding app a request comes from (app/ui/marks/SOURCES.md).
    const MARK_CLAUDE_CODE: &[u8] = include_bytes!("../../ui/marks/claude-code.png");
    const MARK_CODEX: &[u8] = include_bytes!("../../ui/marks/codex.png");
    const MARK_HERMES: &[u8] = include_bytes!("../../ui/marks/hermes.png");
    const MARK_OPENCLAW: &[u8] = include_bytes!("../../ui/marks/openclaw.png");
    const MARK_AEON: &[u8] = include_bytes!("../../ui/marks/aeon.png");

    /// The port this window prefers, and why it is not simply left to the OS.
    ///
    /// An origin includes its port, and the window remembers whether it is
    /// locked in storage scoped to that origin. A port the OS picks fresh each
    /// launch would therefore forget the lock every time the app restarted —
    /// quietly, which is the worst way for a lock to fail. So a fixed port is
    /// asked for first, and the neighbours after it, before giving up and
    /// letting the OS choose.
    pub const PREFERRED_PORT: u16 = 17817;
    pub const NEIGHBOURS: u16 = 8;

    /// One port on BOTH loopback addresses, or `None` when it is not wholly ours.
    ///
    /// The window opens `http://localhost:<port>`, and `localhost` is two
    /// addresses: `::1` and `127.0.0.1`. They are separate sockets, so holding
    /// one does not hold the other, and what loads a page tries `::1` first.
    /// Measured on macOS with a listener on each: curl, Python and URLSession
    /// (the loader a WKWebView uses) reached the `::1` one every time. This
    /// server used to bind `127.0.0.1` alone, so any process on the machine,
    /// another account's or a container's included, could bind `[::1]:17817`
    /// and have ITS page drawn in this window, with every command this window
    /// may call and a sign-in form that looks exactly like ours.
    ///
    /// So a port is taken only if both addresses can be. `port` 0 asks the
    /// system for one, and the same number is then asked for on `::1`.
    ///
    /// A machine with no IPv6 loopback at all cannot bind `::1`, and neither
    /// can anything else on it, so there `127.0.0.1` alone is the whole port.
    /// Only "somebody already has it" passes a port over.
    pub(crate) fn both_loopbacks(port: u16) -> Option<Vec<TcpListener>> {
        let four = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).ok()?;
        let port = four.local_addr().ok()?.port();
        match TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))) {
            Ok(six) => Some(vec![four, six]),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => None,
            Err(_) => Some(vec![four]),
        }
    }

    /// Bind loopback and answer on it until the app quits.
    pub fn serve() -> std::io::Result<u16> {
        let mut listeners = (PREFERRED_PORT..PREFERRED_PORT.saturating_add(NEIGHBOURS))
            .find_map(both_loopbacks);
        if listeners.is_none() {
            // Every one of them taken is not a reason not to start. The window
            // works; it just will not remember a lock across a restart, and it
            // is told so rather than left to find out. A port the system picks
            // for 127.0.0.1 can still be somebody's on ::1, so ask again.
            listeners = (0..16).find_map(|_| both_loopbacks(0));
        }
        let listeners = listeners.ok_or_else(|| std::io::Error::new(
            std::io::ErrorKind::AddrInUse, "no loopback port is free on both addresses"))?;
        let port = listeners[0].local_addr()?.port();
        for listener in listeners {
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    std::thread::spawn(move || {
                        let _ = answer(stream);
                    });
                }
            });
        }
        Ok(port)
    }

    /// What the window's own page may load, run and talk to.
    ///
    /// The page is drawn from strings that other programs chose: an app's name,
    /// the reason it gave, a machine's label. Each is escaped where it is drawn,
    /// and this is for the day one is not. Without it, text that became markup
    /// could run as script, with every command this window may call (reveal,
    /// copy, export) and anywhere on the network to send the result.
    ///
    /// With it: a script runs only if it is one of this server's own files or
    /// carries this response's nonce; nothing is fetched from, posted to or
    /// navigated to another host; no frame, plugin or `<base>` is honoured.
    /// `ipc:` and `http://ipc.localhost` are how Tauri carries a command.
    /// Styles stay open (`'unsafe-inline'`) because the page sets `style`
    /// attributes throughout; a style cannot call a command.
    fn page_policy(nonce: &str) -> String {
        format!(
            "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    }

    /// The page, with its one inline script marked as ours for this response.
    ///
    /// A nonce is random per response and appears in two places a page cannot
    /// write to: the response header and the tag this server sent. Script that
    /// arrives any other way has no nonce and is not run.
    fn page(source: &[u8]) -> (Vec<u8>, String) {
        let mut raw = [0u8; 16];
        // No randomness means no nonce worth having. An empty one matches no
        // script at all, so the page fails shut instead of open.
        let nonce = match getrandom::fill(&mut raw) {
            Ok(()) => raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            Err(_) => String::new(),
        };
        let html = String::from_utf8_lossy(source)
            .replace("<script>", &format!("<script nonce=\"{nonce}\">"));
        (html.into_bytes(), page_policy(&nonce))
    }

    /// What to do with a request a page posted. Set once, by `main`.
    ///
    /// The server lives in here and knows nothing about vaults; this is the
    /// one seam between "bytes arrived on a socket" and "a person is asked".
    pub static ON_ASK: OnceLock<Box<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>> =
        OnceLock::new();

    /// A request body is a credential list. Big enough for 25 of them, small
    /// enough that nothing can be parked in this process's memory.
    const MAX_BODY: usize = 64 * 1024;

    fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.split("\r\n").skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn answer(mut stream: TcpStream) -> std::io::Result<()> {
        // Read until the headers are complete rather than taking one fixed
        // bite: a POST body arrives behind them and can span reads.
        let mut raw: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        let head_end = loop {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                break None;
            }
            raw.extend_from_slice(&chunk[..read]);
            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(at + 4);
            }
            if raw.len() > MAX_BODY {
                break None;
            }
        };
        let Some(head_end) = head_end else {
            return send(&mut stream, "400 Bad Request", "text/plain", b"no", false);
        };
        let request = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let start = request.split("\r\n").next().unwrap_or("");
        let mut parts = start.split(' ');
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("/");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));

        // A page fetched under some other name is not this window's page, and
        // the Host is what decides the origin a passkey would be bound to.
        let host_ok = header(&request, "host").is_some_and(|value| {
            let name = value.split(':').next().unwrap_or("");
            name == "localhost" || name == "127.0.0.1"
        });
        if !host_ok {
            return send(&mut stream, "400 Bad Request", "text/plain", b"no", false);
        }

        // The handover endpoint. A button on somebody else's documentation
        // posts here, so it has to be reachable cross-origin — which is safe
        // only because nothing here stores anything. It parks a request for a
        // person to look at, and that person is the entire access control.
        if path == "/ask" {
            if method == "OPTIONS" {
                return send_cors(&mut stream, "204 No Content", b"");
            }
            if method != "POST" {
                return send_cors(&mut stream, "405 Method Not Allowed", b"post here");
            }
            let length: usize = header(&request, "content-length")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if length > MAX_BODY {
                return send_cors(&mut stream, "413 Payload Too Large", b"too much");
            }
            let mut body: Vec<u8> = raw[head_end..].to_vec();
            while body.len() < length {
                let read = stream.read(&mut chunk)?;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read]);
            }
            body.truncate(length);
            let origin = header(&request, "origin").unwrap_or("").to_string();
            let text = String::from_utf8_lossy(&body).into_owned();
            let answered = match ON_ASK.get() {
                Some(handler) => handler(&text, &origin),
                None => Err("PassBook is still starting up.".into()),
            };
            return match answered {
                Ok(()) => send_cors(&mut stream, "202 Accepted", br#"{"ok":true}"#),
                // The reason goes back so the page can tell the person
                // something better than "it did not work".
                Err(reason) => {
                    let body = serde_json::json!({ "ok": false, "error": reason }).to_string();
                    send_cors(&mut stream, "400 Bad Request", body.as_bytes())
                }
            };
        }

        if method != "GET" && method != "HEAD" {
            return send(&mut stream, "400 Bad Request", "text/plain", b"no", false);
        }

        // A revealed credential, as a picture. The token is the whole of the
        // authorisation: 256 bits from the OS, held for `veil::HOLD`, and known
        // only to the window that asked for it.
        //
        // This route is the one thing on this server that answers with
        // something derived from a secret, so unlike `/ask` it is deliberately
        // *not* reachable cross-origin. `send` sets no CORS headers, which
        // stops a page in the browser reading the bytes back; the check below
        // stops it loading them at all where the engine says where it came
        // from. Neither is load-bearing on its own — a page that cannot guess
        // the token has nothing to ask for — and both are here because the cost
        // is two lines.
        if path == "/veil" {
            let cross = header(&request, "sec-fetch-site")
                .is_some_and(|site| site.trim().eq_ignore_ascii_case("cross-site"));
            if cross {
                return send(&mut stream, "403 Forbidden", "text/plain", b"no", false);
            }
            let token = query.split('&').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == "t").then(|| value.to_string())
            }).unwrap_or_default();
            // Size and colour were settled when the value was revealed, because
            // that is the moment the plaintext existed. This only hands back
            // what was drawn then.
            return match crate::veil::picture(&token) {
                Some(png) => send(&mut stream, "200 OK", "image/png", &png, method == "HEAD"),
                // The hold ended, or that token was never real. The window
                // treats both the same way — it stops showing the row as
                // revealed — so they answer the same way here.
                None => send(&mut stream, "404 Not Found", "text/plain", b"not here", false),
            };
        }

        if path == "/" || path == "/index.html" || path == "/notch" {
            let (html, policy) = page(if path == "/notch" { NOTCH_PAGE } else { INDEX });
            return send_with(&mut stream, "200 OK", "text/html; charset=utf-8", &html,
                             method == "HEAD", &format!("Content-Security-Policy: {policy}\r\n"));
        }
        let (status, kind, body): (&str, &str, &[u8]) = match path {
            "/authorize.js" => ("200 OK", "text/javascript; charset=utf-8", AUTHORIZE),
            "/weblink.js" => ("200 OK", "text/javascript; charset=utf-8", WEBLINK),
            "/rules.js" => ("200 OK", "text/javascript; charset=utf-8", RULES),
            "/adddevice.js" => ("200 OK", "text/javascript; charset=utf-8", ADDDEVICE),
            "/addagent.js" => ("200 OK", "text/javascript; charset=utf-8", ADDAGENT),
            "/sharekey.js" => ("200 OK", "text/javascript; charset=utf-8", SHAREKEY),
            "/plan.js" => ("200 OK", "text/javascript; charset=utf-8", PLAN),
            "/request.js" => ("200 OK", "text/javascript; charset=utf-8", REQUEST),
            "/notch.js" => ("200 OK", "text/javascript; charset=utf-8", NOTCH),
            "/mark.png" => ("200 OK", "image/png", MARK),
            "/marks/claude-code.png" => ("200 OK", "image/png", MARK_CLAUDE_CODE),
            "/marks/codex.png" => ("200 OK", "image/png", MARK_CODEX),
            "/marks/hermes.png" => ("200 OK", "image/png", MARK_HERMES),
            "/marks/openclaw.png" => ("200 OK", "image/png", MARK_OPENCLAW),
            "/marks/aeon.png" => ("200 OK", "image/png", MARK_AEON),
            _ => ("404 Not Found", "text/plain", b"not here"),
        };
        send(&mut stream, status, kind, body, method == "HEAD")
    }

    /// The handover reply. `*` rather than an echoed origin because there are
    /// no cookies and no credentials on this endpoint: the reply says only
    /// whether a request was parked, and reading that tells a page nothing it
    /// did not already know.
    fn send_cors(stream: &mut TcpStream, status: &str, body: &[u8]) -> std::io::Result<()> {
        let headers = format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Access-Control-Allow-Origin: *\r\n\
             Access-Control-Allow-Methods: POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: content-type\r\n\
             Access-Control-Allow-Private-Network: true\r\n\
             Access-Control-Max-Age: 600\r\n\
             Cache-Control: no-store\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Connection: close\r\n\r\n",
            status = status, len = body.len());
        stream.write_all(headers.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()
    }

    fn send(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8], head_only: bool)
        -> std::io::Result<()> {
        send_with(stream, status, kind, body, head_only, "")
    }

    /// `send`, with more header lines. Each one given ends in `\r\n`.
    fn send_with(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8], head_only: bool,
                 more: &str) -> std::io::Result<()> {
        let headers = format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: {kind}\r\n\
             Content-Length: {len}\r\n\
             Cache-Control: no-store\r\n\
             X-Content-Type-Options: nosniff\r\n\
             {more}\
             Connection: close\r\n\r\n",
            status = status, kind = kind, len = body.len(), more = more);
        stream.write_all(headers.as_bytes())?;
        if !head_only {
            stream.write_all(body)?;
        }
        stream.flush()
    }

    /// The wire, not the drawing.
    ///
    /// veil.rs proves the rasteriser; these prove the path a real window takes
    /// to reach it — the query the old code threw away, the token check, the
    /// cross-origin refusal, and the one thing that would make the whole change
    /// pointless if it were ever wrong: that what goes out over the socket does
    /// not contain the credential.
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::veil;

        const VALUE: &str = "sk-veil-test-0123456789abcdef";

        /// What a real reveal puts behind a token: the drawn value, not the value.
        fn drawn() -> Vec<u8> {
            veil::draw(VALUE, &veil::Ask { px: 12.0, scale: 2.0, ink: [0xf2, 0xf3, 0xf5] })
                .expect("drawn")
        }

        fn ask(port: u16, request: &str) -> Vec<u8> {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            stream.write_all(request.as_bytes()).expect("write");
            stream.flush().expect("flush");
            let mut out = Vec::new();
            let _ = stream.read_to_end(&mut out);
            out
        }

        fn get(port: u16, target: &str, extra: &str) -> Vec<u8> {
            ask(port, &format!(
                "GET {target} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n"))
        }

        fn status(response: &[u8]) -> String {
            String::from_utf8_lossy(response).lines().next().unwrap_or("").to_string()
        }

        fn body(response: &[u8]) -> Vec<u8> {
            response.windows(4).position(|w| w == b"\r\n\r\n")
                .map(|at| response[at + 4..].to_vec()).unwrap_or_default()
        }

        #[test]
        fn the_veil_serves_a_picture_and_never_the_value() {
            if !veil::can_draw() {
                eprintln!("no system monospace font; skipping");
                return;
            }
            let port = serve().expect("a port");
            let token = veil::hold(drawn());

            // The page's own request, as the <img> makes it.
            let target = format!("/veil?t={token}&px=12&s=2&ink=f2f3f5");
            let response = get(port, &target, "Sec-Fetch-Site: same-origin\r\n");
            assert!(status(&response).contains("200 OK"), "{}", status(&response));
            assert!(String::from_utf8_lossy(&response).contains("Content-Type: image/png"));

            let png = body(&response);
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "that is not a PNG");
            // The whole point of the change, checked on the bytes that actually
            // cross the socket rather than on the ones the drawing returned.
            assert!(!response.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()),
                    "the credential went out over the wire");
            assert!(!response.windows(7).any(|w| w == b"sk-veil"));

            // A token that has been forgotten stops answering.
            assert!(veil::forget(&token));
            let after = get(port, &target, "");
            assert!(status(&after).contains("404"), "{}", status(&after));
        }

        #[test]
        fn a_made_up_token_gets_nothing() {
            let port = serve().expect("a port");
            let response = get(port, "/veil?t=deadbeef&px=12&s=1&ink=000000", "");
            assert!(status(&response).contains("404"), "{}", status(&response));
        }

        #[test]
        fn a_page_from_somewhere_else_is_refused() {
            if !veil::can_draw() {
                return;
            }
            let port = serve().expect("a port");
            let token = veil::hold(drawn());
            let target = format!("/veil?t={token}&px=12&s=1&ink=000000");
            // Not load-bearing — a page that cannot guess the token has nothing
            // to ask for — but the refusal should be there and should be the
            // refusal, not a picture.
            let response = get(port, &target, "Sec-Fetch-Site: cross-site\r\n");
            assert!(status(&response).contains("403"), "{}", status(&response));
            assert!(!response.windows(7).any(|w| w == b"sk-veil"));
            veil::forget(&token);
        }

        #[test]
        fn the_veil_answers_no_one_cross_origin_and_is_never_cached() {
            if !veil::can_draw() {
                return;
            }
            let port = serve().expect("a port");
            let token = veil::hold(drawn());
            let response = get(port, &format!("/veil?t={token}"), "");
            let head = String::from_utf8_lossy(&response).to_lowercase();
            // `/ask` is deliberately open to any origin. This must not be: a
            // page that got hold of a token should still not be able to read
            // the pixels back out of a fetch.
            assert!(!head.contains("access-control-allow-origin"),
                    "the veil answered cross-origin");
            assert!(head.contains("cache-control: no-store"),
                    "a picture of a credential must not be cached");
            veil::forget(&token);
        }

        #[test]
        fn the_page_and_the_mark_still_come_back() {
            let port = serve().expect("a port");
            assert!(status(&get(port, "/", "")).contains("200 OK"));
            assert!(status(&get(port, "/mark.png", "")).contains("200 OK"));
            assert!(status(&get(port, "/nothing", "")).contains("404"));
        }

        /// The bug this is here to stop coming back: the old handler read the
        /// path with `.split('?').next()`, so every query was discarded. A
        /// static route that stopped working the moment anything appended one
        /// would be a strange way to find that out.
        #[test]
        fn a_query_on_a_static_path_still_finds_it() {
            let port = serve().expect("a port");
            assert!(status(&get(port, "/?steady=1", "")).contains("200 OK"));
        }

        /// Whether this machine has an IPv6 loopback to hold at all.
        fn has_six() -> bool {
            TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).is_ok()
        }

        /// `localhost` is two addresses and a page loader tries `::1` first, so
        /// a window served on `127.0.0.1` alone could be answered by whoever
        /// bound the same port on `::1`. Both are ours now: nobody else can
        /// take the second, and it answers with this server's page.
        #[test]
        fn the_windows_port_is_held_on_both_loopback_addresses() {
            if !has_six() {
                eprintln!("no IPv6 loopback here; skipping");
                return;
            }
            let port = serve().expect("a port");
            let stolen = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
            assert!(stolen.is_err(), "[::1]:{port} was left for somebody else to bind");

            let mut stream = TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
                .expect("connect over ::1");
            stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .expect("write");
            let mut out = Vec::new();
            let _ = stream.read_to_end(&mut out);
            assert!(status(&out).contains("200 OK"), "{}", status(&out));
        }

        /// A port somebody already holds on `::1` is not one this window may
        /// use, even though `127.0.0.1` on it is free.
        #[test]
        fn a_port_somebody_holds_on_the_other_address_is_passed_over() {
            if !has_six() {
                eprintln!("no IPv6 loopback here; skipping");
                return;
            }
            let theirs = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).expect("a port");
            let port = theirs.local_addr().expect("an address").port();
            assert!(both_loopbacks(port).is_none(), "took a port whose ::1 belongs to someone else");
        }

        /// The page's inline script runs because its tag carries the nonce the
        /// same response's header names. Anything that reaches the page some
        /// other way has no nonce.
        #[test]
        fn the_page_names_what_may_run_in_it_and_marks_its_own_script() {
            let port = serve().expect("a port");
            let response = get(port, "/", "");
            let text = String::from_utf8_lossy(&response).into_owned();
            let policy = text.lines()
                .find_map(|line| line.strip_prefix("Content-Security-Policy: "))
                .expect("the page came without a policy").to_string();
            assert!(policy.contains("default-src 'none'"), "{policy}");
            assert!(policy.contains("connect-src 'self' ipc: http://ipc.localhost"), "{policy}");
            assert!(!policy.contains("script-src 'self' 'unsafe-inline'"), "{policy}");
            let nonce = policy.split("'nonce-").nth(1).and_then(|rest| rest.split('\'').next())
                .expect("no nonce in the policy");
            assert_eq!(nonce.len(), 32, "{nonce}");
            assert!(text.contains(&format!("<script nonce=\"{nonce}\">")), "the script tag has another nonce");
            assert!(!text.contains("<script>"), "an inline script was sent with no nonce");
            // The length sent is the length of what was sent, nonce and all.
            let said: usize = text.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                .and_then(|n| n.trim().parse().ok()).expect("a length");
            assert_eq!(body(&response).len(), said);

            // A second request gets a nonce of its own.
            let again = String::from_utf8_lossy(&get(port, "/", "")).into_owned();
            assert!(!again.contains(&format!("'nonce-{nonce}'")), "the nonce was reused");
        }
    }
}


// ── "Add to PassBook" ───────────────────────────────────────────────────────
//
// A link names the keys a service wants. Everything that decides whether they
// are stored happens in the window and in the vault, not here: this only holds
// the most recent request until somebody looks at it.

/// One at a time. A second link replaces the first rather than queueing,
/// because a stack of credential prompts is how people start clicking through
/// them without reading.
static PENDING: OnceLock<std::sync::Mutex<Option<ask::Ask>>> = OnceLock::new();

fn pending() -> &'static std::sync::Mutex<Option<ask::Ask>> {
    PENDING.get_or_init(|| std::sync::Mutex::new(None))
}

/// Remember a request and wake the window.
fn remember_ask(app: &tauri::AppHandle, url: &str) {
    // Another app on this Mac handing over a key request to confirm with Touch ID (answer.rs).
    if let Some(link) = answer::parse(url) {
        answer_from_link(app.clone(), link);
        return;
    }
    // HivemindOS on the web asking to link a browser to a workspace (weblink.rs).
    if weblink::remember(url) {
        let _ = app.emit("passbook://weblink", ());
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize(); let _ = window.show(); let _ = window.set_focus();
        }
        return;
    }
    // The PassBook plugin in Claude, ChatGPT or another app, asking to connect (plugin.rs).
    if plugin::remember(url) {
        let _ = app.emit("passbook://plugin", ());
        show_window(app);
        return;
    }
    if authorize::remember(url) {
        let _ = app.emit("passbook://authorize", ());
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize(); let _ = window.show(); let _ = window.set_focus();
        }
        return;
    }
    // An agent asking the person to open the vault (signin.rs). Grants nothing:
    // the window shows its sign-in card and the person decides there.
    let signin_id = format!("{:x}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    if signin::remember(url, &signin_id) {
        let _ = app.emit("passbook://signin", ());
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize(); let _ = window.show(); let _ = window.set_focus();
        }
        return;
    }
    // Distinct per request, so approving cannot be replayed against whatever
    // arrived afterwards.
    let id = format!("{:x}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    match ask::read(url, &id) {
        // `passbook://` and nothing after it: somebody opened PassBook by its
        // link, which is how another app says "show me that window". It used
        // to be refused as an action with no name, with a notice in a window
        // that then stayed minimised. On a cold start there is no window yet
        // and nothing to do: the start itself makes one and shows it.
        ask::Link::Open => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize(); let _ = window.show(); let _ = window.set_focus();
            }
        }
        ask::Link::Add(parsed) => {
            if let Ok(mut slot) = pending().lock() {
                *slot = Some(parsed);
            }
            // The window may not exist yet on a cold start; it asks for the
            // pending request itself once it loads, so a missed event is not a
            // missed request.
            let _ = app.emit("passbook://ask", ());
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
        ask::Link::Refused(reason) => {
            let _ = app.emit("passbook://ask-refused", reason);
        }
    }
}

/// Bring PassBook's window forward.
fn show_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Bring it forward with one request in focus and its span picked.
fn show_request(app: &tauri::AppHandle, link: answer::AnswerLink) {
    answer::set_focus(link);
    let _ = app.emit("passbook://focus-request", ());
    show_window(app);
}

#[tauri::command(async)]
fn notch_setting(app: tauri::AppHandle) -> Value { notch::setting(&app) }

#[tauri::command(async)]
fn set_notch(app: tauri::AppHandle, enabled: bool) -> Result<Value, String> { notch::set(&app, enabled) }

#[tauri::command(async)]
fn notch_geometry() -> notch::Geometry { notch::geometry() }

#[tauri::command(async)]
fn notch_shape(rect: notch::Rect, showing: bool, busy: bool) { notch::shape(rect, showing, busy) }

#[tauri::command(async)]
fn notch_step_back(app: tauri::AppHandle) { notch::step_back(&app) }

/// What the notch's page needs to draw a request (notch.rs `facts`).
#[tauri::command(async)]
fn notch_facts() -> Result<Value, String> {
    let touch = passbook_biometric::status();
    Ok(notch::facts(&state()?, touch.available, touch.kind.map(|kind| kind.label())))
}

#[tauri::command(async)]
fn notch_home() -> Result<Value, String> {
    Ok(notch::home_line(&state()?, vault_state().ok().as_ref()))
}

/// "Open in PassBook", from the notch: the window, on the request that was showing if there was one.
#[tauri::command(async)]
fn notch_open_window(app: tauri::AppHandle, id: String, span: String) {
    if id.is_empty() {
        show_window(&app);
    } else {
        show_request(&app, answer::AnswerLink { id, span, wide: false });
    }
}

/// Confirm a request another app handed over (answer.rs): Touch ID first, naming who, which keys and for how
/// long, then the answer, given by this app's own command line, which the service takes as this window's.
/// What a link may not answer is opened in the window instead, in focus, with the span picked. A prompt that
/// is cancelled or fails leaves the request waiting, as it was, and shows nothing.
fn answer_from_link(app: tauri::AppHandle, link: answer::AnswerLink) {
    use std::sync::atomic::Ordering;
    if answer::BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let in_window = |app: &tauri::AppHandle| show_request(app, link.clone());
        // Only the waiting list, not the whole state: Touch ID comes up about a quarter of a second sooner
        // (`approve --json` 0.12 s against `state` 0.39 s on the M2 Max, 2026-12-03).
        let waiting = run_json(&["approve", "--json"])
            .map(|listed| serde_json::json!({ "broker": { "pending": listed.get("pending").cloned().unwrap_or_default() } }));
        match waiting.map(|snapshot| answer::plan(&snapshot, &link, passbook_biometric::status().available)) {
            Ok(answer::Plan::TouchId { prompt, args }) => {
                // Cancelled or not recognised: the request waits, as it was, and nothing is shown.
                if passbook_biometric::authenticate(&prompt).is_ok() {
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    match run(&args) {
                        // The window refreshes, and says it back in a notification if it is not in front.
                        Ok(_) => { let _ = app.emit("passbook://answered", prompt); }
                        // Proved, and still not taken (the vault shut, the service gone): the window says why.
                        Err(_) => in_window(&app),
                    }
                }
            }
            Ok(answer::Plan::Window(_)) => in_window(&app),
            Ok(answer::Plan::Gone) | Err(_) => {}
        }
        answer::BUSY.store(false, Ordering::SeqCst);
    });
}

/// The request a link asked the window to open in focus, with its span, taken once (answer.rs).
#[tauri::command(async)]
fn pending_focus_request() -> Option<answer::AnswerLink> { answer::take_focus() }

/// Take what a page posted, and put it in front of the person.
fn remember_page_ask(app: &tauri::AppHandle, body: &str, origin: &str) -> Result<(), String> {
    let id = format!("{:x}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let parsed = ask::parse_page(body, origin, &id)?;
    if let Ok(mut slot) = pending().lock() {
        *slot = Some(parsed);
    }
    let _ = app.emit("passbook://ask", ());
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
    Ok(())
}

/// What the window should be showing, if anything.
#[tauri::command(async)]
fn pending_ask() -> Option<ask::Ask> {
    pending().lock().ok().and_then(|slot| slot.clone())
}

/// Put the request down without storing anything.
#[tauri::command(async)]
fn dismiss_ask() {
    if let Ok(mut slot) = pending().lock() {
        *slot = None;
    }
}

#[tauri::command(async)]
fn pending_authorization() -> Result<Option<Value>, String> { authorize::inspect() }

#[tauri::command(async)]
fn pending_web_link() -> Result<Option<Value>, String> { weblink::inspect() }

#[tauri::command(async)]
fn dismiss_web_link(id: String) -> Result<(), String> { weblink::dismiss(&id) }

/// An agent's request to open the vault, if one is waiting (signin.rs).
#[tauri::command(async)]
fn pending_signin_ask() -> Option<signin::SigninAsk> { signin::pending() }

/// Not now, or done: the window clears the request it was showing.
#[tauri::command(async)]
fn dismiss_signin_ask(id: String) { signin::dismiss(&id) }

#[tauri::command(async)]
fn decide_web_link(id: String, decision: String, workspace: String, code: String, password: String) -> Result<Value, String> {
    weblink::decide(id, decision, workspace, code, password)
}

#[tauri::command(async)]
fn dismiss_authorization(id: String) -> Result<(), String> { authorize::dismiss(&id) }

#[tauri::command(async)]
async fn decide_authorization(id: String, decision: String, workspace: String, create_workspace: bool,
                              background: bool, consent: bool, password: String, same_as: Option<String>,
                              operation_digest: Option<String>, touch_id: Option<bool>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        authorize::decide(id, decision, workspace, create_workspace, background, consent, password,
                          same_as.unwrap_or_default(), operation_digest, touch_id.unwrap_or(false))
    }).await.map_err(|_| "Check the request status before trying again.".to_string())?
}

/// Store a set of keys in one go, and clear the request that asked for them.
///
/// One CLI call rather than one per key: `passbook add --stdin` reads
/// `KEY=value` lines, so the whole set lands as a single operation with a
/// single line in the ledger, and a half-applied request cannot happen.
/// Values go down stdin and never appear in an argument list.
#[tauri::command(async)]
fn apply_ask(app: tauri::AppHandle, id: String, typed: Vec<(String, String)>, replace: bool) -> Result<Value, String> {
    // Values the page handed over never went to the window, so they are read
    // back from here. `typed` fills only the keys nobody supplied.
    let wanted = {
        let slot = pending().lock().map_err(|_| "PassBook lost track of that request.")?;
        match slot.as_ref() {
            Some(current) if current.id == id => current.keys.clone(),
            _ => return Err("That request is no longer the one on screen.".into()),
        }
    };

    let mut lines = String::new();
    for key in &wanted {
        let value = match key.value.as_deref() {
            Some(held) => held.to_string(),
            None => typed
                .iter()
                .find(|(name, _)| name == &key.name)
                .map(|(_, value)| value.trim().to_string())
                .unwrap_or_default(),
        };
        if value.is_empty() {
            return Err(format!("{} has no value.", key.name));
        }
        // Belt and braces: `ask` refuses both already, and either one here
        // would write a key nobody approved.
        if key.name.contains(['\n', '\r', '=']) || value.contains(['\n', '\r']) {
            return Err(format!("{} cannot be stored as written.", key.name));
        }
        lines.push_str(&format!("{}={}\n", key.name, value));
    }
    if lines.is_empty() {
        return Err("Nothing to add.".into());
    }

    // `--sync`: a key a person adds in this window goes to their other machines now, as one typed at a
    // terminal does. Piped adds stay local by default (that is how a peer applies a push), and this is a
    // piped add, so until 1.10.11 a key added here never left the machine: the other machines could only
    // pull it, and a collector serves from the grant it started with, which predates the key.
    let mut args = vec!["add", "--stdin", "--sync"];
    if replace {
        args.push("--replace");
    }
    add_then_send(&app, &args, &lines, wanted.iter().map(|key| key.name.clone()).collect())?;
    dismiss_ask();
    state()
}


// ── importing a .env ────────────────────────────────────────────────────────
//
// Dropping a `.env` on the window is the fastest way from "I have a project
// full of keys" to "they are in the vault". Both of these are thin: the CLI
// decides what a `.env` contains, what clashes, and what a kept-alongside copy
// should be called, so the window and the terminal cannot disagree about it.
//
// Values never come back here. The list is names, and the import is done by
// the CLI reading the same file again.

/// What is in a file, without importing any of it.
#[tauri::command(async)]
fn inspect_env(path: String) -> Result<Value, String> {
    let target = path.trim();
    if target.is_empty() {
        return Err("Which file?".into());
    }
    let raw = run(&["import", target, "--dry-run", "--json"])?;
    serde_json::from_str(&raw)
        .map_err(|error| format!("PassBook returned something unreadable: {error}"))
}

/// Import the chosen keys, renaming the ones being kept alongside.
///
/// `renames` arrives as pairs so the window can offer "add as new" per key
/// without inventing the new name itself.
#[tauri::command(async)]
fn import_env(
    path: String,
    only: Vec<String>,
    renames: Vec<(String, String)>,
    overwrite: bool,
) -> Result<Value, String> {
    let target = path.trim().to_string();
    if target.is_empty() {
        return Err("Which file?".into());
    }
    if only.is_empty() {
        return Err("Nothing was selected to import.".into());
    }
    let mut args: Vec<String> = vec!["import".into(), target, "--only".into()];
    args.extend(only.iter().cloned());
    if !renames.is_empty() {
        args.push("--as".into());
        for (from, to) in &renames {
            args.push(format!("{from}={to}"));
        }
    }
    if overwrite {
        args.push("--overwrite".into());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let detail = run(&borrowed)?;
    let next = state()?;
    Ok(serde_json::json!({ "ok": true, "detail": detail.trim(), "state": next }))
}

fn main() {
    // Before anything else, and before Tauri: this binary is also the child a
    // broker spawns to draw one credential. That run has no window, no store
    // access and no argument beyond what it was told to draw.
    if drew() {
        return;
    }
    // Nor does this one: the login agent's run, which opens the vault with the key this app keeps and leaves.
    if opened_vault_at_login() {
        return;
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            // A link can arrive before the window exists (cold start) or long
            // after it (the app was already open), so both are wired: the
            // launch URL is read once, and the handler stays for the rest.
            {
                // A page that posts to the loopback server ends up in the same
                // place a link does: one pending request, one person deciding.
                let handle = app.handle().clone();
                let _ = ui::ON_ASK.set(Box::new(move |body: &str, origin: &str| {
                    remember_page_ask(&handle, body, origin)
                }));
            }
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                let handle = app.handle().clone();
                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        remember_ask(&handle, url.as_str());
                    }
                });
                if let Ok(Some(urls)) = app.deep_link().get_current() {
                    for url in urls {
                        remember_ask(app.handle(), url.as_str());
                    }
                }
            }
            // Asked of Tauri rather than derived from the executable's path:
            // the answer differs per platform and per bundle format, and
            // guessing it wrong means falling back to "not installed".
            if let Ok(directory) = app.path().resource_dir() {
                let _ = RESOURCES.set(directory);
            }
            // Tell the coding agents on this machine that PassBook is here.
            //
            // The command line does this during `passbook install`, and most
            // people never run it: they download the app, or they get the CLI
            // through `uv tool install`, which installs a package and runs
            // nothing. Either way the agents were never told, and an agent that
            // has not been told reports a sealed key as missing.
            //
            // Idempotent and quiet. It rewrites a delimited block only when the
            // text differs, so the ordinary case is a few file reads, and it
            // runs off the main thread because none of it is worth delaying a
            // window for.
            std::thread::spawn(|| {
                let _ = passbook_command()
                    .arg("brief")
                    .arg("install")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            });
            // A device key the command line left in the keystore, where any program can fetch it, is moved into
            // a keychain item only this app may read. Quiet, and off the main thread for the same reason.
            std::thread::spawn(move_keystore_keys);
            // An app updated some other way (a downloaded copy) still finds a service on the old code: move it.
            schedule_service_update(app.handle().clone());
            let port = ui::serve()?;
            // `localhost`, not `127.0.0.1`: the name is what a passkey binds to,
            // and an address is refused as "an invalid domain".
            let steady = (ui::PREFERRED_PORT..ui::PREFERRED_PORT + ui::NEIGHBOURS).contains(&port);
            let url = format!("http://localhost:{port}/?steady={}", u8::from(steady));
            // Commands are granted to this origin and no other. The grant used
            // to be `http://localhost:*` in the capability file: any page on any
            // local port, were it ever loaded in this window, could reveal and
            // export keys. The port is only known now, so the grant is made now.
            app.add_capability(window_capability(port)?)?;
            let opening_theme = theme_for(&saved_appearance(app.handle()));
            let window = tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::External(url.parse()?),
            )
            // The appearance chosen in Settings, so the window opens in it (see `set_appearance`).
            .theme(opening_theme)
            .title("PassBook")
            // This page is what notices a request for a key and posts the
            // notification about it, every two seconds. A WebKit page whose
            // window is covered, minimised or started hidden (the broker starts
            // the app with `open -g -j`) is throttled, then suspended after
            // about five minutes, so requests went unannounced for as long as
            // the window was out of sight: on 2026-11-29 the window ran no check
            // at all in a measured minute while fifteen requests waited, and its
            // owner got nothing. Disabled, the page keeps running while unseen.
            // macOS 14 and later; elsewhere Tauri ignores it.
            .background_throttling(tauri::utils::config::BackgroundThrottlingPolicy::Disabled)
            // A click on the window while another app is in front reaches the page.
            // Without it macOS spends the first click making the window active and
            // the button never sees it: "I have to press approve twice" (2026-11-30).
            .accept_first_mouse(true)
            .inner_size(1040.0, 760.0)
            .min_inner_size(860.0, 600.0)
            .resizable(true)
            // The veil's other half. Drawing the value instead of writing it
            // takes it out of the accessibility tree; this takes it out of
            // screenshots, screen recordings and screen shares — the same
            // `NSWindowSharingType::None` and `WDA_EXCLUDEFROMCAPTURE` a video
            // player uses, reached through tao.
            //
            // Neither is worth much alone. A drawn value with no capture
            // protection is a value an agent screenshots and reads with OCR; a
            // protected window full of DOM text is a value it reads out of the
            // accessibility tree without taking a screenshot at all. Together
            // there is neither text nor pixels to take.
            //
            // Always on rather than only while a value is showing: toggling it
            // races a screenshot on a timer, and the cost of leaving it on —
            // this window does not appear in a screen recording, so a support
            // screenshot of it comes out empty — is the correct trade for a
            // credential manager and is written down in the README.
            //
            // Linux gets nothing here. tao documents the call as unsupported
            // there and compiles it out, so on Linux the drawn value is the
            // whole of the protection. `capture_protection` in `state` is what
            // tells the window which of those it is on, rather than letting it
            // claim a guarantee this platform did not give.
            .content_protected(true)
            // This window shows one page. Anything that would take it somewhere
            // else (a link in drawn text, a script that got in) is refused, so
            // the window with the commands never holds another page.
            .on_navigation(move |to| is_own_page(to, port));
            // The overlay title bar is what lets the sidebar run to the top of
            // the window, and it exists only on macOS.
            #[cfg(target_os = "macos")]
            let window = window
                .title_bar_style(tauri::TitleBarStyle::Overlay)
                .hidden_title(true);
            window.build()?;
            notch::start(app.handle(), port);
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window used to end the app, notch and all. With the notch on, PassBook stays in it, and
            // the Dock icon, the notch or a request brings the window back. Command-Q still quits.
            #[cfg(target_os = "macos")]
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" && notch::enabled(window.app_handle()) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
            // With it off, or put away for HivemindOS's, closing the window ends the app as it always has: the
            // notch's own hidden window must not keep it running.
            if let tauri::WindowEvent::Destroyed = event {
                if window.label() == "main" {
                    window.app_handle().exit(0);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            state, request_queue, request_attention, notch_geometry, notch_shape, notch_facts, notch_home, notch_open_window,
            notch_step_back, notch_setting, set_notch, sync_live, set_mode, set_chat_answers, set_reads, set_stay_open, unlock, lock, resolve, broker, revoke, add_key, remove_key, reveal_key,
            forget_reveal, copy_key, capture_protection,
            key_history, vault_state, vault_signin, vault_signout, vault_create_profile,
            vault_use_profile, vault_seal, vault_unseal, vault_secure, set_key_group, set_key_audience, set_key_scope, set_keys_scope, remove_keys,
            access_matrix, oauth_state, oauth_refresh, oauth_disconnect, oauth_connect,
            set_workspace, export_store, inspect_export, import_store, make_recovery_code,
            forget_machine, verify_record, vault_create_workspace, vault_add_passkey,
            vault_signin_passkey, biometric_status, vault_signin_device, vault_trust_device,
            set_key_projects, set_confirmation,
            pending_ask, dismiss_ask, apply_ask, inspect_env, import_env,
            pending_authorization, dismiss_authorization, decide_authorization,
            pending_web_link, dismiss_web_link, decide_web_link,
            pending_signin_ask, dismiss_signin_ask, pending_focus_request, focus_state, open_focus_settings,
            github_state, github_connect_token, github_connect_gh, github_connect_device,
            github_disconnect, github_targets, github_environments, github_check, github_push,
            balances_state, balances_enable, balances_open, balances_icons, balances_full, balances_known, balances_monthly, console_signin, balances_alerts, appearance, set_appearance,
            add_pasted, sync_status, sync_now, pair_add, pair_add_passkey, pair_remove, oauth_add, rotate_status, rotate_start, rotate_finish, rotate_verify,
            account_set, account_lookup,
            update_state, update_install, set_automatic_updates,
            link_choices, link_invite, link_complete, link_cancel, link_refresh,
            agent_invite, agent_app, pending_agent_connect, agent_connect, agent_invite_status, agent_check, agent_decline, agent_cancel, agent_approve, agent_approve_password,
            agent_share, agent_share_password, agent_share_status, agent_share_cancel,
            agent_list, agent_end,
            plan_status, plan_subscribe, plan_cancel, plan_resume, plan_seats, plan_billing,
            backup_list, backup_passphrase, backup_store, backup_restore, backup_remove,
            phone_add, phone_check, phone_confirm, phone_list, phone_remove,
            team_invite, team_list, team_remove, team_activity,
            rules_ticket, rules_confirm, rules_confirm_passkey, rules_confirm_touch_id, rules_discard, vault_change_password
        ])
        .build(tauri::generate_context!())
        .expect("PassBook failed to start")
        .run(|_app, _event| {
            // The Dock icon. macOS brings back a closed window by itself only when an app has none on the screen,
            // and the notch is one.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                show_window(_app);
            }
        });
}
