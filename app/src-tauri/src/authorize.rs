// SPDX-License-Identifier: Apache-2.0
//! Opaque links identify the request. Owner verification stays in PassBook.
use serde::Serialize;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

static PENDING: Mutex<Option<String>> = Mutex::new(None);
const MAX_OUTPUT: usize = 128 * 1024;

pub(crate) fn bounded_output(mut command: Command, input: Zeroizing<Vec<u8>>, timeout: Duration) -> Result<Vec<u8>, String> {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| "PassBook could not start this app authorization.")?;
    let stdin = child.stdin.take();
    // Both pipes run independently, so a blocked stdin write or a CLI that
    // floods stdout cannot bypass the wall-clock and allocation bounds below.
    std::thread::spawn(move || { if let Some(mut pipe) = stdin { let _ = pipe.write_all(&input); } });
    let stdout = child.stdout.take().ok_or("PassBook could not answer this request.")?;
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut bytes).map(|_| bytes);
        let _ = sender.send(result);
    });
    let deadline = Instant::now() + timeout;
    let mut output = None;
    loop {
        if output.is_none() {
            match receiver.try_recv() {
                Ok(Ok(bytes)) if bytes.len() <= MAX_OUTPUT => output = Some(bytes),
                Ok(_) | Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = child.kill(); let _ = child.wait();
                    return Err("PassBook returned an invalid app authorization.".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if output.is_some() && child.try_wait().ok().flatten().is_some() { return Ok(output.unwrap()); }
        if Instant::now() >= deadline {
            let _ = child.kill(); let _ = child.wait();
            return Err("PassBook did not finish this app authorization. Check its status and try again.".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn refusal(code: Option<&str>) -> &'static str {
    match code {
        Some("authentication-failed") => "The password was not accepted.",
        Some("authentication-required") => "Enter your PassBook password to continue.",
        Some("request-expired") => "This request expired. Start a new one in the app that asked.",
        Some("policy-denied") => "Your key permissions block this request. Check the app and destination allowed for each key.",
        Some("missing-key") => "Choose a workspace that contains all the requested keys.",
        Some("locked") => "This workspace is locked. Use your PassBook password to continue.",
        Some("window-required") => "PassBook could not confirm Touch ID. Use your PassBook password instead.",
        Some("storage-busy") => "PassBook is busy. Wait a moment and try again.",
        Some("service-unverified") => "PassBook could not verify the connection. Restart PassBook before continuing.",
        Some("invalid-challenge" | "invalid-proof" | "invalid-request") =>
            "PassBook could not verify this request. Start a new one in the app that asked.",
        Some("consent-required") => "Review your choices and confirm them to continue.",
        Some("broker-unavailable" | "request-failed" | "outcome-unknown") =>
            "PassBook could not confirm the result. Check the request status before trying again.",
        Some("already-resolved") => "This app authorization has already been answered.",
        Some("request-not-found") => "This app authorization is no longer available.",
        Some("authorization-busy") => "Wait a moment before trying again. If this continues, start a new request.",
        Some("workspace-recovery-required") => "Recover the existing workspace before connecting this app.",
        Some("already-connected") => "Disconnect this app before choosing another workspace.",
        Some("background-unavailable") => "Background access is unavailable. Connect without it or use a supported device.",
        Some("broker-update-required") => "Finish updating PassBook and try again.",
        _ => "PassBook could not confirm the result. Check the request status before trying again.",
    }
}

pub fn link_id(url: &str) -> Option<&str> {
    let id = url.strip_prefix("passbook://authorize?requestId=")?;
    (id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())).then_some(id)
}

pub fn remember(url: &str) -> bool {
    let Some(id) = link_id(url) else { return false; };
    if let Ok(mut pending) = PENDING.lock() { *pending = Some(id.to_owned()); }
    true
}

fn exchange(action: &str, body: impl Serialize) -> Result<Value, String> {
    #[derive(Serialize)]
    struct Envelope<'a, T> { op: &'a str, action: &'a str, body: T }
    let input = Zeroizing::new(serde_json::to_vec(&Envelope { op: "managed", action, body })
        .map_err(|_| "This app authorization could not be prepared.")?);
    if input.len() > 16 * 1024 { return Err("This app authorization is too large.".into()); }
    let mut command = crate::passbook_command();
    command.args(["integration", "--json"]);
    let output = bounded_output(command, input, Duration::from_secs(40))?;
    let result: Value = serde_json::from_slice(&output).map_err(|_| "Update PassBook and try authorizing this app again.")?;
    if result.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(refusal(result.get("code").and_then(Value::as_str)).into());
    }
    Ok(result)
}

pub fn inspect() -> Result<Option<Value>, String> {
    let id = PENDING.lock().map_err(|_| "This app authorization is unavailable.")?.clone();
    Ok(id.map(|id| exchange("authorize-inspect", json!({"requestId": id}))
        .unwrap_or_else(|error| json!({"ok": false, "id": id, "error": error}))))
}

pub fn dismiss(id: &str) -> Result<(), String> {
    let mut pending = PENDING.lock().map_err(|_| "This app authorization is unavailable.")?;
    if pending.as_deref() != Some(id) { return Err("The request on screen has changed. Review it again.".into()); }
    *pending = None;
    Ok(())
}

fn matches_review(review: &Value, id: &str, workspace: &str, digest: &str) -> bool {
    crate::is_digest(digest)
        && review.pointer("/request/id").and_then(Value::as_str) == Some(id)
        && review.pointer("/request/status").and_then(Value::as_str) == Some("pending")
        && review.get("operation").is_some_and(Value::is_object)
        && review.get("operationDigest").and_then(Value::as_str) == Some(digest)
        && review.get("workspaces").and_then(Value::as_array).is_some_and(|rows| rows.iter().any(|row| {
            row.get("id").and_then(Value::as_str) == Some(workspace)
                && row.get("unlocked").and_then(Value::as_bool) == Some(true)
        }))
}

pub fn decide(id: String, decision: String, workspace: String, create_workspace: bool,
              background: bool, consent: bool, password: String, same_as: String,
              operation_digest: Option<String>, touch_id: bool) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    if password.len() > 4096 { return Err("The password is too long.".into()); }
    let check_pending = || -> Result<(), String> {
        let pending = PENDING.lock().map_err(|_| "This app authorization is unavailable.")?;
        if pending.as_deref() != Some(&id) { return Err("The request on screen has changed. Review it again.".into()); }
        Ok(())
    };
    check_pending()?;
    if touch_id {
        if decision != "allow" || !consent || create_workspace || background || !same_as.is_empty() || !password.is_empty() {
            return Err(refusal(Some("invalid-request")).into());
        }
        let review = exchange("authorize-inspect", json!({"requestId": id}))?;
        if !matches_review(&review, &id, &workspace, operation_digest.as_deref().unwrap_or_default()) {
            return Err("Check that this workspace is unlocked and review the request again.".into());
        }
        check_pending()?;
        // Only this native prompt can produce a window confirmation. A new
        // link arriving while the owner answers must not inherit it.
        let prompt = format!("approve request {} once", id[..8].to_ascii_uppercase());
        passbook_biometric::authenticate(&prompt)
            .map_err(|_| "Touch ID didn’t finish. Try again or use your PassBook password.")?;
        check_pending()?;
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Decision<'a> { request_id: &'a str, decision: &'a str, workspace: &'a str,
        create_workspace: bool, background: bool, consent: bool, password: &'a str,
        // "Use the same password as" this workspace: the password above is that workspace's, checked by opening it.
        same_as: &'a str, #[serde(skip_serializing_if = "Option::is_none")] operation_digest: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")] touch_id: Option<bool> }
    let result = exchange("authorize-decide", Decision { request_id: &id, decision: &decision,
        workspace: &workspace, create_workspace, background, consent, password: &password,
        same_as: same_as.trim(), operation_digest: operation_digest.as_deref(), touch_id: touch_id.then_some(true) })?;
    // The owner approved this exact ID. A link arriving while the CLI runs is
    // a separate pending request; keep it and never block the UI event thread.
    if let Ok(mut pending) = PENDING.lock() {
        if pending.as_deref() == Some(&id) { *pending = None; }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{link_id, matches_review, refusal};
    #[test]
    fn only_a_pending_operation_in_the_selected_open_workspace_can_prompt() {
        let digest = "a".repeat(64);
        let mut review = serde_json::json!({"request":{"id":"first","status":"pending"}, "operation":{},
            "operationDigest":digest, "workspaces":[{"id":"main","unlocked":true},{"id":"other","unlocked":false}]});
        assert!(matches_review(&review, "first", "main", &digest));
        assert!(!matches_review(&review, "second", "main", &digest));
        assert!(!matches_review(&review, "first", "main", &"b".repeat(64)));
        assert!(!matches_review(&review, "first", "other", &digest));
        review["request"]["status"] = serde_json::json!("approved");
        assert!(!matches_review(&review, "first", "main", &digest));
    }

    #[test]
    fn permissions_and_locked_workspace_have_different_repairs() {
        assert!(refusal(Some("policy-denied")).contains("permissions"));
        assert!(refusal(Some("locked")).contains("password"));
        assert!(refusal(Some("storage-busy")).contains("busy"));
        assert!(refusal(Some("broker-unavailable")).contains("status"));
    }

    #[test]
    fn links_carry_exactly_one_opaque_identifier() {
        assert_eq!(link_id("passbook://authorize?requestId=0123456789abcdef0123456789abcdef"), Some("0123456789abcdef0123456789abcdef"));
        for bad in ["passbook://authorize?requestId=short", "passbook://authorize?requestId=0123456789abcdef0123456789abcdef&password=x",
            "passbook://authorize?requestId=0123456789abcdef0123456789abcdef#allow", "https://authorize?requestId=0123456789abcdef0123456789abcdef"] {
            assert_eq!(link_id(bad), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_output_and_elapsed_time_are_bounded() {
        use super::{bounded_output, Duration, Instant, Zeroizing, Command};
        let mut noisy = Command::new("/bin/sh");
        noisy.args(["-c", "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done"]);
        assert!(bounded_output(noisy, Zeroizing::new(Vec::new()), Duration::from_secs(2)).is_err());
        let mut stuck = Command::new("/bin/sh");
        stuck.args(["-c", "while :; do :; done"]);
        let start = Instant::now();
        assert!(bounded_output(stuck, Zeroizing::new(Vec::new()), Duration::from_millis(60)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
