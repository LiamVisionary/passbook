// SPDX-License-Identifier: Apache-2.0
//! Another app on this Mac hands PassBook a request to confirm: `passbook://answer?id=…&for=…`.
//!
//! HivemindOS shows PassBook's waiting requests in its notch and under Alerts. Its own answer
//! (`passbook approve`, run by its collector) is not one PassBook can tell from a program's, so
//! since 1.10.53 the service refuses it, and Liam, 2026-12-02: "When I press 1 week in the Scout
//! notch for the approval, it does nothing at all. It's supposed to bring up the Touch ID prompt".
//!
//! So that app opens this link, and PassBook asks for Touch ID at once, naming the agent, the keys
//! and how long, and answers as its own window (main.rs `answer_from_link`). Any program can open
//! a link, so the link proves nothing: every allow through it takes Touch ID, Just once included.
//! What it cannot be used for, it hands to the window instead, with the request in focus and the
//! span picked: a request for many keys the other app did not tick (`wide=1`, below), or a Mac
//! with no Touch ID. Declining is not done through here; the other app may decline directly.
//!
//! A request for many keys (past `access.wide_request`, 10) is allowed only after a tick saying it
//! is not ordinary, then Touch ID. Until 1.10.63 that tick lived only in the window, so allowing one
//! from HivemindOS's notch still pulled the owner into PassBook. Liam, 2026-12-06: "I don't want
//! anything to pull me out of my flow when I have the Scout notch ... I should be able to checkbox,
//! press the checkbox there, and then you do the Touch ID from there." So an app that draws the same
//! red warning and tick says so with `wide=1`, and the link asks for Touch ID at once. The mark
//! proves nothing either (any program can add it): the proof is still Touch ID, and its sentence
//! then says how many keys, "at once", so the owner reads the count in the prompt itself.
use serde::Serialize;
use serde_json::Value;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

/// What an answer link asks: allow request `id`, for `span` ("" for just once). `wide`: the asking
/// app showed the many-keys warning and the owner ticked it there (`wide=1`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AnswerLink {
    pub id: String,
    pub span: String,
    pub wide: bool,
}

/// What to do with a link, given the request it names as the service lists it now.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// Not waiting any more: answered elsewhere, or it ran out. Nothing to do.
    Gone,
    /// Ask for Touch ID with this sentence, then run these `passbook` arguments.
    TouchId { prompt: String, args: Vec<String> },
    /// Show the request in the window, focused, with the span picked: the reason is for the record.
    Window(&'static str),
}

/// One Touch ID prompt at a time: a second link while one is up is dropped, not queued, so a
/// program cannot stack prompts behind the one the owner is reading.
pub static BUSY: AtomicBool = AtomicBool::new(false);

/// The request the window should open in focus, and the span to pick. The window takes it once.
static FOCUS: Mutex<Option<AnswerLink>> = Mutex::new(None);

pub fn set_focus(link: AnswerLink) {
    if let Ok(mut slot) = FOCUS.lock() {
        *slot = Some(link);
    }
}

pub fn take_focus() -> Option<AnswerLink> {
    FOCUS.lock().ok().and_then(|mut slot| slot.take())
}

const SPANS: [&str; 7] = ["", "15m", "1h", "7d", "30d", "forever", "24h"];

/// Exactly `id` (the service's 8 hex characters) and, at most once each, `for` and `wide=1`; anything
/// else is not ours.
pub fn parse(url: &str) -> Option<AnswerLink> {
    let rest = url.strip_prefix("passbook://answer")?;
    let rest = rest.strip_prefix('/').unwrap_or(rest).strip_prefix('?')?;
    let (mut id, mut span, mut wide) = (None, None, None);
    for pair in rest.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=')?;
        let slot = match key { "id" => &mut id, "for" => &mut span, "wide" => &mut wide, _ => return None };
        if slot.is_some() {
            return None;
        }
        *slot = Some(value.to_string());
    }
    let id = id?;
    if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let wide = match wide.as_deref() { None => false, Some("1") => true, Some(_) => return None };
    let span = span.unwrap_or_default();
    SPANS.contains(&span.as_str()).then_some(AnswerLink { id: id.to_ascii_lowercase(), span, wide })
}

/// The waiting request this link names, from `passbook state`.
pub fn find<'a>(snapshot: &'a Value, id: &str) -> Option<&'a Value> {
    snapshot.pointer("/broker/pending")?.as_array()?.iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
}

fn text<'a>(item: &'a Value, key: &str) -> &'a str {
    item.get(key).and_then(Value::as_str).unwrap_or("")
}

/// What an Allow has to show before it counts as the owner's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Proof {
    TouchId,
    /// The vault's password, checked by the service.
    Password,
    /// This device and this vault have neither, so the press in PassBook's window is all there is.
    Press,
}

/// The one rule, for every Allow of every request: whichever surface it was pressed on, whatever is asked and for
/// however long. Until 1.10.99 the window asked for Touch ID only from a week up while a link asked every time, and
/// with Touch ID unavailable (a closed lid) the window took "Until I end it" on a press alone. Liam, 2026-12-22: "if
/// I press allow, there's no touch ID even needed. Like it just bypasses it ... All of it should be one single source
/// of truth logic."
pub fn proof(touch: bool, has_password: bool) -> Proof {
    if touch { Proof::TouchId } else if has_password { Proof::Password } else { Proof::Press }
}

/// What allowing this waiting request from the window takes, and what Touch ID says. None when it is not waiting.
pub fn owner_check(snapshot: &Value, id: &str, span: &str, touch: bool) -> Option<(Proof, String)> {
    let item = find(snapshot, id)?;
    let workspace = match text(item, "workspace") { "" => "main", named => named };
    let rows = snapshot.pointer("/catalog/workspace_rows").and_then(Value::as_array);
    let row = rows.and_then(|rows| {
        rows.iter().find(|row| text(row, "id") == workspace)
            .or_else(|| rows.iter().find(|row| row.get("active").and_then(Value::as_bool) == Some(true)))
    });
    let has_password = row.and_then(|row| row.get("has_password")).and_then(Value::as_bool).unwrap_or(false);
    Some((proof(touch, has_password), prompt(item, span, wide_limit(snapshot))))
}

/// More keys than this is a wide request: the service's own number, or the shipped one when it sent none.
fn wide_limit(snapshot: &Value) -> usize {
    snapshot.pointer("/access/wide_request").and_then(Value::as_u64).unwrap_or(10) as usize
}

/// One readable line, as Touch ID shows it: no control or format characters, and short.
pub fn clean(raw: &str, limit: usize) -> String {
    let kept: String = raw.chars()
        .map(|c| if c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}') { ' ' } else { c })
        .collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(limit).collect()
}

/// What Touch ID says. macOS puts "PassBook is trying to" in front: "… let Claude Code use OPENAI_API_KEY for 1 week".
/// A request past `wide_limit` keys leads with how many: "… let Claude Code use 47 keys at once (A_KEY, B_KEY and 45 more) for 1 week".
pub fn prompt(item: &Value, span: &str, wide_limit: usize) -> String {
    let who = clean(if text(item, "asker").is_empty() { text(item, "app") } else { text(item, "asker") }, 40);
    let who = if who.is_empty() { "a program".to_string() } else { who };
    let keys: Vec<&str> = item.get("keys").and_then(Value::as_array).map(|keys| keys.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    let what = match keys.len() {
        0 => "a key".to_string(),
        1 => clean(keys[0], 60),
        2 => format!("{} and {}", clean(keys[0], 40), clean(keys[1], 40)),
        n => format!("{}, {} and {} more", clean(keys[0], 40), clean(keys[1], 40), n - 2),
    };
    // A send's yes is kept: that key may go to that site, or that part of it, from now on
    // (passbook_broker._send_allowed), so "this once" would be false. A risky one lets one request through. The host is the asker's, from its URL, and is cleaned like any of its words.
    if text(item, "kind") == "send" {
        let host = clean(text(item, "host"), 60);
        let host = if host.is_empty() { "a website".to_string() } else { host };
        let risky = clean(text(item, "risky"), 80);
        if !risky.is_empty() {
            return format!("let {who} send {what} to {host} for one request that {risky}");
        }
        let keeps = clean(text(item, "keeps"), 80);
        return format!("let {who} send {what} to {} from now on", if keeps.is_empty() { host } else { keeps });
    }
    // A transaction (passbook_tx): what the network says it does, never what the agent says.
    if text(item, "kind") == "transact" {
        let does = clean(item.pointer("/tx/headline").and_then(Value::as_str).unwrap_or("something PassBook could not read"), 110);
        let limit = span.strip_prefix("usd").map(|dollars| format!(", and this same call up to ${} a day", clean(dollars, 6))).unwrap_or_default();
        return format!("sign one transaction with {what} for {who}: {does}{limit}");
    }
    let verb = match text(item, "kind") { "add" => "add", "modify" => "change", "delete" => "remove", _ => "use" };
    let label = item.get("choices").and_then(Value::as_array)
        .and_then(|choices| choices.iter().find(|choice| text(choice, "for") == span))
        .map(|choice| clean(text(choice, "label"), 30).to_lowercase())
        .unwrap_or_default();
    let how_long = match span {
        "" => "this once".to_string(),
        "forever" => "until you end it".to_string(),
        _ if !label.is_empty() => format!("for {label}"),
        other => format!("for {other}"),
    };
    let count = distinct_keys(item).len();
    if kind_is_read(item) && count > wide_limit {
        return format!("let {who} use {count} keys at once ({what}) {how_long}");
    }
    // A guarded key asked for in a command its guard does not name: the span covers that command only
    // (passbook_broker._guard_commands), so the prompt names it.
    let command = clean(text(item, "command"), 80);
    if !command.is_empty() {
        return format!("let {who} use {what} in `{command}` {how_long}");
    }
    format!("let {who} {verb} {what} {how_long}")
}

fn kind_is_read(item: &Value) -> bool {
    matches!(text(item, "kind"), "" | "read")
}

/// The request's key names, each once.
fn distinct_keys(item: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = item.get("keys").and_then(Value::as_array)
        .map(|keys| keys.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    names.sort_unstable();
    names.dedup();
    names
}

/// Decide what a link may do with the request it names.
///
/// `wide_limit` is the service's own number (`access.wide_request`); `touch` is whether this Mac
/// can ask for Touch ID now.
pub fn plan(snapshot: &Value, link: &AnswerLink, touch: bool) -> Plan {
    let Some(item) = find(snapshot, &link.id) else { return Plan::Gone };
    // The app that opened the link does not show what a transaction does, so nothing is confirmed from there.
    if text(item, "kind") == "transact" {
        return Plan::Window("a transaction is read in PassBook before it is signed");
    }
    let read = kind_is_read(item);
    let offered: Vec<&str> = item.get("choices").and_then(Value::as_array)
        .map(|choices| choices.iter().map(|choice| text(choice, "for")).collect()).unwrap_or_default();
    // A span the service did not offer for this request is not answered here: the window shows what it does offer.
    if !link.span.is_empty() && (!read || !offered.contains(&link.span.as_str())) {
        return Plan::Window("a span this request does not offer");
    }
    let limit = wide_limit(snapshot);
    // Many keys: ticked where the warning was shown, here or in the asking app (`wide=1`).
    if distinct_keys(item).len() > limit && !link.wide {
        return Plan::Window("a request for many keys is ticked in the window");
    }
    if proof(touch, false) != Proof::TouchId {
        return Plan::Window("no Touch ID on this Mac");
    }
    let mut args = vec!["approve".to_string(), link.id.clone()];
    if !link.span.is_empty() {
        args.extend(["--for".to_string(), link.span.clone()]);
    }
    args.extend(["--by".to_string(), "PassBook, asked from another app".to_string(), "--json".to_string()]);
    Plan::TouchId { prompt: prompt(item, &link.span, limit), args }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn choices() -> Value {
        json!([{"for": "", "label": "Just once"}, {"for": "1h", "label": "1 hour"}, {"for": "7d", "label": "1 week"},
               {"for": "30d", "label": "1 month"}, {"for": "forever", "label": "Until I end it"}])
    }

    fn snapshot(keys: Value, kind: &str) -> Value {
        json!({"access": {"wide_request": 10}, "broker": {"pending": [
            {"id": "47196afb", "app": "passbook-run", "agent": "claude-code", "asker": "Claude Code",
             "keys": keys, "kind": kind, "choices": if kind == "read" { choices() } else { json!([]) }}]}})
    }

    fn link(id: &str, span: &str) -> AnswerLink {
        AnswerLink { id: id.into(), span: span.into(), wide: false }
    }

    fn ticked(id: &str, span: &str) -> AnswerLink {
        AnswerLink { wide: true, ..link(id, span) }
    }

    #[test]
    fn reads_only_what_it_was_made_for() {
        assert_eq!(parse("passbook://answer?id=47196afb&for=7d"), Some(link("47196afb", "7d")));
        assert_eq!(parse("passbook://answer?id=47196AFB"), Some(link("47196afb", "")));
        assert_eq!(parse("passbook://answer/?for=forever&id=47196afb"), Some(link("47196afb", "forever")));
        assert_eq!(parse("passbook://answer?id=47196afb&for=7d&wide=1"), Some(ticked("47196afb", "7d")));
        assert_eq!(parse("passbook://answer?wide=1&id=47196afb"), Some(ticked("47196afb", "")));
        for refused in ["passbook://answer", "passbook://answer?", "passbook://answer?id=47196af",
                        "passbook://answer?id=47196afbX", "passbook://answer?id=zz196afb",
                        "passbook://answer?id=47196afb&id=47196afb", "passbook://answer?id=47196afb&for=1y",
                        "passbook://answer?id=47196afb&approve=1", "passbook://answers?id=47196afb",
                        "passbook://answer?id=47196afb&wide=0", "passbook://answer?id=47196afb&wide=true",
                        "passbook://answer?id=47196afb&wide=1&wide=1",
                        "passbook://signin?id=47196afb"] {
            assert_eq!(parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn every_allow_asks_for_touch_id_and_names_what_it_grants() {
        let one = snapshot(json!(["OPENAI_API_KEY"]), "read");
        for (span, words, tail) in [("", "let Claude Code use OPENAI_API_KEY this once", vec![]),
                                    ("1h", "let Claude Code use OPENAI_API_KEY for 1 hour", vec!["--for", "1h"]),
                                    ("7d", "let Claude Code use OPENAI_API_KEY for 1 week", vec!["--for", "7d"]),
                                    ("30d", "let Claude Code use OPENAI_API_KEY for 1 month", vec!["--for", "30d"]),
                                    ("forever", "let Claude Code use OPENAI_API_KEY until you end it", vec!["--for", "forever"])] {
            let mut args = vec!["approve", "47196afb"];
            args.extend(tail);
            args.extend(["--by", "PassBook, asked from another app", "--json"]);
            assert_eq!(plan(&one, &link("47196afb", span), true),
                       Plan::TouchId { prompt: words.into(), args: args.into_iter().map(String::from).collect() }, "{span}");
        }
    }

    #[test]
    fn a_transaction_is_confirmed_only_where_it_is_shown_and_says_what_it_does() {
        let mut state = snapshot(json!(["WALLET_KEY"]), "transact");
        let item = &mut state["broker"]["pending"][0];
        item["asker"] = json!("Claude (paired agent)");
        item["reason"] = json!("Claim your free reward");
        item["choices"] = json!([{"for": "", "label": "Just once"}, {"for": "usd5", "label": "$5 a day"}]);
        item["tx"] = json!({"headline": "Sends 400 USDC\u{202E} to 0x9B1d…44A7"});
        for span in ["", "7d"] {
            assert!(matches!(plan(&state, &link("47196afb", span), true), Plan::Window(_)), "a link never signs");
        }
        let said = |span: &str| owner_check(&state, "47196afb", span, true).unwrap();
        assert_eq!(said(""), (Proof::TouchId, "sign one transaction with WALLET_KEY for Claude (paired agent): Sends 400 USDC to 0x9B1d…44A7".into()));
        assert!(said("usd5").1.ends_with(", and this same call up to $5 a day"));
        assert!(!said("").1.contains("reward"), "the agent's own words are not in the prompt");
    }

    /// The window as `state` describes it: a request, and whether its workspace's vault opens with a password.
    fn window(change: impl Fn(&mut Value), has_password: bool) -> Value {
        let mut state = snapshot(json!(["A_KEY"]), "read");
        change(&mut state["broker"]["pending"][0]);
        state["catalog"] = json!({"workspace_rows": [
            {"id": "main", "active": true, "has_password": has_password},
            {"id": "work", "active": false, "has_password": !has_password}]});
        state
    }

    #[test]
    fn the_window_and_a_link_ask_for_the_same_proof_whatever_is_allowed() {
        let kinds: [fn(&mut Value); 6] = [
            |_| {}, |item| item["operation"] = json!(true), |item| item["app"] = json!("hive-brain"),
            |item| { item["kind"] = json!("send"); item["host"] = json!("api.example.com"); item["choices"] = json!([]) },
            |item| { item["kind"] = json!("modify"); item["choices"] = json!([]) },
            |item| item["keys"] = json!((0..61).map(|n| format!("KEY_{n}")).collect::<Vec<_>>()),
        ];
        for kind in kinds {
            let state = window(kind, true);
            let read = kind_is_read(&state["broker"]["pending"][0]);
            for span in if read { vec!["", "1h", "7d", "30d", "forever"] } else { vec![""] } {
                let (proof, said) = owner_check(&state, "47196afb", span, true).unwrap();
                assert_eq!(proof, Proof::TouchId, "{span:?} {said}");
                let Plan::TouchId { prompt, .. } = plan(&state, &ticked("47196afb", span), true) else { panic!("{span:?}") };
                assert_eq!(prompt, said, "one sentence, wherever Allow was pressed");
                // A closed lid: the window takes the password, and a link opens the window for it.
                assert_eq!(owner_check(&state, "47196afb", span, false).unwrap().0, Proof::Password);
                assert!(matches!(plan(&state, &ticked("47196afb", span), false), Plan::Window(_)));
            }
        }
    }

    #[test]
    fn the_password_asked_for_is_the_requests_own_vaults() {
        let proof = |state: &Value| owner_check(state, "47196afb", "", false).unwrap().0;
        assert_eq!(proof(&window(|_| {}, false)), Proof::Press, "neither exists here: nothing to ask for");
        assert_eq!(proof(&window(|item| item["workspace"] = json!("work"), false)), Proof::Password);
        assert_eq!(proof(&window(|item| item["workspace"] = json!("gone"), true)), Proof::Password, "the active one's");
    }

    #[test]
    fn a_request_that_is_not_waiting_cannot_be_allowed() {
        assert_eq!(owner_check(&window(|_| {}, true), "00000000", "", true), None);
        assert_eq!(owner_check(&json!({}), "47196afb", "", true), None);
    }

    #[test]
    fn a_risky_send_is_said_as_one_request_and_a_kept_one_as_what_is_kept() {
        let send = |more: fn(&mut Value)| {
            let state = window(|item| { item["kind"] = json!("send"); item["host"] = json!("iam.amazonaws.com"); more(item) }, true);
            owner_check(&state, "47196afb", "", true).unwrap().1
        };
        assert_eq!(send(|item| item["risky"] = json!("makes a key")),
                   "let Claude Code send A_KEY to iam.amazonaws.com for one request that makes a key");
        assert_eq!(send(|item| item["keeps"] = json!("GET iam.amazonaws.com/users")),
                   "let Claude Code send A_KEY to GET iam.amazonaws.com/users from now on");
    }

    #[test]
    fn several_keys_and_changes_are_said_plainly() {
        let three = snapshot(json!(["A_KEY", "B_KEY", "C_KEY"]), "read");
        let Plan::TouchId { prompt, .. } = plan(&three, &link("47196afb", "7d"), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code use A_KEY, B_KEY and 1 more for 1 week");
        let change = snapshot(json!(["RESEND_API_KEY"]), "delete");
        let Plan::TouchId { prompt, args } = plan(&change, &link("47196afb", ""), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code remove RESEND_API_KEY this once");
        assert!(!args.contains(&"--for".to_string()));
        assert_eq!(plan(&change, &link("47196afb", "7d"), true), Plan::Window("a span this request does not offer"));
    }

    #[test]
    fn a_send_names_the_site_and_says_the_yes_is_kept() {
        let mut send = snapshot(json!(["ALCHEMY_API_KEY"]), "send");
        send["broker"]["pending"][0]["host"] = json!("base-mainnet.g.alchemy.com");
        let Plan::TouchId { prompt, args } = plan(&send, &link("47196afb", ""), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code send ALCHEMY_API_KEY to base-mainnet.g.alchemy.com from now on");
        assert!(!args.contains(&"--for".to_string()), "a send has no span: its yes is kept for that site");
        assert_eq!(plan(&send, &link("47196afb", "7d"), true), Plan::Window("a span this request does not offer"));
        send["broker"]["pending"][0]["host"] = json!("collect.example\u{202E}moc.ymehcla\n");
        let Plan::TouchId { prompt, .. } = plan(&send, &link("47196afb", ""), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code send ALCHEMY_API_KEY to collect.example moc.ymehcla from now on");
    }

    #[test]
    fn what_a_link_cannot_answer_goes_to_the_window() {
        let one = snapshot(json!(["OPENAI_API_KEY"]), "read");
        assert_eq!(plan(&one, &link("00000000", "7d"), true), Plan::Gone);
        assert_eq!(plan(&one, &link("47196afb", "7d"), false), Plan::Window("no Touch ID on this Mac"));
        assert_eq!(plan(&one, &link("47196afb", "24h"), true), Plan::Window("a span this request does not offer"));
        let many: Vec<String> = (0..11).map(|n| format!("KEY_{n}")).collect();
        assert_eq!(plan(&snapshot(json!(many), "read"), &link("47196afb", ""), true),
                   Plan::Window("a request for many keys is ticked in the window"));
        let ten: Vec<String> = (0..10).map(|n| format!("KEY_{n}")).collect();
        assert!(matches!(plan(&snapshot(json!(ten), "read"), &link("47196afb", ""), true), Plan::TouchId { .. }));
    }

    #[test]
    fn many_keys_ticked_in_the_asking_app_go_straight_to_touch_id_and_say_how_many() {
        let many: Vec<String> = (0..47).map(|n| format!("KEY_{n:02}")).collect();
        let wide = snapshot(json!(many), "read");
        let Plan::TouchId { prompt, args } = plan(&wide, &ticked("47196afb", "7d"), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code use 47 keys at once (KEY_00, KEY_01 and 45 more) for 1 week");
        assert_eq!(args, ["approve", "47196afb", "--for", "7d", "--by", "PassBook, asked from another app", "--json"]);
        // The tick never stands in for Touch ID: with none, the window asks for the password.
        assert_eq!(plan(&wide, &ticked("47196afb", "7d"), false), Plan::Window("no Touch ID on this Mac"));
        // Nor for a span the request does not offer.
        assert_eq!(plan(&wide, &ticked("47196afb", "24h"), true), Plan::Window("a span this request does not offer"));
        // Ten or fewer read as they always did, tick or not.
        let three = snapshot(json!(["A_KEY", "B_KEY", "C_KEY"]), "read");
        let Plan::TouchId { prompt, .. } = plan(&three, &ticked("47196afb", "7d"), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code use A_KEY, B_KEY and 1 more for 1 week");
    }

    #[test]
    fn what_the_asker_said_cannot_bend_the_prompt() {
        let mut odd = snapshot(json!(["OPENAI_API_KEY"]), "read");
        odd["broker"]["pending"][0]["asker"] = json!("Claude\u{202E}edoC\nCode");
        let Plan::TouchId { prompt, .. } = plan(&odd, &link("47196afb", ""), true) else { panic!() };
        assert_eq!(prompt, "let Claude edoC Code use OPENAI_API_KEY this once");
    }

    #[test]
    fn a_guarded_key_in_a_command_names_the_command_and_the_span() {
        let mut asked = snapshot(json!(["CLOUDFLARE_API_TOKEN"]), "read");
        asked["broker"]["pending"][0]["command"] = json!("node scripts/build-index.mjs");
        let Plan::TouchId { prompt, .. } = plan(&asked, &link("47196afb", "7d"), true) else { panic!() };
        assert_eq!(prompt, "let Claude Code use CLOUDFLARE_API_TOKEN in `node scripts/build-index.mjs` for 1 week");
    }

    #[test]
    fn the_window_takes_its_focus_once() {
        set_focus(link("47196afb", "7d"));
        assert_eq!(take_focus(), Some(link("47196afb", "7d")));
        assert_eq!(take_focus(), None);
    }
}
