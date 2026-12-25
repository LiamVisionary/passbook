// SPDX-License-Identifier: Apache-2.0
//! The PassBook plugin in Claude, ChatGPT and other apps asks to connect: `passbook://agent?request=<id>&relay=<origin>`.
//! The link names a request and grants nothing. The window shows who is asking (read from the relay by the command line,
//! which only talks to relays PassBook trusts), and connecting is the same pairing as Give an agent access: the owner
//! picks the keys, taps the number the Connect page shows, and proves it is them.
use serde_json::{json, Value};
use std::sync::Mutex;

static PENDING: Mutex<Option<(String, String)>> = Mutex::new(None);

pub fn parse(url: &str) -> Option<(String, String)> { crate::weblink::parse_as(url, "passbook://agent?") }

pub fn remember(url: &str) -> bool {
    let Some(found) = parse(url) else { return false; };
    if let Ok(mut pending) = PENDING.lock() { *pending = Some(found); }
    true
}

/// The request waiting to be shown, and who is asking. Read once: showing it is the window's from then on.
pub fn take() -> Result<Option<Value>, String> {
    let found = PENDING.lock().map_err(|_| "This request is unavailable.")?.take();
    let Some((request, relay)) = found else { return Ok(None); };
    let mut said = crate::agent_json(&["agent", "connect-info", &request, "--relay", &relay, "--json"], "")
        .unwrap_or_else(|error| json!({"ok": false, "error": error}));
    if let Some(fields) = said.as_object_mut() {
        fields.insert("requestId".into(), json!(request));
        fields.insert("relay".into(), json!(relay));
    }
    Ok(Some(said))
}

#[cfg(test)]
mod tests {
    use super::parse;
    #[test]
    fn a_plugin_link_carries_exactly_a_request_and_an_https_origin() {
        assert_eq!(parse("passbook://agent?request=AbCdEfGhIjKlMnOpQrStUv&relay=https%3A%2F%2Frelay.example"),
                   Some(("AbCdEfGhIjKlMnOpQrStUv".into(), "https://relay.example".into())));
        for bad in ["passbook://agent?request=short&relay=https%3A%2F%2Frelay.example",
                    "passbook://agent?request=AbCdEfGhIjKlMnOpQrStUv",
                    "passbook://agent?request=AbCdEfGhIjKlMnOpQrStUv&relay=http%3A%2F%2Frelay.example",
                    "passbook://agent?request=AbCdEfGhIjKlMnOpQrStUv&relay=https%3A%2F%2Frelay.example%2Fsteal",
                    "passbook://agent?request=AbCdEfGhIjKlMnOpQrStUv&relay=https%3A%2F%2Frelay.example&keys=all",
                    "passbook://link?request=AbCdEfGhIjKlMnOpQrStUv&relay=https%3A%2F%2Frelay.example"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(crate::weblink::parse("passbook://agent?request=AbCdEfGhIjKlMnOpQrStUv&relay=https%3A%2F%2Frelay.example"), None);
    }
}
