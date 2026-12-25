// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rizzma, Inc.
//
// The page an app opens when somebody presses Connect on the PassBook plugin: GET /oauth/authorize (src/plugin.ts).
//
// It says who is asking, opens PassBook, shows the number to tap there, and goes back to the app. It holds one secret,
// its ticket, in the page and nowhere else: not in the address, not in the browser's storage.

import type { App } from "./plugin.ts";

const SCRIPT = String.raw`
(function () {
  "use strict";
  var given = JSON.parse(document.getElementById("given").textContent);
  var at = "", pasted = "", timer = null, asking = false, failures = 0;
  function el(id) { return document.getElementById(id); }
  function show(name) {
    if (at === name) return;
    at = name;
    ["open", "joining", "number", "connected", "over"].forEach(function (step) { el("step-" + step).hidden = step !== name; });
    var heading = el("step-" + name).querySelector("h1");
    if (heading && name !== "open") heading.focus();
  }
  function ask() {
    if (asking) return;
    asking = true; clearTimeout(timer);
    var body = { ticket: given.ticket };
    // A message pasted while a look was already on its way goes with the next one.
    if (pasted) { body.message = pasted; pasted = ""; }
    fetch("/oauth/connect", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), cache: "no-store" })
      .then(function (response) { if (!response.ok) throw new Error("relay"); return response.json(); })
      .then(function (said) { failures = 0; el("trouble").hidden = true; asking = false; take(said); })
      .catch(function () {
        asking = false; failures += 1;
        if (failures > 2) el("trouble").hidden = false;
        next();
      });
  }
  function next() { timer = setTimeout(function () { ask(); }, 1500); }
  function take(said) {
    if (said.state === "open") {
      if (said.error) { el("paste-error").textContent = said.error; el("paste-error").hidden = false; }
      show("open"); next();
    } else if (said.state === "joining") {
      show("joining"); next();
    } else if (said.state === "number") {
      el("the-number").textContent = said.number;
      el("the-computer").textContent = said.computer ? "PassBook on " + said.computer : "PassBook";
      show("number"); next();
    } else if (said.state === "connected") {
      el("back").href = said.back;
      show("connected");
      location.replace(said.back);
    } else {
      el("over-why").textContent = said.error || "Nothing was connected.";
      show("over");
    }
  }
  el("paste-form").onsubmit = function (event) {
    event.preventDefault();
    var text = el("paste-text").value;
    if (!text.trim()) return;
    el("paste-error").hidden = true;
    pasted = text;
    if (!asking) ask();
  };
  // PassBook 1.10.100 and older say they do not know this link. No page can hear that, so when nothing has come of the
  // press, the other way in opens by itself.
  el("open-app").onclick = function () {
    setTimeout(function () { if (at === "open") { el("other-way").open = true; el("older").hidden = false; } }, 8000);
  };
  el("again").onclick = function () { location.reload(); };
  // A page left behind another window is slowed by the browser; look again the moment it is back in front.
  document.addEventListener("visibilitychange", function () { if (!document.hidden && at !== "connected" && at !== "over") ask(); });
  at = "open";
  next();
})();
`;

const STYLE = `
:root { color-scheme: light dark; --bg: #f5f5f7; --card: #fff; --ink: #1d1d1f; --ink2: #63636a; --line: #e3e3e8; --accent: #0060ee; --accent-ink: #fff; --bad: #b3261e; }
@media (prefers-color-scheme: dark) { :root { --bg: #0f0f10; --card: #1c1c1e; --ink: #f5f5f7; --ink2: #a1a1a6; --line: #2f2f33; --accent: #4c9bff; --accent-ink: #06182f; --bad: #ff8a80; } }
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px 16px; background: var(--bg); color: var(--ink); font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; -webkit-text-size-adjust: 100%; }
main { width: 100%; max-width: 440px; background: var(--card); border: 1px solid var(--line); border-radius: 18px; padding: 32px 28px 24px; box-shadow: 0 8px 30px rgb(0 0 0 / .06); }
.name { margin: 0 0 20px; font-weight: 600; color: var(--ink2); }
h1 { font-size: 24px; line-height: 1.25; margin: 0 0 10px; letter-spacing: -0.01em; outline: 0; overflow-wrap: anywhere; }
p { margin: 0 0 14px; }
.quiet { color: var(--ink2); font-size: 14px; }
.warn { background: var(--bg); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; font-size: 15px; overflow-wrap: anywhere; }
.go { display: block; width: 100%; min-height: 48px; padding: 12px 16px; margin: 20px 0 12px; border: 0; border-radius: 12px; background: var(--accent); color: var(--accent-ink); font: inherit; font-weight: 600; text-align: center; text-decoration: none; cursor: pointer; }
.go:focus-visible, .plain:focus-visible, summary:focus-visible, textarea:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.plain { display: block; width: 100%; min-height: 44px; padding: 10px; border: 0; background: none; color: var(--ink2); font: inherit; text-align: center; text-decoration: none; cursor: pointer; }
details { border-top: 1px solid var(--line); margin-top: 8px; padding-top: 12px; }
summary { cursor: pointer; min-height: 28px; }
textarea { width: 100%; min-height: 96px; margin: 4px 0 0; padding: 10px 12px; border: 1px solid var(--line); border-radius: 10px; background: var(--bg); color: var(--ink); font: 14px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; resize: vertical; }
.number { font-size: 84px; line-height: 1; font-weight: 700; text-align: center; letter-spacing: 0.02em; margin: 26px 0; font-variant-numeric: tabular-nums; }
.bad { color: var(--bad); font-size: 15px; margin: 10px 0 0; }
.foot { border-top: 1px solid var(--line); margin: 14px 0 0; padding-top: 14px; }
`;

const esc = (text: string) => text.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function page(title: string, inner: string, status: number, script = "") {
  const nonce = crypto.randomUUID().replace(/-/g, "");
  return new Response(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${esc(title)}</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
<main>
<p class="name">PassBook</p>
${inner}
</main>
${script ? `<script nonce="${nonce}">${script}</script>` : ""}
</body>
</html>`, {
    status, headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    },
  });
}

/** Something that ends here, with nothing to press. */
export const messagePage = (title: string, line: string, status: number) => page(title, `<h1>${esc(title)}</h1>\n<p>${esc(line)}</p>`, status);

export function connectPage({ ticket, app, link, cancel }: { ticket: string; app: App; link: string; cancel: string }) {
  const name = esc(app.name);
  const everyChat = app.kind === "local" ? "every session it runs on this computer" : "every chat on this account";
  const warning = app.kind === "other"
    ? `<p class="warn">This goes to <b>${esc(app.site)}</b>, a site PassBook does not know.${app.called ? ` It calls itself ${esc(app.called)}.` : ""} Continue only if you were just using it.</p>`
    : app.kind === "local" ? `<p class="warn">${name} is a program on this computer. Continue only if you just started this from it.</p>` : "";
  // JSON inside a script element: only "<" could end it early.
  const given = JSON.stringify({ ticket }).replace(/</g, "\\u003c");
  return page(`Connect ${app.name} to PassBook`, `<script type="application/json" id="given">${given}</script>
<section id="step-open">
<h1>Connect ${name} to PassBook</h1>
<p>${name} can then ask to use your keys. You do this once, and ${everyChat} is connected. You still allow requests in PassBook, and it never sees a key.</p>
${warning}
<a class="go" id="open-app" href="${esc(link)}">Open PassBook</a>
<a class="plain" href="${esc(cancel)}">Cancel</a>
<details id="other-way">
<summary class="quiet">PassBook didn't open, or it is on another computer</summary>
<form id="paste-form">
<p class="quiet" id="older" hidden>If PassBook said it does not know this link, it needs an update. This works without one.</p>
<p class="quiet"><label for="paste-text">In PassBook choose Add agent, then Another agent if it asks. Copy the message and paste it here.</label></p>
<textarea id="paste-text" spellcheck="false" autocomplete="off"></textarea>
<p class="bad" id="paste-error" role="alert" hidden></p>
<button class="go">Connect</button>
</form>
</details>
<p class="quiet foot">PassBook's relay passes requests and answers along and can read them. Your keys stay on your computer.</p>
</section>
<section id="step-joining" hidden>
<h1 tabindex="-1">Connecting…</h1>
<p>Leave this page open. A number comes next.</p>
</section>
<section id="step-number" hidden aria-live="polite">
<h1 tabindex="-1">Tap this number in <span id="the-computer">PassBook</span></h1>
<p class="number" id="the-number"></p>
<p class="quiet">If PassBook shows other numbers, don't tap any of them.</p>
</section>
<section id="step-connected" hidden>
<h1 tabindex="-1">Connected</h1>
<p>${everyChat[0].toUpperCase() + everyChat.slice(1)} can now ask to use your keys.</p>
<a class="go" id="back" href="#">Go back to ${name}</a>
</section>
<section id="step-over" hidden>
<h1 tabindex="-1">Not connected</h1>
<p id="over-why"></p>
<button class="go" id="again">Start again</button>
<a class="plain" href="${esc(cancel)}">Go back to ${name}</a>
</section>
<p class="bad" id="trouble" role="status" hidden>PassBook's relay can't be reached. This page keeps trying.</p>`, 200, SCRIPT);
}
