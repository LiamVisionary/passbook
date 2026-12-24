// SPDX-License-Identifier: Apache-2.0
// Sharing one key with an agent: choose how long, prove it is you, and the message is on the clipboard. The agent
// it is pasted to connects by itself (there is no number to tap: the yes was given here) and can use that one key
// through PassBook, never seeing it.
//
// The same card as Give an agent access (addagent.js). PassBook's service does the connecting, whether or not this
// sheet is on screen: `agent_share_status` only asks how far it is. The message is a secret until an agent uses it
// or its fifteen minutes are up. It is held here so it can be copied again, and forgotten as soon as either happens.
window.createPassbookShareKey = function ({ invoke, container, esc, icon, repaint, touchId, announce, onShared }) {
  const SPANS = [["once", "Single use"], ["1h", "1 hour"], ["24h", "1 day"], ["7d", "1 week"], ["30d", "1 month"],
                 ["forever", "Until I end it"]];
  const WORDS = { once: "for one request", "1h": "for 1 hour", "24h": "for 1 day", "7d": "for 1 week", "30d": "for 1 month",
                  forever: "until you end it" };
  const POLL_MS = 1500;
  let open = false, step = "pick", key = "", span = "1h", busy = "", error = "", usePassword = false;
  let made = null, agent = "", copied = false, why = "", drawn = "";
  let poll = null, clock = null, checking = false;

  const said = (caught) => String(caught?.message ?? caught).replace(/^Error:\s*/, "");
  const touch = () => (typeof touchId === "function" ? touchId() : "");
  const card = (inner) => `<div class="awrap"><div class="acard agcard${drawn === step ? "" : " agnew"}" role="dialog" aria-modal="true" aria-label="Share ${esc(key)}">${inner}</div></div>`;
  const errorHtml = () => (error ? `<p class="aerr" role="alert">${esc(error)}</p>` : "");

  /** "14:52" left on the message. */
  function left() {
    const end = Date.parse(made?.expiresAt || "");
    if (Number.isNaN(end)) return "";
    const seconds = Math.max(0, Math.round((end - Date.now()) / 1000));
    return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  }

  // ── the screens ────────────────────────────────────────────────────────

  function paintPick() {
    const label = touch(), password = usePassword || !label, working = busy === "share";
    return card(`<div class="ahead"><div class="amark">${icon("share")}</div><h1>Share this key with an agent</h1>
      <p class="aorigin"><span class="mono">${esc(key)}</span><br>It can make calls with the key, and never sees it.</p></div>
      <div class="shspans" role="radiogroup" aria-label="How long">${SPANS.map(([id, name]) =>
        `<button role="radio" aria-checked="${span === id}" data-sh-span="${id}" ${busy ? "disabled" : ""}>${name}</button>`).join("")}</div>
      <p class="agtiny">${span === "once" ? "One request, within an hour of connecting. Agents often need a few, so 1 hour is usually easier."
        : "The time starts when the agent connects. End it sooner in Settings, under Apps."}</p>
      ${password ? `<div class="akey"><label class="aplain" for="sh-password">Your PassBook password</label>
        <input id="sh-password" type="password" autocomplete="current-password" ${working ? "disabled" : ""}></div>` : ""}
      ${errorHtml()}
      <div class="arow"><button class="aghost" data-sh-close ${busy ? "disabled" : ""}>Cancel</button>
        <button class="aprimary" data-sh-go ${busy ? "disabled" : ""}>${working
          ? (password ? "Making the message…" : `Waiting for ${esc(label)}…`)
          : (password ? "Copy message" : `Copy with ${esc(label)}`)}</button></div>`);
  }

  function paintWait() {
    const time = left(), sites = made?.sites || [];
    return card(`<div class="agwait"><div class="agring" role="status" aria-label="Waiting"></div>
        <div class="ahead"><h1>${copied ? "Copied. Paste it to your agent" : "Give this to your agent"}</h1>
        <p class="aorigin"><span class="mono">${esc(key)}</span>, ${esc(WORDS[span])}. The agent connects by itself, with nothing more to tap.</p></div></div>
      ${copied ? "" : `<div class="agmsg mono" tabindex="0" aria-label="The message for your agent">${esc(made?.message || "")}</div>`}
      <div class="agtime"><span data-sh-left>${time ? `${time} left. ` : ""}</span>Whoever uses the message first gets the access, so send it only to your agent.</div>
      <p class="agtiny">${sites.length ? `The key goes only to ${esc(sites.slice(0, 3).join(", "))}${sites.length > 3 ? " and the others you allowed" : ""}. Anywhere new asks you first.`
        : "You will be asked once which site the key may go to, when the agent first uses it."}</p>
      ${errorHtml()}
      <div class="arow"><button class="aghost" data-sh-cancel ${busy ? "disabled" : ""}>${busy === "cancel" ? "Stopping…" : "Stop sharing"}</button>
        <button class="aprimary" data-sh-copy ${busy ? "disabled" : ""}>${copied ? "Copy again" : "Copy message"}</button></div>
      <button class="alink agcenter" data-sh-hide>Close, and keep waiting</button>`);
  }

  function paintResult() {
    const screens = {
      done: ["good", "check", `${esc(agent || "Your agent")} is connected`,
             `It can use ${key} ${WORDS[span]}. If that was not your agent, end its access in Settings, under Apps.`, "Done", "data-sh-close"],
      ended: ["bad", "cross", "Nothing was shared", why || "The message no longer works.", "Share again", "data-sh-again"],
    };
    const [tone, glyph, title, line, button, attr] = screens[step];
    return card(`<div class="ahead"><div class="amark ${tone}">${icon(glyph)}</div><h1>${title}</h1>
      <p class="aorigin">${esc(line)}</p></div>
      <div class="arow agone"><button class="aprimary" ${attr}>${button}</button></div>
      ${step === "done" ? "" : `<button class="alink agcenter" data-sh-close>Close</button>`}`);
  }

  // ── what the buttons do ────────────────────────────────────────────────

  function stopPolling() {
    if (poll) { clearInterval(poll); poll = null; }
    if (clock) { clearInterval(clock); clock = null; }
  }
  function reset() {
    stopPolling();
    step = "pick"; busy = ""; error = ""; usePassword = false; made = null; agent = ""; copied = false; why = ""; drawn = "";
  }
  function hide() { open = false; delete container.dataset.sharekey; container.hidden = true; repaint(); }
  function close() { reset(); hide(); }

  /** Open the sheet for a key. A message still out for the same key comes back; one for another key is let go on. */
  function start(name, how = "1h") {
    if (made && step === "wait" && name === key) { open = true; paint(true); return; }
    reset(); key = name; span = how; open = true; paint(true);
    container.querySelector("[data-sh-go]")?.focus();
  }

  async function go() {
    if (busy) return;
    const label = touch(), password = usePassword || !label;
    const typed = password ? container.querySelector("#sh-password")?.value || "" : "";
    if (password && !typed) { error = "Type your PassBook password to share this."; paint(true); container.querySelector("#sh-password")?.focus(); return; }
    busy = "share"; error = ""; paint(true);
    try {
      const answer = password ? await invoke("agent_share_password", { key, span, password: typed })
                              : await invoke("agent_share", { key, span });
      if (!answer?.ok || !answer.inviteId) throw new Error(answer?.error || "PassBook could not make the message.");
      made = answer; copied = Boolean(answer.copied); step = "wait";
      poll = setInterval(check, POLL_MS);
      clock = setInterval(() => {
        const time = left();
        container.querySelectorAll("[data-sh-left]").forEach((el) => { el.textContent = time ? `${time} left. ` : ""; });
      }, 1000);
    } catch (caught) { error = said(caught); }
    busy = ""; paint(true);
    if (step === "pick") container.querySelector("#sh-password")?.select();
  }

  const ENDINGS = { expired: "No agent used the message in its 15 minutes, so it no longer works.",
                    ended: "PassBook restarted before an agent used the message, so it no longer works.",
                    declined: "Something tried to connect that had not read your message, so PassBook ended it." };

  async function check() {
    if (!made || checking || busy) return;
    checking = true;
    const asked = made.inviteId;
    try {
      const now = await invoke("agent_share_status", { inviteId: asked });
      if (!made || made.inviteId !== asked || !now?.ok) return;
      if (now.status === "connected") {
        agent = now.agentName || ""; step = "done";
        const away = !open;
        stopPolling(); made = null; onShared?.();
        // Who used it is worth saying wherever the owner is: it is how a message that went astray is noticed.
        announce?.(`${agent || "An agent"} can now use ${key} ${WORDS[span]}.`);
        if (away) { reset(); return; }
        paint(true); repaint();
      } else if (ENDINGS[now.status]) {
        why = now.error || ENDINGS[now.status]; step = "ended"; stopPolling(); made = null;
        if (open) { paint(true); repaint(); } else reset();
      }
    } catch { /* the next tick asks again; the service carries on by itself */ }
    finally { checking = false; }
  }

  async function cancel() {
    const id = made?.inviteId;
    busy = "cancel"; error = ""; paint(true);
    try {
      const answer = await invoke("agent_share_cancel", { inviteId: id });
      busy = "";
      // An agent can have used it in the moment before: then it is said, not hidden behind a closed sheet.
      if (answer?.status === "connected") { await check(); return; }
      close();
    } catch (caught) { busy = ""; error = said(caught); paint(true); }
  }

  async function copyAgain() {
    try { await navigator.clipboard.writeText(made.message); copied = true; error = ""; }
    catch { copied = false; error = "Could not copy. Select the message and copy it by hand."; }
    paint(true);
  }

  function paint(force = false) {
    if (!open) return false;
    const id = `share-${key}-${step}-${busy}-${error}-${span}-${usePassword}-${copied}-${touch()}`;
    if (!force && container.dataset.sharekey === id) return true;
    const typed = container.querySelector("#sh-password")?.value || "";
    container.dataset.sharekey = id;
    container.hidden = false;
    container.innerHTML = { pick: paintPick, wait: paintWait, done: paintResult, ended: paintResult }[step]();
    drawn = step;
    const on = (selector, handler) => container.querySelectorAll(selector).forEach((el) => { el.onclick = handler; });
    on("[data-sh-span]", (event) => { span = event.currentTarget.dataset.shSpan; error = ""; paint(true);
                                      container.querySelector(`[data-sh-span="${span}"]`)?.focus(); });
    on("[data-sh-go]", () => void go());
    on("[data-sh-close]", close);
    on("[data-sh-hide]", hide);
    on("[data-sh-cancel]", () => void cancel());
    on("[data-sh-copy]", () => void copyAgain());
    on("[data-sh-again]", () => start(key, span));
    const password = container.querySelector("#sh-password");
    if (password) {
      password.value = typed;
      password.onkeydown = (event) => { if (event.key === "Enter") { event.preventDefault(); void go(); } };
    }
    return true;
  }

  document.addEventListener("keydown", (event) => {
    if (!open || busy || event.key !== "Escape" || event.defaultPrevented) return;
    if (!container.contains(event.target) && event.target !== document.body) return;
    event.preventDefault();
    if (step === "wait") hide(); else close();
  });

  return {
    start,
    paint,
    /** A message for this key is out and no agent has used it. */
    waiting: (name) => Boolean(made && step === "wait" && name === key),
    /** Nothing here is lost if a request opens over it. */
    settled: () => open && (step === "done" || (step === "wait" && copied)),
  };
};
