// SPDX-License-Identifier: Apache-2.0
// Giving an agent access: choose which keys, copy one message into the agent's chat, wait while it
// connects, tap the number it shows, and confirm with Touch ID (or the password). The agent can then
// make calls with the keys through PassBook and never sees one.
//
// The same sheet as Add a device (adddevice.js), with its card, its copy box and its waiting row. The
// handshake is `passbook agent ...`: `agent_invite_status` is asked every second and a half while the
// message is out, and asking is what moves the handshake on, so it keeps going while the sheet is
// hidden. The message is a secret for its fifteen minutes: it is shown and copied, never stored here.
//
// The rules this sheet keeps (the owner's, for this flow): copying moves on by itself; the waiting
// screen has a way back that keeps the code alive, and says what to do if the message was not pasted
// yet; one wrong number ends the request; every way it can end has a screen that says so.
//
// Claude and ChatGPT connect once for a whole account instead (the PassBook plugin): this opens the app where it adds
// PassBook, and its Connect page opens this window again with a request (`loadConnect`). There is no message to copy: the
// page shows the number, and the rest is the same. Any other app's Connect page comes in the same way.
//
// It also draws the list of agents already paired, for the Apps page: `listHtml` and `wireList`.
window.createPassbookAddAgent = function ({ invoke, container, esc, icon, repaint, touchId, onPaired }) {
  const TABS = [["groups", "Groups"], ["projects", "Projects"], ["keys", "Keys"]];
  const POLL_MS = 1500;
  // The apps that connect once for every chat. How to finish there, in the words on its own buttons.
  const APPS = {
    claude: { name: "Claude", steps: ["Add PassBook there. Its name and address are already filled in.", "Press Connect, then Open PassBook."] },
    chatgpt: { name: "ChatGPT", steps: ["Press +, then Add custom MCP server.", "Paste the address, then connect.", "Press Open PassBook."] },
  };
  /** How long the keys chosen for an app wait for its request. Longer than that and they are asked for again. */
  const EXPECT_MS = 20 * 60 * 1000;
  let open = false, step = "app", busy = "", error = "";
  let keysMode = "all", choices = null, tab = "groups", search = "", picked = fresh();
  let invite = null, status = null, number = 0, usePassword = false, paired = null, copied = false;
  // Why the request ended, when PassBook ended it itself (something that never read the message joined).
  let why = "";
  // The plugin's request this sheet is answering, when a Connect page opened it: { requestId, relay, name, site, kind }.
  let plugin = null;
  // The app the owner said they are connecting, where it adds PassBook, and until when its request is expected.
  let app = "", place = null, expected = 0;
  let poll = null, clock = null, checking = false, drawn = "";
  let failed = 0, pollError = false;

  function fresh() { return { groups: new Set(), projects: new Set(), umbrellas: new Set(), keys: new Set() }; }
  const said = (caught) => String(caught?.message ?? caught).replace(/^Error:\s*/, "");
  const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
  const agentName = () => String(status?.agentName || plugin?.name || "").trim() || "your agent";
  const touch = () => (typeof touchId === "function" ? touchId() : "");

  /** When something ends, as a time: the CLI may say seconds, milliseconds or an ISO date. */
  function moment(value) {
    if (value === null || value === undefined || value === "") return null;
    if (typeof value === "number") return value < 1e12 ? value * 1000 : value;
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? null : parsed;
  }
  /** "14:52", the time left on the code, or "" when that is not known. */
  function left() {
    const end = moment(status?.expiresAt ?? invite?.expiresAt);
    if (!end) return "";
    const seconds = Math.max(0, Math.round((end - Date.now()) / 1000));
    return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  }

  // ── the keys an agent may use ───────────────────────────────────────────

  /** What "Only keys I choose" resolves to, by name, the way the CLI is handed it. */
  function chosenKeys() {
    if (!choices) return [...picked.keys].sort();
    const wanted = new Set(picked.keys);
    for (const [kind, rows] of [["groups", choices.groups], ["projects", choices.projects], ["umbrellas", choices.umbrellas]]) {
      (rows || []).filter((row) => picked[kind].has(row.name)).forEach((row) => (row.keys || []).forEach((k) => wanted.add(k)));
    }
    return [...wanted].sort();
  }

  function rowsFor(kind) {
    if (!choices) return [];
    if (kind === "groups") return [...(choices.groups || []).map((r) => ({ ...r, kind: "groups" })),
                                   ...(choices.umbrellas || []).map((r) => ({ ...r, kind: "umbrellas", note: "umbrella" }))];
    if (kind === "projects") return (choices.projects || []).map((r) => ({ ...r, kind: "projects" }));
    const needle = search.trim().toLowerCase();
    return (choices.keys || []).filter((r) => !needle || r.name.toLowerCase().includes(needle)).map((r) => ({ ...r, kind: "keys" }));
  }

  function pickListHtml() {
    const rows = rowsFor(tab);
    if (!rows.length) {
      const empty = { groups: "No groups yet. Keys are grouped on the Keys page.",
                      projects: "No key is limited to a project yet. Set one on a key's page under Projects.",
                      keys: search ? "No key matches." : "This store has no keys yet." }[tab];
      return `<p class="dsub dempty">${esc(empty)}</p>`;
    }
    return rows.map((row) => {
      const on = picked[row.kind].has(row.name);
      const sub = row.kind === "keys" ? "" : `${plural((row.keys || []).length, "key")}${row.note ? ` · ${row.note}` : ""}`;
      return `<label class="drow"><input type="checkbox" data-ag-pick="${esc(row.kind)}" value="${esc(row.name)}" ${on ? "checked" : ""}>
        <span class="grow"><span class="${row.kind === "keys" ? "mono" : ""}">${esc(row.label || row.name)}</span>${sub ? `<span class="dsub">${esc(sub)}</span>` : ""}</span></label>`;
    }).join("");
  }
  function pickSummaryHtml() {
    const keys = chosenKeys();
    if (!keys.length) return `<p class="dsub">Nothing chosen yet.</p>`;
    return `<p class="dsummary"><b>${plural(keys.length, "key")}</b>: ${esc(keys.slice(0, 4).join(", "))}${keys.length > 4 ? "…" : ""}</p>`;
  }

  // ── the screens ────────────────────────────────────────────────────────

  const errorHtml = () => (error ? `<p class="aerr" role="alert">${esc(error)}</p>` : "");
  const card = (inner) => `<div class="awrap"><div class="acard agcard${drawn === step ? "" : " agnew"}">${inner}</div></div>`;

  /** Who a plugin says it is, as far as that can be told: by the site its answer goes to, never by its name alone. */
  function whoAsks() {
    const name = `<b>${esc(plugin.name)}</b>`;
    return plugin.kind === "known" ? `${name} (${esc(plugin.site)}) wants to connect.`
      : plugin.kind === "local" ? `A program that calls itself ${name} wants to connect.`
      : `<b>${esc(plugin.site)}</b>, a site PassBook does not know, wants to connect.${plugin.called ? ` It calls itself <b>${esc(plugin.called)}</b>.` : ""}`;
  }

  /** Who shares the connection: an account, or for a program on a computer, its sessions there. */
  const everyChat = () => (plugin.kind === "local" ? "Every session it runs on that computer" : "Every chat on that account");

  function paintUnavailable() {
    return card(`<div class="ahead"><div class="amark bad">${icon("cross")}</div><h1>This request can't be opened</h1>
      <p class="aorigin">${esc(why)}</p></div>
      <div class="arow agone"><button class="aprimary" data-ag-done>Close</button></div>`);
  }

  function paintApp() {
    const option = (id, name, line) => `<button class="agopt agapp" data-ag-app="${id}" ${busy ? "disabled" : ""}><span class="grow">${name}<small>${line}</small></span>${icon("chevron", "tinyicon")}</button>`;
    return card(`<div class="ahead"><div class="amark">${icon("key")}</div><h1>Give an agent access</h1>
      <p class="aorigin">It can use your keys to make calls, and never sees them. Where is your agent?</p></div>
      <div class="agopts">
        ${option("claude", "Claude", "Connect once, for every chat on your account")}
        ${option("chatgpt", "ChatGPT", "Connect once, for every chat on your account")}
        ${option("", "Another agent", "Copy one message into its chat")}
      </div>
      <div class="arow agone"><button class="aghost" data-ag-close>Cancel</button></div>`);
  }

  /** The owner is in the app's own page now. What to press there; its request brings this window back by itself. */
  function paintGo() {
    const { name, steps } = APPS[app];
    return card(`<div class="agwait"><div class="agring" role="status" aria-label="Waiting"></div>
        <div class="ahead"><h1>Finish in ${name}</h1>
        <p class="aorigin">${app === "claude" ? "It just opened in your browser." : "Copy PassBook's address first. ChatGPT asks for it."}</p></div></div>
      <ol class="agsteps">${steps.map((line) => `<li>${esc(line)}</li>`).join("")}</ol>
      ${app === "claude" ? "" : `<div class="agmsg mono" tabindex="0" aria-label="PassBook's address">${esc(place?.address || "")}</div>`}
      ${errorHtml()}
      ${app === "claude" ? "" : `<button class="aprimary agwide" data-ag-place ${busy ? "disabled" : ""}>${copied ? "Copied. Open ChatGPT again" : "Copy address and open ChatGPT"}</button>`}
      ${app === "claude" ? `<button class="alink agcenter" data-ag-place ${busy ? "disabled" : ""}>Open Claude again</button>` : ""}
      <button class="alink agcenter" data-ag-close ${busy ? "disabled" : ""}>Cancel</button>`);
  }

  function paintWhat() {
    const proof = touch() ? `a number and ${esc(touch())}` : "a number and your password";
    return card(`<div class="ahead"><div class="amark">${icon("key")}</div><h1>${plugin ? `Connect ${esc(plugin.name)}?` : app ? `Connect ${APPS[app].name}` : "Which keys?"}</h1>
      <p class="aorigin">${plugin
        ? `${whoAsks()} ${everyChat()} can then ask to use your keys, and never sees them. Continue only if you just pressed Connect. You confirm it with ${proof}.`
        : app ? `Every chat on your ${APPS[app].name} account can then ask to use your keys, and never sees them. You confirm it with ${proof}.`
        : `Any agent, in any app. It can use your keys to make calls, and never sees them. You confirm it with ${proof}.`}</p></div>
      <div class="agopts" role="radiogroup" aria-label="Which keys">
        <button class="agopt" role="radio" aria-checked="${keysMode === "all"}" data-ag-keys="all"><i></i><span>Any key on this Mac<small>It asks you the first time it calls each new address</small></span></button>
        <button class="agopt" role="radio" aria-checked="${keysMode === "pick"}" data-ag-keys="pick"><i></i><span>Only keys I choose<small>Pick by group, project or key on the next screen</small></span></button>
      </div>
      ${errorHtml()}
      <div class="arow">${plugin ? `<button class="aghost" data-ag-close ${busy ? "disabled" : ""}>Cancel</button>`
          : `<button class="aghost" data-ag-back="app" ${busy ? "disabled" : ""}>Back</button>`}
        <button class="aprimary" data-ag-continue ${busy ? "disabled" : ""}>${goingOn()}</button></div>`);
  }
  const goingOn = () => (busy !== "invite" ? "Continue" : plugin ? "Connecting…" : app ? `Opening ${APPS[app].name}…` : "Making the message…");

  function paintPick() {
    return card(`<div class="ahead"><h1>Choose the keys</h1>
      <p class="aorigin">The agent can use only these. It still never sees them.</p></div>
      ${choices ? `<div class="dtabs three" role="tablist">${TABS.map(([id, name]) =>
        `<button role="tab" aria-selected="${tab === id}" data-ag-tab="${id}">${name}</button>`).join("")}</div>
      ${tab === "keys" ? `<div class="akey"><input id="ag-search" placeholder="Find a key" value="${esc(search)}" autocomplete="off" spellcheck="false"></div>` : ""}
      <div class="dlist" id="ag-list">${pickListHtml()}</div>
      <div id="ag-summary">${pickSummaryHtml()}</div>` : `<p class="aorigin">${busy === "choices" ? "Reading the keys here…" : ""}</p>`}
      ${errorHtml()}
      <div class="arow"><button class="aghost" data-ag-back="what" ${busy ? "disabled" : ""}>Back</button>
        <button class="aprimary" data-ag-continue ${busy || !chosenKeys().length ? "disabled" : ""}>${goingOn()}</button></div>`);
  }

  function paintPrompt() {
    return card(`<div class="ahead"><h1>Give this to your agent</h1>
      <p class="aorigin">Paste it into the chat with the agent you want to connect. It works once, for 15 minutes.</p></div>
      <div class="agmsg mono" tabindex="0" aria-label="The message for your agent">${esc(invite.message || "")}</div>
      ${errorHtml()}
      <button class="aprimary agwide" data-ag-copy ${busy ? "disabled" : ""}>Copy message</button>
      <button class="alink agcenter" data-ag-cancel ${busy ? "disabled" : ""}>Cancel</button>`);
  }

  function paintWait() {
    const time = left();
    if (plugin) {
      return card(`<div class="agwait"><div class="agring" role="status" aria-label="Waiting"></div>
        <div class="ahead"><h1>Look at the Connect page</h1>
        <p class="aorigin">A number appears on it in a few seconds. Keep that page open in your browser. This screen moves on by itself.</p></div></div>
      <div class="agtime"><span data-ag-left>${time ? `${time} left on this code.` : ""}</span></div>
      ${errorHtml()}
      <button class="alink agcenter" data-ag-cancel ${busy ? "disabled" : ""}>Cancel</button>`);
    }
    return card(`<button class="agback" data-ag-back="prompt">← Show the message again</button>
      <div class="agwait"><div class="agring" role="status" aria-label="Waiting"></div>
        <div class="ahead"><h1>Waiting for your agent to connect</h1>
        <p class="aorigin">Haven't pasted the message yet? Paste it into your agent now. This screen moves on by itself when it connects.</p></div></div>
      <div class="agtime">${copied ? "Copied. " : ""}<span data-ag-left>${time ? `${time} left on this code.` : ""}</span></div>
      ${errorHtml()}
      <button class="alink agcenter" data-ag-cancel ${busy ? "disabled" : ""}>Cancel</button>`);
  }

  function paintMatch() {
    const name = esc(agentName()), time = left();
    const numbers = (status?.choices || []).map(Number).filter((n) => Number.isInteger(n) && n >= 10 && n <= 99);
    return card(`<div class="ahead"><p class="aorigin"><b>${name}</b> wants to connect<span data-ag-left>${time ? ` · ${time} left` : ""}</span></p>
        <h1>Which number is ${plugin ? "the Connect page" : name} showing?</h1></div>
      <div class="aghexes">${numbers.map((n) => `<button class="aghex" data-ag-number="${n}" aria-label="${n}" ${busy ? "disabled" : ""}>${n}</button>`).join("")}</div>
      <p class="agtiny">Only continue if you ${plugin ? "pressed Connect" : "pasted the message"} just now. One wrong number ends this request.</p>
      ${errorHtml()}
      <button class="alink agcenter" data-ag-decline ${busy ? "disabled" : ""}>Don't allow</button>`);
  }

  function paintConfirm() {
    const name = esc(agentName()), label = touch();
    const password = usePassword || !label;
    const working = busy === "approve";
    const lines = ["It makes calls with your keys. It never sees them.",
      keysMode === "all" ? "Any key on this Mac" : `Only the keys you chose (${plural(chosenKeys().length, "key")})`,
      "The first call to each new address asks you here.",
      plugin ? `${everyChat()} can ask. PassBook's relay can read requests and answers, never a key.`
        : "Requests and answers are end-to-end encrypted."];
    return card(`<span class="agchip">Number matched</span>
      <div class="ahead"><h1>Let ${name} use your keys?</h1></div>
      <ul class="aglines">${lines.map((line) => `<li><span aria-hidden="true">✓</span>${esc(line)}</li>`).join("")}</ul>
      ${password ? `<div class="akey"><label class="aplain" for="ag-password">Your PassBook password</label>
        <input id="ag-password" type="password" autocomplete="current-password" ${working ? "disabled" : ""}></div>` : ""}
      ${errorHtml()}
      <div class="arow"><button class="aghost" data-ag-decline ${busy ? "disabled" : ""}>Don't allow</button>
        <button class="aprimary" data-ag-allow ${busy ? "disabled" : ""}>${working
          ? (password ? "Allowing…" : `Waiting for ${esc(label)}…`)
          : (password ? "Allow" : `Allow with ${esc(label)}`)}</button></div>
      ${label && !password ? `<button class="alink agcenter" data-ag-password ${busy ? "disabled" : ""}>Use your password instead</button>` : ""}
      ${label && password ? `<button class="alink agcenter" data-ag-touch ${busy ? "disabled" : ""}>Use ${esc(label)} instead</button>` : ""}`);
  }

  function paintResult() {
    const results = {
      done: ["good", "check", `${esc(paired?.name || agentName())} is connected`,
             plugin ? `${everyChat()} can ask to use your keys from now on, with nothing to pair again. End its access any time in Settings, under Apps.`
               : "It can use your keys from now on. End its access any time in Settings, under Apps.", "Done", "data-ag-done"],
      denied: ["bad", "cross", "Not connected",
               why || "That wasn't allowed, so the agent got nothing. Its code no longer works.", "Start again", "data-ag-again"],
      expired: ["bad", "cross", "The code ran out",
                "No agent connected in its 15 minutes, so it no longer works. Nothing was shared.", "Start again", "data-ag-again"],
    };
    // The page that asked has ended with it, so there is nothing here to start again from.
    if (plugin && step !== "done") results[step].splice(3, 3, `${step === "denied" ? why || "That wasn't allowed, so nothing was shared." : "It ran out of time. Nothing was shared."} To try again, press Connect in the app.`, "Close", "data-ag-done");
    const [tone, glyph, title, line, button, attr] = results[step];
    return card(`<div class="ahead"><div class="amark ${tone}">${icon(glyph)}</div><h1>${title}</h1>
      <p class="aorigin">${esc(line)}</p></div>
      <div class="arow agone"><button class="aprimary" ${attr}>${button}</button></div>
      ${step === "done" || plugin ? "" : `<button class="alink agcenter" data-ag-close>Close</button>`}`);
  }

  // ── what the buttons do ────────────────────────────────────────────────

  function stopPolling() {
    if (poll) { clearInterval(poll); poll = null; }
    if (clock) { clearInterval(clock); clock = null; }
  }
  function startPolling() {
    stopPolling();
    poll = setInterval(check, POLL_MS);
    clock = setInterval(tick, 1000);
  }
  /** The time left, rewritten in place so nothing else on the card moves. */
  function tick() {
    if (!open) return;
    const time = left();
    container.querySelectorAll("[data-ag-left]").forEach((el) => {
      el.textContent = !time ? "" : step === "match" ? ` · ${time} left` : `${time} left on this code.`;
    });
  }

  function reset() {
    stopPolling();
    step = "app"; app = ""; place = null; expected = 0; busy = ""; error = ""; keysMode = "all"; tab = "groups"; search = ""; picked = fresh();
    invite = null; status = null; number = 0; usePassword = false; paired = null; copied = false; drawn = ""; why = "";
    failed = 0; pollError = false; plugin = null;
  }
  function close() {
    reset(); open = false;
    delete container.dataset.addagent; container.hidden = true; repaint();
    if (missed) void loadConnect();
  }
  /** Put the sheet away with the message still out; the button that opened it brings it back. */
  function hide() { open = false; delete container.dataset.addagent; container.hidden = true; repaint(); }

  async function start() {
    reset(); open = true; paint(true);
  }

  /** A link may have brought the plugin's request. It takes the place of a message nobody has answered yet: the owner
   *  pressed Connect just now. One already being confirmed is finished first, and the request is asked for again then.
   *  When it is from the app they chose here a moment ago, with its keys, those are not asked for a second time: the
   *  number comes next. The number and Touch ID are what let it in, either way. */
  let missed = false;
  async function loadConnect() {
    if (busy || step === "confirm") { missed = true; return; }
    missed = false;
    let next;
    try { next = await invoke("pending_agent_connect"); } catch (caught) { next = { ok: false, error: said(caught) }; }
    if (!next) return;
    const old = invite?.inviteId;
    const ready = next.ok && step === "go" && Date.now() < expected && next.kind === "known" && next.name === APPS[app].name
      ? { keysMode, picked, choices } : null;
    reset();
    if (old) invoke("agent_cancel", { inviteId: old }).catch(() => { /* it ends on the relay by itself */ });
    if (next.ok) { plugin = next; step = "what"; } else { step = "unavailable"; why = next.error || "Press Connect again in the app."; }
    if (ready) ({ keysMode, picked, choices } = ready);
    open = true;
    paint(true); repaint();
    if (ready) void makeInvite();
  }

  async function loadChoices() {
    if (choices) return;
    busy = "choices"; paint(true);
    try { choices = await invoke("link_choices"); }
    catch (caught) { error = said(caught); }
    finally { busy = ""; paint(true); }
  }

  /** Open the app where it adds PassBook, and wait here for the request that comes back. */
  async function goToApp() {
    busy = "invite"; error = ""; paint(true);
    try {
      place = await invoke("agent_app", { app, open: app === "claude" });
      if (!place || place.ok === false) throw new Error(place?.error || "PassBook could not open that app.");
      step = "go"; expected = Date.now() + EXPECT_MS;
    } catch (caught) { error = said(caught); }
    finally { busy = ""; paint(true); }
  }
  async function openPlace() {
    error = "";
    if (app !== "claude") {
      try { await navigator.clipboard.writeText(place.address); copied = true; }
      catch { error = "Could not copy. Select the address and copy it by hand."; }
    }
    try {
      const opened = await invoke("agent_app", { app, open: true });
      if (opened?.ok === false) throw new Error(opened.error);
      expected = Date.now() + EXPECT_MS;
    } catch (caught) { error = said(caught); }
    paint(true);
  }

  async function makeInvite() {
    busy = "invite"; error = ""; paint(true);
    try {
      const keys = keysMode === "all" ? [] : chosenKeys();
      const made = plugin ? await invoke("agent_connect", { requestId: plugin.requestId, relay: plugin.relay, keys })
        : await invoke("agent_invite", { keys });
      if (!made || made.ok === false || !made.inviteId) throw new Error(made?.error || (plugin ? "PassBook could not answer that request." : "PassBook could not make the message."));
      invite = made; status = null; copied = false; step = plugin ? "wait" : "prompt";
      startPolling();
    } catch (caught) { error = said(caught); }
    finally { busy = ""; paint(true); }
  }

  // Three checks in a row that could not reach the pairing are said, with the reason, instead of a screen that
  // waits on nothing: every failure here used to be swallowed, so a relay or a command line that kept failing
  // looked exactly like an agent that had not connected yet. It keeps trying, and the line goes when one works.
  function stalled(message) {
    failed += 1;
    if (failed < 3 || pollError || busy || !open) return;
    pollError = true;
    error = `PassBook can't check this pairing right now, and keeps trying. ${message || ""}`.trim();
    paint(true);
  }
  function reached() {
    failed = 0;
    if (!pollError) return;
    pollError = false; error = ""; paint(true);
  }

  async function check() {
    if (!invite || checking || step === "confirm" || busy) return;
    checking = true;
    try {
      const now = await invoke("agent_invite_status", { inviteId: invite.inviteId });
      if (!invite || step === "confirm") return;
      if (!now || now.ok === false) { stalled(now?.error); return; }
      reached();
      status = now;
      const was = step;
      if (now.status === "matching" && (step === "prompt" || step === "wait")) {
        step = "match"; error = ""; open = true;
      } else if (now.status === "answered") {
        step = "done"; open = true; stopPolling(); onPaired?.();
      } else if (now.status === "declined") {
        step = "denied"; why = String(now.error || ""); open = true; stopPolling(); invite = null;
      } else if (now.status === "expired") {
        step = "expired"; open = true; stopPolling(); invite = null;
      }
      if (step !== was) { paint(true); repaint(); }
    } catch (caught) { stalled(said(caught)); /* the next tick asks again */ }
    finally { checking = false; }
  }

  async function copyMessage() {
    try {
      await navigator.clipboard.writeText(invite.message);
      copied = true; error = ""; step = "wait";
    } catch { error = "Could not copy. Select the message and copy it by hand."; }
    paint(true);
  }

  /** "Don't allow", or a wrong number: the request ends, and the agent gets nothing. */
  async function decline() {
    const id = invite?.inviteId;
    busy = "decline"; error = ""; paint(true);
    stopPolling();
    if (id) { try { await invoke("agent_decline", { inviteId: id }); } catch { /* it ends on the relay by itself */ } }
    invite = null; busy = ""; step = "denied"; paint(true);
  }

  async function cancel() {
    const id = invite?.inviteId;
    busy = "cancel"; paint(true);
    stopPolling();
    if (id) { try { await invoke("agent_cancel", { inviteId: id }); } catch { /* already gone */ } }
    close();
  }

  async function choose(n) {
    if (busy) return;
    busy = "check"; stopPolling(); paint(true);
    let answer;
    try {
      answer = await invoke("agent_check", { inviteId: invite.inviteId, number: n });
    } catch (caught) {
      busy = ""; error = said(caught); paint(true);
      return;
    }
    busy = "";
    if (answer?.ok && answer.match) {
      number = n; usePassword = false; error = ""; step = "confirm";
    } else if (answer?.ok) {
      // One wrong tap ends it, as Hive's does: the command line has already told the agent no.
      invite = null; step = "denied";
    } else {
      error = answer?.error || "PassBook could not check that number.";
    }
    paint(true);
  }

  async function allow() {
    const label = touch();
    const password = usePassword || !label;
    const typed = password ? container.querySelector("#ag-password")?.value || "" : "";
    if (password && !typed) { error = "Type your PassBook password to allow this."; paint(true); container.querySelector("#ag-password")?.focus(); return; }
    busy = "approve"; error = ""; paint(true);
    let answer;
    try {
      answer = password
        ? await invoke("agent_approve_password", { inviteId: invite.inviteId, number, password: typed })
        : await invoke("agent_approve", { inviteId: invite.inviteId, number });
    } catch (caught) {
      busy = ""; error = said(caught); paint(true);
      container.querySelector("#ag-password")?.select();
      return;
    }
    busy = "";
    if (answer?.ok) {
      paired = answer.agent || null; invite = null; step = "done"; onPaired?.();
    } else if (answer?.code === "wrong-number") {
      invite = null; step = "denied";
    } else {
      error = answer?.error || "That was not allowed.";
    }
    paint(true);
    if (step === "confirm") container.querySelector("#ag-password")?.select();
  }

  // ── drawing ────────────────────────────────────────────────────────────

  function refreshPick() {
    const list = container.querySelector("#ag-list"), summary = container.querySelector("#ag-summary");
    if (list) { list.innerHTML = pickListHtml(); wirePick(); }
    if (summary) summary.innerHTML = pickSummaryHtml();
    const go = container.querySelector("[data-ag-continue]");
    if (go) go.disabled = Boolean(busy) || !chosenKeys().length;
  }
  function wirePick() {
    container.querySelectorAll("[data-ag-pick]").forEach((box) => box.onchange = () => {
      const set = picked[box.dataset.agPick];
      box.checked ? set.add(box.value) : set.delete(box.value);
      refreshPick();
    });
  }

  function paint(force = false) {
    if (!open) return false;
    const id = `agent-${step}-${busy}-${error}-${keysMode}-${tab}-${Boolean(choices)}-${usePassword}-${copied}`;
    if (!force && container.dataset.addagent === id) return true;
    container.dataset.addagent = id;
    container.hidden = false;
    const typed = container.querySelector("#ag-password")?.value || "";
    container.innerHTML = { app: paintApp, go: paintGo, what: paintWhat, pick: paintPick, prompt: paintPrompt, wait: paintWait, match: paintMatch,
                            confirm: paintConfirm, unavailable: paintUnavailable, done: paintResult, denied: paintResult, expired: paintResult }[step]();
    drawn = step;
    const on = (selector, handler) => container.querySelectorAll(selector).forEach((el) => { el.onclick = handler; });
    on("[data-ag-close]", () => (invite ? void cancel() : close()));
    on("[data-ag-cancel]", () => void cancel());
    on("[data-ag-done]", close);
    on("[data-ag-again]", () => void start());
    on("[data-ag-keys]", (event) => { keysMode = event.currentTarget.dataset.agKeys; error = ""; paint(true);
                                      container.querySelector(`[data-ag-keys="${keysMode}"]`)?.focus(); });
    on("[data-ag-continue]", () => {
      if (step === "what" && keysMode === "pick") { step = "pick"; error = ""; paint(true); void loadChoices(); return; }
      void (app && !plugin ? goToApp() : makeInvite());
    });
    on("[data-ag-app]", (event) => { app = event.currentTarget.dataset.agApp; step = "what"; error = ""; paint(true); });
    on("[data-ag-place]", () => void openPlace());
    on("[data-ag-back]", (event) => { step = event.currentTarget.dataset.agBack; error = ""; paint(true); });
    on("[data-ag-tab]", (event) => { tab = event.currentTarget.dataset.agTab; paint(true); });
    on("[data-ag-copy]", () => void copyMessage());
    on("[data-ag-number]", (event) => choose(Number(event.currentTarget.dataset.agNumber)));
    on("[data-ag-decline]", () => void decline());
    on("[data-ag-allow]", () => void allow());
    on("[data-ag-password]", () => { usePassword = true; error = ""; paint(true); container.querySelector("#ag-password")?.focus(); });
    on("[data-ag-touch]", () => { usePassword = false; error = ""; paint(true); });
    const searchBox = container.querySelector("#ag-search");
    if (searchBox) {
      searchBox.oninput = () => { search = searchBox.value; refreshPick(); };
      searchBox.focus();
    }
    const password = container.querySelector("#ag-password");
    if (password) {
      password.value = typed;
      password.onkeydown = (event) => { if (event.key === "Enter") { event.preventDefault(); void allow(); } };
    }
    wirePick();
    return true;
  }

  // Escape puts a message that is already out away (it comes back from the button that opened it), and
  // leaves a choice not made yet. Not while the press is inside something else drawn above this sheet.
  document.addEventListener("keydown", (event) => {
    if (!open || busy || event.key !== "Escape" || event.defaultPrevented) return;
    if (!container.contains(event.target) && event.target !== document.body) return;
    event.preventDefault();
    if (invite && ["prompt", "wait", "match"].includes(step)) hide(); else if (!invite) close();
  });

  // ── the agents already paired, for the Apps page ────────────────────────

  let agents = null, listError = "", listLoading = false, listBusy = "", ending = "";

  async function loadList() {
    if (listLoading) return;
    listLoading = true;
    try {
      const answer = await invoke("agent_list");
      if (answer?.ok === false) throw new Error(answer.error || "PassBook could not list the agents.");
      agents = answer?.agents || []; listError = "";
    } catch (caught) { agents = agents || []; listError = said(caught); }
    finally { listLoading = false; repaint(); }
  }

  /** A time the CLI gave, as a date a person reads: "14 Dec 2026", or "today, 14:05". */
  function when(value) {
    const at = moment(value);
    if (!at) return "";
    const date = new Date(at);
    const today = new Date();
    if (date.toDateString() === today.toDateString()) {
      return `today, ${date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}`;
    }
    return date.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }
  function keysLabel(keys) {
    if (keys === "all" || (Array.isArray(keys) && keys.length === 1 && keys[0] === "all")) return "Any key on this Mac";
    if (Array.isArray(keys)) return keys.length <= 3 ? keys.join(", ") || "No keys" : `${plural(keys.length, "key")}: ${keys.slice(0, 3).join(", ")}…`;
    if (typeof keys === "number") return plural(keys, "key");
    return String(keys || "");
  }

  function listHtml() {
    if (agents === null) return `<p class="note">${listLoading ? "Reading the agents you paired…" : ""}</p>`;
    const rows = agents.map((row) => {
      const name = row.name || "An agent";
      const shares = (row.shares || []).map((held) => `${held.key} ${!held.live ? "(shared, now over)" : held.once ? "(shared for one request)"
        : held.until ? `(shared until ${when(held.until)})` : "(shared until you end it)"}`);
      const facts = [Array.isArray(row.keys) && !row.keys.length && shares.length ? "" : keysLabel(row.keys), ...shares, row.pairedAt ? `paired ${when(row.pairedAt)}` : "",
                     row.lastUsed ? `last used ${when(row.lastUsed)}` : "not used yet"].filter(Boolean);
      return `<div class="prow"><span class="grow"><b>${esc(name)}</b><span class="dsub">${esc(facts.join(" · "))}</span></span>
          <button class="act danger" data-agent-end="${esc(row.did)}" ${listBusy ? "disabled" : ""}>End access</button></div>
        ${ending === row.did ? `<div class="confirmstrip" role="group" aria-label="End access?"><span class="grow">End ${esc(name)}'s access? It can no longer use your keys.</span>
          <button class="act" data-agent-keep>Cancel</button>
          <button class="act destructive" data-agent-end-yes="${esc(row.did)}" ${listBusy ? "disabled" : ""}>${listBusy === row.did ? "Ending…" : "End access"}</button></div>` : ""}`;
    }).join("");
    return `<h3>Agents you paired</h3>
      ${listError ? `<p class="note err" role="alert">${esc(listError)}</p>` : ""}
      ${agents.length ? `<div class="plist aglist">${rows}</div>`
        : `<p class="note">None yet. An agent you give access appears here, with the last time it used a key.</p>`}`;
  }

  /** Wire the list's buttons inside `root`, and ask for the list the first time it is drawn. */
  function wireList(root) {
    if (agents === null && !listLoading) void loadList();
    root.querySelectorAll("[data-agent-end]").forEach((b) => b.onclick = () => {
      ending = b.dataset.agentEnd; repaint();
      root.querySelector("[data-agent-keep]")?.focus();
    });
    root.querySelectorAll("[data-agent-keep]").forEach((b) => b.onclick = () => { ending = ""; repaint(); });
    root.querySelectorAll("[data-agent-end-yes]").forEach((b) => b.onclick = async () => {
      const did = b.dataset.agentEndYes;
      listBusy = did; repaint();
      try {
        const answer = await invoke("agent_end", { did });
        if (answer?.ok === false) throw new Error(answer.error || "PassBook could not end that agent's access.");
        agents = (agents || []).filter((row) => row.did !== did); listError = "";
      } catch (caught) { listError = said(caught); }
      listBusy = ""; ending = ""; repaint();
      void loadList();
    });
  }

  return {
    start,
    loadConnect,
    paint,
    /** A message is still out: the buttons that open this sheet say so, and pressing one brings it back. */
    waiting: () => Boolean(invite && !open && ["prompt", "wait", "match"].includes(step)),
    resume: () => { if (invite) { open = true; paint(true); } else void start(); },
    /** Showing only that an agent was paired: nothing here is lost if a request opens over it. */
    settled: () => open && step === "done",
    listHtml,
    wireList,
    reloadList: () => void loadList(),
  };
};
