// SPDX-License-Identifier: Apache-2.0
// PassBook in the notch: a waiting request comes out of the top of the screen, says which agent, from which app and
// why, and is answered there. notch.rs owns the window, the pointer and whether PassBook's notch may show at all
// (HivemindOS has one of its own that shows these same requests, and only one of the two is ever out).
//
// Liam, 2026-12-24: "I also want this same scout notch feature built into passbook if the user doesn't have the scout
// notch from the hivemindos". The card's order is the one that notch settled on the same day: who, from where, why,
// the keys, then how long beside the answers, on one row.
//
// It has no rule of its own. The words and what a request means are request.js, shared with the window; how an Allow
// is proved is decided by the app (answer.rs), which asks for Touch ID or checks the password whatever is drawn here.
// It reads names, never a value, and the few commands it may call are its own list (main.rs `notch_capability`).
(() => {
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const esc = (v) => String(v ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const said = (caught) => String(caught?.message ?? caught ?? "").replace(/^Error:\s*/, "");
  const pause = (ms) => new Promise((done) => setTimeout(done, ms));
  const still = matchMedia("(prefers-reduced-motion: reduce)");

  let facts = {};
  const words = window.createPassbookRequest({
    esc, settings: () => ({ choices: facts.choices, lateSeconds: facts.lateSeconds, wide: facts.wide }) });
  const { askerOf, claimedBy, splitReason, requestFace, signerLogo, sendOf, wideCount, wideRequest, allowProof,
          transactionHtml, spansOf, sendingOf, sendingWords, answerWords, settledAlong, NEEDS_PASSWORD } = words;

  const ICONS = {
    app: '<rect x="3.5" y="5" width="17" height="14" rx="2.4"/><path d="M3.5 9.4h17"/>',
    folder: '<path d="M3.5 7.4a1.6 1.6 0 0 1 1.6-1.6h3.6l2 2.4h7.7a1.6 1.6 0 0 1 1.6 1.6v8.4a1.6 1.6 0 0 1-1.6 1.6H5.1a1.6 1.6 0 0 1-1.6-1.6Z"/>',
    person: '<circle cx="12" cy="8.4" r="3.6"/><path d="M4.8 20c0-3.7 3.2-5.6 7.2-5.6s7.2 1.9 7.2 5.6"/>',
    key: '<circle cx="7.4" cy="12" r="4.1"/><path d="M11.5 12H20.8"/><path d="M17.4 12v3.4"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17"/><path d="M12 3.5c2.2 2.4 3.4 5.3 3.4 8.5S14.2 18.1 12 20.5c-2.2-2.4-3.4-5.3-3.4-8.5S9.8 5.9 12 3.5Z"/>',
    shield: '<path d="M12 3.3 19 5.9v5.5c0 4.2-2.8 7.6-7 9.3-4.2-1.7-7-5.1-7-9.3V5.9Z"/><path d="M9.2 12.1 11.3 14.2 15 10.5"/>',
    alert: '<path d="M12 4.6 21 20H3Z"/><path d="M12 10v4.4"/><circle cx="12" cy="17.4" r="1" fill="currentColor" stroke="none"/>',
    clock: '<circle cx="12" cy="12" r="8.4"/><path d="M12 7.6V12l3 1.8"/>',
    finger: '<path d="M7 18.5c.9-2 1.2-3.900 1.200-6.100a3.800 3.800 0 0 1 7.600 0c0 2.600-.3 4.900-1 7"/><path d="M12 12.300c0 3-.5 5.600-1.700 8"/><path d="M4.800 15.500c.3-1 .4-2 .4-3.100a6.800 6.800 0 0 1 11.600-4.800"/><path d="M18.700 10.500c.2 2.400 0 4.700-.5 6.900"/>',
    chevron: '<path d="M9.8 5.800 16 12l-6.200 6.200"/>',
    cross: '<path d="M6.500 6.500 17.500 17.500M17.500 6.500 6.500 17.500"/>',
    out: '<path d="M7 17 17 7"/><path d="M9 7h8v8"/>',
  };
  const icon = (name) => `<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;

  // The labels the service sends ("Just once", "Until I end it") are the window's. One row here has to hold five.
  const SHORT = { "": "Once", "15m": "15 min", "1h": "1 hour", "24h": "1 day", "7d": "1 week", "30d": "1 month", forever: "Always" };
  const KEYS_SHOWN = 3;
  const CARD_W = 540, WIDE_W = 690, HOME_W = 420, MAX_H = 480;

  const island = document.getElementById("island");
  let screen = { panelWidth: 720, notchWidth: 0, notchHeight: 0, menuBarHeight: 24 };
  let pending = [];
  /** The request on the card, and what has been done to it so far. */
  let card = null;
  /** Requests that have had their turn out here: each comes out by itself once, and a card put away stays away. */
  const shown = new Set();
  let done = null, home = false, hovering = false, busy = false, windowInFront = false, vault = null;
  let drawn = "", tipFor = null, homeTimer = 0;

  const requestOf = (id) => pending.find((p) => p.id === id);
  /** Its agent is still waiting for the answer. One that gave up can be answered late, but does not come out by itself. */
  const live = (p) => !p.stopped;

  function open(p, span = p.touch_id || "") {
    shown.add(p.id);
    card = { id: p.id, span, error: "", keys: false, details: false, ack: false, needsPassword: false };
    home = false; done = null;
    paint();
  }
  function putAway() { card = null; home = false; done = null; paint(); }

  function settle() {
    for (const id of [...shown]) if (!requestOf(id)) shown.delete(id);
    if (busy || done) return;
    // Answered in the window, declined elsewhere, or expired: it leaves.
    if (card && !requestOf(card.id)) card = null;
    const next = pending.find((p) => !shown.has(p.id) && live(p));
    // PassBook's own window is in front and shows the card itself: one card at a time.
    if (!card && next && !windowInFront) { open(next); return; }
    paint();
  }

  // ── what is drawn ─────────────────────────────────────────────────────────

  function view() {
    if (done) return "done";
    if (card && !windowInFront) return "card";
    if (home) return "home";
    return pending.length ? "pill" : "rest";
  }

  function remaining(p) {
    const asked = Date.parse(p.asked || "");
    if (!asked || !p.wait || p.stopped) return "";
    const left = Math.max(0, Math.round((asked + p.wait * 1000 - Date.now()) / 1000));
    return `<span class="left${left <= 15 ? " soon" : ""}" data-left>${left >= 100 ? `${Math.ceil(left / 60)} min` : `${left}s`}</span>`;
  }

  function ears(p) {
    const at = pending.indexOf(p), many = pending.length > 1;
    return `<div class="ears" style="height:${band()}px">
      <div class="ear"><img class="mark" src="/mark.png" alt=""><span>PassBook</span></div>
      <div class="ear">
        ${p && many ? `<button class="back" data-step="-1" aria-label="Previous request" ${at < 1 || busy ? "disabled" : ""}>${icon("chevron")}</button>
          <span>${at + 1} of ${pending.length}</span>
          <button data-step="1" aria-label="Next request" ${at >= pending.length - 1 || busy ? "disabled" : ""}>${icon("chevron")}</button>` : ""}
        ${p ? remaining(p) : ""}
        ${p ? `<button data-window aria-label="Open in PassBook">${icon("out")}</button>` : ""}
        <button data-away aria-label="${p ? "Answer later" : "Close"}" ${busy ? "disabled" : ""}>${icon("cross")}</button>
      </div></div>`;
  }

  function whoHtml(p) {
    const { name, borrowed } = claimedBy(p);
    const where = p.where || {};
    const app = where.app ? where.app + (where.profile && where.profile !== where.app ? ` (${where.profile})` : "") : "";
    const from = [["app", app], ["folder", where.folder], ["person", p.account]].filter(([, value]) => value);
    return `<div class="who">${requestFace({ ...p, asker: name || "A program" })}
      <div class="id"><div class="name"><span>${esc(name || "A program")}</span>
          ${p.signed_by ? `<span class="proof">${icon("shield")}${signerLogo(p) ? `<img src="${esc(signerLogo(p))}" alt="">` : ""}Signed by ${esc(p.signed_by)}</span>`
            : borrowed ? `<span class="proof none">${icon("alert")}Not verified</span>` : ""}</div>
        ${from.length ? `<div class="from">${from.map(([glyph, value]) => `<span>${icon(glyph)}${esc(value)}</span>`).join("")}</div>` : ""}
      </div></div>`;
  }

  function askedHtml(p) {
    if (p.kind === "transact") return transactionHtml(p, { icon, open: card.details, span: card.span });
    const { why, command } = splitReason(p.reason);
    const keys = p.keys || [];
    const verb = { add: "Add", modify: "Change", delete: "Remove", send: "Send" }[p.kind] || "Use";
    const names = card.keys ? keys : keys.slice(0, KEYS_SHOWN);
    const rest = keys.length - KEYS_SHOWN;
    const send = sendOf(p);
    const them = keys.length === 1 ? "this key" : "these keys";
    return `<p class="why${why ? "" : " quiet"}">${why ? esc(why.charAt(0).toUpperCase() + why.slice(1)) : "It gave no reason."}</p>
      <div class="line"><b>${verb}</b><div class="chips${card.keys ? " all" : ""}">
        ${names.map((key) => `<span class="chip">${icon("key")}${esc(key)}</span>`).join("") || "a key"}
        ${rest > 0 ? `<button class="more" data-keys aria-expanded="${card.keys}">${card.keys ? "Show fewer" : `+${rest} more`}</button>` : ""}
        ${command ? `<span class="runs">Runs <span class="mono">${esc(command)}</span></span>` : ""}</div></div>
      ${p.command ? `<div class="line"><b>In</b><span class="mono" style="overflow-wrap:anywhere">${esc(p.command)}</span></div>` : ""}
      ${send ? `<div class="line"><b>To</b><span class="site mono">${icon("globe")}${esc(send.site)}</span></div>
        ${send.risky ? `<p class="does"><b>This request ${esc(send.risky)}.</b> A yes is for this one only.</p>`
          : `<p class="does can">Allow lets ${them} go to ${send.endpoint ? "this endpoint" : "this site"} from now on. The agent never sees ${keys.length === 1 ? "it" : "them"}.</p>`}` : ""}`;
  }

  function warnings(p) {
    const { name, borrowed } = claimedBy(p);
    const send = sendOf(p);
    const keys = p.keys || [], many = wideCount(p);
    const out = [];
    const say = (html, bad) => out.push(`<div class="note${bad ? " bad" : ""}"${bad ? ' role="alert"' : ""}>${icon("alert")}<div>${html}</div></div>`);
    if (borrowed) say(`<b>It says it is ${esc(name)}, and PassBook could not check that.</b> <span class="can">Allow it only if you know what it is.</span>`);
    if (p.where?.remote) say(`<b>It came in over SSH</b>, from another computer. <span class="can">Allow it only if you started that session.</span>`);
    if (send?.strange.length) say(`<b>Nothing in ${esc(send.strange.join(", "))} names this site.</b> That is how a key gets stolen. <span class="can">Allow it only if you know why it would go there.</span>`, true);
    if (p.stopped) {
      const after = send ? (send.risky ? "Allowing it now sends nothing: its next try asks again." : "Allow lets its next try through.")
        : "Allow lets its next try through.";
      out.push(`<div class="note">${icon("clock")}<div><b>It has stopped waiting.</b> ${after}</div></div>`);
    }
    if (wideRequest(p)) say(`<b>${facts.storeSize > 10 && many >= facts.storeSize * 0.9 ? `It wants every key you have: all ${many}.` : `It wants ${many} keys at once.`}</b>
      That is not normal: an agent that knows what it needs names one to three.
      <label class="ack"><input type="checkbox" data-ack ${card.ack ? "checked" : ""}><span>I want it to have all ${keys.length} keys.</span></label>`, true);
    return out.join("");
  }

  function proofOf(p) {
    return allowProof({ touch: facts.touch, hasPassword: (facts.passwords || []).includes(p.workspace || "main") || card?.needsPassword });
  }

  function answersHtml(p) {
    const proof = proofOf(p);
    const choices = spansOf(p);
    if (!choices.some((c) => c.for === card.span)) card.span = "";
    return `${proof === "password" ? `<input class="pw" type="password" data-pw autocomplete="current-password" placeholder="Your PassBook password, to allow this" aria-label="Your PassBook password">` : ""}
      ${card.error ? `<div class="note bad" role="alert">${icon("alert")}<div>${esc(card.error)}</div></div>` : ""}
      <div class="go">
        ${choices.length ? `<div class="seg" role="group" aria-label="How long">${choices.map((c) =>
          `<button data-span="${esc(c.for)}" aria-pressed="${c.for === card.span}" aria-label="${esc(c.label)}" ${busy ? "disabled" : ""}>${esc(SHORT[c.for] || c.label)}</button>`).join("")}</div>` : ""}
        <div class="answers"><button class="act no" data-no ${busy ? "disabled" : ""}>Deny</button>
          <button class="act yes${busy ? " busy" : ""}" data-yes ${busy || (wideRequest(p) && !card.ack) ? "disabled" : ""}
            aria-label="${p.kind === "transact" ? "Sign and send" : "Allow"}${proof === "touch" ? ` with ${esc(facts.touchLabel || "Touch ID")}` : ""}">
            ${busy ? '<span class="spin" aria-hidden="true"></span>' : proof === "touch" ? icon("finger") : ""}${p.kind === "transact" ? "Sign and send" : "Allow"}</button></div>
      </div>`;
  }

  /** The strip beside the hardware notch: its height, or the menu bar's where there is none. */
  const band = () => Math.max(screen.notchHeight || screen.menuBarHeight || 24, 26);

  function html(kind, p) {
    if (kind === "card") return `${ears(p)}<div class="body" style="top:${band()}px">${whoHtml(p)}${askedHtml(p)}${warnings(p)}${answersHtml(p)}</div>`;
    if (kind === "done" && done.follow) return `${ears(null)}<div class="body" style="top:${band()}px"><div class="done" role="status">
        <span class="tick${done.over && done.state !== "confirmed" ? " no" : ""}${done.over ? "" : " going"}">${done.over
          ? `<svg viewBox="0 0 24 24" aria-hidden="true">${done.state === "confirmed" ? '<path d="M5 12.500l4.500 4.500L19 7.500"/>' : '<path d="M7 7l10 10M17 7L7 17"/>'}</svg>`
          : '<span class="spin" aria-hidden="true"></span>'}</span>
        <div><b>${esc(done.title)}</b><p class="what">${esc(done.headline)}</p><p>${esc(done.line)}</p></div></div></div>`;
    if (kind === "done") return `<div class="body" style="top:${band()}px"><div class="done" role="status">
        <span class="tick${done.approve ? "" : " no"}"><svg viewBox="0 0 24 24" aria-hidden="true">${done.approve ? '<path d="M5 12.5l4.500 4.500L19 7.500"/>' : '<path d="M7 7l10 10M17 7L7 17"/>'}</svg></span>
        <div><b>${esc(done.title)}</b><p>${esc(done.line)}</p></div></div></div>`;
    if (kind === "home") return `${ears(null)}<div class="body" style="top:${band()}px"><div class="home"><img src="/mark.png" alt="">
        <div class="grow"><b>Nothing is waiting</b><span>${esc(homeLine())}</span></div>
        <button class="act" data-window>Open PassBook</button></div></div>`;
    if (kind === "pill") return `<div class="ears" style="height:${band()}px"><div class="ear"><img class="mark" src="/mark.png" alt="">${
        screen.notchWidth ? "" : `<span>${pending.length === 1 ? "1 request" : `${pending.length} requests`}</span>`}</div>
        <div class="ear"><span class="count" role="status" aria-label="${pending.length} waiting">${pending.length}</span></div></div>`;
    return "";
  }

  function homeLine() {
    if (!vault) return "Requests from your agents come out here.";
    const keys = `${vault.keys} ${vault.keys === 1 ? "key" : "keys"}`;
    return vault.unlocked === null ? keys : `Vault ${vault.unlocked ? "open" : "locked"} · ${keys}`;
  }

  function widen(body, width) {
    body.style.width = `${width}px`; body.style.marginLeft = `${-width / 2}px`;
    return width;
  }
  /** The least the card gives up to fit the panel: room first, then the longer explanation, then a wider card. Never a
   *  warning, the website or the buttons. Answers with the width it took. */
  function fit(body) {
    for (const [each, width] of [["", CARD_W], ["fit1", CARD_W], ["fit1 fit2", CARD_W], ["fit1 fit2", WIDE_W]]) {
      body.className = `body ${each}`;
      widen(body, width);
      if (band() + body.offsetHeight <= MAX_H) return width;
    }
    return WIDE_W;
  }

  function size(kind) {
    const rest = { w: screen.notchWidth || 180, h: screen.notchHeight || 4 };
    if (kind === "rest") return rest;
    if (kind === "pill") return { w: screen.notchWidth ? screen.notchWidth + 76 : 170, h: band() };
    const body = island.querySelector(".body");
    // The width is set before the height is read: a card's height is its height at that width.
    const w = kind === "card" ? fit(body) : widen(body, kind === "home" ? HOME_W : 460);
    return { w, h: Math.min(MAX_H, band() + body.offsetHeight) };
  }

  function paint() {
    const kind = view(), p = card && requestOf(card.id);
    const key = JSON.stringify([kind, kind === "card" ? [card, p, pending.length, pending.indexOf(p), busy, facts] : kind === "done" ? done
      : kind === "pill" ? pending.length : kind === "home" ? vault : 0, screen]);
    if (key === drawn) return;
    const typed = island.querySelector("[data-pw]"), kept = typed?.value || "", inside = typed && document.activeElement === typed;
    const entering = island.dataset.view !== kind || island.dataset.of !== (card?.id || "");
    drawn = key;
    hideTip();
    island.classList.toggle("bare", !screen.notchHeight);
    island.innerHTML = `<div class="clip">${html(kind, p)}</div>`;
    island.dataset.view = kind; island.dataset.of = card?.id || "";
    const to = size(kind), body = island.querySelector(".body");
    if (body && entering) body.classList.add("in");
    island.style.width = `${to.w}px`; island.style.height = `${to.h}px`;
    const field = island.querySelector("[data-pw]");
    if (field) {
      if (kept && !entering) field.value = kept;
      if (inside || (kind === "card" && card.needsPassword && !kept)) field.focus();
    }
    report(kind, to);
  }

  /** Where the pointer belongs to the island, and what it shows, for notch.rs. */
  function report(kind, { w, h }) {
    const rect = { x: (screen.panelWidth - w) / 2, y: 0, w: kind === "rest" && !screen.notchHeight ? 0 : w, h };
    void invoke("notch_shape", { rect, showing: kind === "card" || kind === "done", busy: busy || Boolean(done) }).catch(() => {});
  }

  // ── what is pressed ───────────────────────────────────────────────────────

  async function answer(approve) {
    const p = requestOf(card?.id);
    if (!p || busy || (approve && wideRequest(p) && !card.ack)) return;
    const box = island.querySelector("[data-pw]");
    const password = approve ? box?.value || "" : "";
    if (approve && proofOf(p) === "password" && !password) { card.error = NEEDS_PASSWORD; paint(); island.querySelector("[data-pw]")?.focus(); return; }
    if (box) box.value = "";
    const span = approve ? card.span : "", before = pending;
    busy = true; card.error = ""; paint();
    try {
      const next = await invoke("resolve", { id: p.id, approve, remember: span, password: password || null });
      const words = answerWords(p, approve, span);
      done = { approve, title: words.title, line: words.line + settledAlong(p, span, before, next) };
      pending = next?.broker?.pending || pending.filter((each) => each.id !== p.id);
      card = null; busy = false;
      if (approve && p.kind === "transact") Object.assign(done, { follow: p.id, headline: p.tx?.headline || "" });
      paint();
      // A transaction is followed to its end; every other answer is said back for a moment.
      if (done.follow) await followed(p.id); else await pause(still.matches ? 1500 : 1300);
      done = null;
      // Nothing else to answer: the app its owner was in is in front again.
      if (!pending.some((each) => !shown.has(each.id) && live(each))) void invoke("notch_step_back").catch(() => {});
    } catch (caught) {
      busy = false;
      if (card) { card.error = said(caught); if (card.error.startsWith(NEEDS_PASSWORD)) card.needsPassword = true; }
    }
    settle();
  }

  /** Said here until the network has answered, or it is put away: the sending goes on without it. */
  async function followed(id) {
    const until = Date.now() + 100_000;
    while (done?.follow === id && Date.now() < until) {
      const item = sendingOf((await invoke("request_queue").catch(() => null))?.sending, id);
      if (done?.follow !== id) return;
      if (item) { Object.assign(done, sendingWords(item)); paint(); }
      if (item?.over) {
        for (let left = 50; left && done?.follow === id; left--) await pause(100);
        return;
      }
      await pause(700);
    }
  }

  function openWindow() {
    const id = card?.id || "", span = card?.span || "";
    putAway();
    void invoke("notch_open_window", { id, span }).catch(() => {});
  }

  island.addEventListener("click", (event) => {
    const at = (name) => event.target.closest(`[data-${name}]`);
    if (view() === "pill") { const p = pending.find(live) || pending[0]; if (p) open(p); return; }
    if (at("away")) return putAway();
    if (at("txmore")) { card.details = !card.details; return paint(); }
    if (at("window")) return openWindow();
    if (!card || busy) return;
    if (at("step")) { const next = pending[pending.indexOf(requestOf(card.id)) + Number(at("step").dataset.step)]; if (next) open(next); return; }
    if (at("keys")) { card.keys = !card.keys; return paint(); }
    if (at("span")) { card.span = at("span").dataset.span; return paint(); }
    if (at("yes")) return void answer(true);
    if (at("no")) return void answer(false);
  });
  island.addEventListener("change", (event) => { if (card && event.target.matches("[data-ack]")) { card.ack = event.target.checked; paint(); } });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !busy) putAway();
    // Enter answers only from the password box, where it is the end of typing it.
    if (event.key === "Enter" && event.target.matches?.("[data-pw]")) void answer(true);
    if (event.key.startsWith("Arrow") && event.target.matches?.("[data-span]")) {
      const spans = [...island.querySelectorAll("[data-span]")];
      const next = spans[spans.indexOf(event.target) + (event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0)];
      if (next) { card.span = next.dataset.span; paint(); island.querySelector(`[data-span="${CSS.escape(card.span)}"]`)?.focus(); }
    }
  });

  // An icon alone says its name on hover.
  function hideTip() { document.querySelector(".tip")?.remove(); tipFor = null; }
  island.addEventListener("mouseover", (event) => {
    const el = event.target.closest(".ear button");
    if (el === tipFor) return;
    hideTip();
    if (!el || el.disabled) return;
    tipFor = el;
    const tip = document.createElement("div");
    tip.className = "tip"; tip.textContent = el.getAttribute("aria-label");
    island.append(tip);
    const of = island.getBoundingClientRect(), to = el.getBoundingClientRect();
    tip.style.top = `${to.bottom - of.top + 3}px`;
    tip.style.left = `${Math.min(of.width - tip.offsetWidth - 8, Math.max(8, to.left - of.left + to.width / 2 - tip.offsetWidth / 2))}px`;
  });
  island.addEventListener("mouseleave", hideTip);

  // ── what the app says ─────────────────────────────────────────────────────

  async function hover(on) {
    hovering = on;
    clearTimeout(homeTimer);
    if (on && view() === "rest" && screen.notchHeight) {
      homeTimer = setTimeout(async () => {
        vault = await invoke("notch_home").catch(() => vault);
        if (hovering && view() === "rest") { home = true; paint(); }
      }, 220);
    } else if (!on && home) {
      homeTimer = setTimeout(() => { if (!hovering) { home = false; paint(); } }, 350);
    }
  }

  async function readFacts() { try { facts = await invoke("notch_facts"); drawn = ""; paint(); } catch { /* kept as they were */ } }

  let reading = false;
  function took(list) {
    if (!Array.isArray(list)) return;
    const news = list.some((p) => !requestOf(p.id));
    pending = list;
    // The rules, the password and Touch ID can change between two requests (a lid closed): read again for each new one.
    if (news) void readFacts();
    settle();
  }
  async function readQueue() {
    if (reading || busy || done) return;
    reading = true;
    try { took((await invoke("request_queue")).pending); } catch { /* the service is down: nothing to show, nothing to say */ }
    finally { reading = false; }
  }

  async function start() {
    screen = { ...screen, ...(await invoke("notch_geometry").catch(() => ({}))) };
    paint();
    await Promise.all([
      listen("passbook://notch-hover", ({ payload }) => void hover(Boolean(payload))),
      listen("passbook://notch-geometry", ({ payload }) => { screen = { ...screen, ...payload }; paint(); }),
      listen("passbook://notch-window", ({ payload }) => { windowInFront = Boolean(payload); settle(); }),
      // The window reads the queue every two seconds, and what it read comes here too: one reader, not two.
      listen("passbook://queue", ({ payload }) => { if (!busy && !done) took(payload?.pending); }),
      listen("passbook://answered", () => void readQueue()),
    ]);
    await readFacts();
    await readQueue();
    setInterval(() => { const p = card && requestOf(card.id), left = island.querySelector("[data-left]"); if (p && left) left.outerHTML = remaining(p); }, 1000);
  }
  void start();
})();
