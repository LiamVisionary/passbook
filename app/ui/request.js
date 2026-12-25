// SPDX-License-Identifier: Apache-2.0
// What a waiting request says, in one place, for the two pages that draw one: the window (index.html) and the
// notch (notch.js). Who is asking and how sure PassBook is of it, why, what a yes does, how it is proved, and what
// is said once it is answered. Each page draws these its own way; neither has its own wording or its own rule.
//
// `settings()` answers with what `passbook state` says now: `choices` (access.grant_choices), `lateSeconds`
// (access.late_seconds) and `wide` (access.wide_request).
window.createPassbookRequest = function ({ esc, settings }) {
  const NAMES = { "claude-code": "Claude Code", codex: "Codex", cursor: "Cursor", "gemini-cli": "Gemini CLI", hermes: "Hermes" };
  /** A paired agent is kept under a name that ends in its id (passbook_access `paired_agent`). People read the name. */
  function appName(name) {
    const paired = /^paired (.+) id-[a-z2-7]{16}( unverified)?$/.exec(String(name || ""));
    return paired ? `${paired[1]} (${paired[2] ? "not verified" : "paired agent"})` : String(name || "");
  }

  function askerOf(item) {
    return item.asker || NAMES[item.agent] || appName(item.agent) || item.app || "";
  }
  /** The agent's name with the broker's own mark taken off it, and whether that mark was there: a program that
   *  names a signed agent and is not running inside it (access.unvouched). */
  function claimedBy(item) {
    const said = askerOf(item);
    const borrowed = String(item.asker || "").match(/^(.*) \(not verified\)$/);
    return { name: borrowed ? borrowed[1] : said, borrowed: Boolean(borrowed) };
  }

  function plainReason(text) {
    return String(text || "").replace(/\s*\[[a-z]+ caller\]\s*$/, "").replace(/^approved:\s*/, "");
  }
  /** The agent's reason and the command PassBook added to it: `passbook run` says
   *  "deploy the site (run wrangler)", and with no reason of its own "run node (run node)". */
  function splitReason(text) {
    const plain = plainReason(text);
    const found = plain.match(/^(.*?)\s*\(run ([^()]+)\)$/);
    if (!found) return { why: plain, command: "" };
    const why = found[1].trim();
    return { why: why === `run ${found[2]}` ? "" : why, command: found[2].trim() };
  }

  function whenWords(stamp) {
    const at = Date.parse(stamp || "");
    if (!at) return "";
    const ago = Math.max(0, Math.round((Date.now() - at) / 1000));
    const clock = new Date(at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    return ago < 45 ? `${clock} · just now` : ago < 3600 ? `${clock} · ${Math.round(ago / 60)} min ago` : clock;
  }

  const AGENT_TINT = { "claude-code": ["#d97757", "#b4532e"], codex: ["#3a3f47", "#16181c"], cursor: ["#3a3f47", "#101114"],
                       "gemini-cli": ["#4b8bf5", "#7b5cf0"], hermes: ["#7c5cff", "#4b2fd1"] };
  /** The face beside a request, by HivemindOS chat's rule (shared core chat-marks.ts and chat-faces.ts):
   *  the agent's own picture (a HivePunk, any NFT agent, an upload) zoomed to its face; else the logo
   *  of the coding app it runs in; else its initial. Liam, 2026-11-30: "use logos and agent PFPs if
   *  they're available. The same logic that we have in hivemind.os.app/chat for our agents". */
  const APP_MARKS = new Set(["claude-code", "codex", "hermes", "openclaw", "aeon"]);
  const APP_ALIASES = { claude: "claude-code", claudecode: "claude-code", claude_code: "claude-code",
                        "openai-codex": "codex", "codex-cli": "codex", "open-claw": "openclaw" };
  const ALREADY_A_FACE = new Set(["face", "logo", "person", "computer", "scout"]);
  function requestFace(p) {
    const name = askerOf(p) || "A program";
    if (/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(p.picture || "")) {
      // HivePunkz art is chest-up with the head ~42% down; anything else is framed as a figure standing in
      // the square (head about a third down). A picture that is already a face is not zoomed.
      const kind = String(p.agent_kind || "");
      const crop = ALREADY_A_FACE.has(kind) ? null : kind === "hivepunkz" ? [1.9, 0.5, 0.42] : [2.2, 0.5, 0.33];
      const zoom = crop ? `transform:scale(${crop[0]});transform-origin:${crop[1] * 100}% ${crop[2] * 100}%` : "";
      return `<span class="rq-av pic" aria-hidden="true"><img src="${p.picture}" alt="" style="${zoom}"></span>`;
    }
    // A paired agent goes by the name its owner accepted when pairing it; one PassBook could not vouch for gets no logo.
    const paired = /^paired (.+) id-[a-z2-7]{16}$/.exec(String(p.agent || ""));
    const id = String(paired ? paired[1] : p.agent || "").trim().toLowerCase();
    const app = APP_ALIASES[id] || id;
    if (APP_MARKS.has(app)) return `<span class="rq-av logo" aria-hidden="true"><img src="/marks/${app}.png" alt=""></span>`;
    // `hasOwn`, because the name is the agent's own word: one calling itself "constructor" found a function
    // here, which is not a pair of colours, and no request card drew at all.
    const [a, b] = Object.hasOwn(AGENT_TINT, p.agent) ? AGENT_TINT[p.agent] : ["#8a8f98", "#5b6068"];
    return `<span class="rq-av" style="--rq-a:${a};--rq-b:${b}" aria-hidden="true">${esc(name.trim().charAt(0).toUpperCase() || "?")}</span>`;
  }
  /** The logo of whoever signed the agent, when the broker sent one a page may draw. */
  function signerLogo(p) {
    return /^data:image\/(png|jpeg|gif|webp|x-icon|vnd\.microsoft\.icon|svg\+xml);base64,/.test(p.signed_logo || "")
      ? p.signed_logo : "";
  }

  /** The website a yes would let the keys go to: a `send`, or a `passbook use` card carrying its host question
   *  (`sends`), so its one yes answers both. Null when no website is asked about. `risky`
   *  (passbook_grant.risky_endpoint): asked every time, and a yes is for this one request. `keeps`: what a yes adds
   *  to the key's page, the site or, for a key allowed one endpoint at a time, this endpoint. `strange`: the keys
   *  with nothing in their names that names the site, which is what a key being stolen looks like. */
  function sendOf(card) {
    const p = card.kind === "send" ? card : card.sends ? { ...card, ...card.sends, kind: "send" } : null;
    if (!p) return null;
    const host = p.host || "a website";
    return { ...p, host, endpoint: Boolean(p.keeps && p.keeps !== p.host),
             site: p.risky ? `${p.method || ""} ${host}${p.path || "/"}`.trim() : p.keeps || host,
             strange: Object.entries(p.matches || {}).filter(([, word]) => !word).map(([key]) => key) };
  }

  const BASE_MARK = '<svg class="tx-mark" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="12" fill="#fff"/><rect x="6.500" y="6.500" width="11" height="11" rx="2.750" fill="#00f"/></svg>';
  const ETH_MARK = '<svg class="tx-mark" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="12" fill="#fff"/><path fill="#627EEA" d="M12 3.500 6.900 12.100 12 15.100l5.100-3Z"/><path fill="#454A75" d="M12 3.500v11.600l5.100-3Z" opacity=".55"/><path fill="#627EEA" d="M12 16.100 6.900 13.100 12 20.500l5.100-7.400Z"/></svg>';
  const shortAddress = (address) => `${String(address).slice(0, 6)}…${String(address).slice(-4)}`;

  /** A transaction to sign (passbook_tx.card), the same markup in the window and the notch: what the network says it
   *  does first, what is lost or given away before anything gained, then where, then the agent's own words, marked
   *  as its words. `open`: the full addresses and the call. `span`: the limit picked. `icon`: the page's own. */
  function transactionHtml(p, { icon, open, span }) {
    const tx = p.tx || {};
    const who = askerOf(p) || "The program";
    const at = (address) => `<span class="mono">${esc(open ? address : shortAddress(address))}</span>`;
    const place = `${tx.toName ? esc(tx.toName) : tx.contract ? "" : "A wallet"} on ${esc(tx.network)}`.trim();
    // In full, what the lines above shorten: two addresses that look alike shortened are cheap to make.
    const listed = new Set((tx.args || []).map((arg) => String(arg).toLowerCase()));
    const named = (tx.named || []).filter((address) => !listed.has(address.toLowerCase()));
    const rows = [
      ["From", `<span class="tx-key">${icon("key")}<span class="mono">${esc((p.keys || [])[0] || "a key")}</span></span> ${at(tx.wallet)}`],
      [tx.contract ? "Contract" : "To", `${BASE_MARK}<span>${place}</span>${at(tx.to)}`],
      ...(tx.value ? [["Sends", `${ETH_MARK}${esc(tx.value)}`]] : []),
      ["Fee", `${ETH_MARK}${esc(tx.fee)}`],
      ...(open && tx.call ? [["Call", `<span class="mono">${esc(tx.call)}</span>`]] : []),
      ...(open ? (tx.args || []).map((arg, index) => [`Value ${index + 1}`, `<span class="mono">${esc(arg)}</span>`]) : []),
      ...(open ? named.map((address, index) => [index ? "" : "In full", `<span class="mono">${esc(address)}</span>`]) : []),
    ];
    const notes = [...(tx.warn || []).map((said) => ["bad", said]), ...(tx.over ? [["", tx.over]] : [])];
    const limit = (p.choices || []).find((choice) => choice.for && choice.for === span);
    return `<div class="tx${open ? " open" : ""}">
      <p class="tx-head ${esc(tx.tone)}">${esc(tx.headline)}</p>
      ${(tx.lines || []).length ? `<ul class="tx-lines">${tx.lines.map((line) => `<li class="${esc(line.kind)}">${esc(line.text)}</li>`).join("")}</ul>` : ""}
      ${notes.map(([kind, said]) => `<div class="tx-note ${kind}"${kind ? ' role="alert"' : ""}>${icon(kind ? "alert" : "clock")}<div>${esc(said)}</div></div>`).join("")}
      <dl class="tx-rows">${rows.map(([label, value]) => `<dt>${label}</dt><dd>${value}</dd>`).join("")}</dl>
      <button class="tx-more" data-txmore="${esc(p.id)}" aria-expanded="${Boolean(open)}">${open ? "Hide the details" : "Show the details"}</button>
      ${open ? `<p class="tx-tried">This is what ${esc(tx.network)} says it does when it is tried. A contract can still act differently once it is sent.</p>` : ""}
      <p class="tx-said">${esc(who)} says: “${esc(plainReason(tx.said || p.reason))}”</p>
      ${(p.choices || []).length > 1 ? `<p class="tx-cover">${limit
        ? `${esc(who)} can make this call on this contract again without asking, with other values too, up to <b>${esc(limit.label)}</b> with the fee, for 30 days.`
        : "For this one transaction. The next one asks again."}</p>` : ""}</div>`;
  }

  /** An allowed transaction, followed until the network has it (passbook_broker `_sending`). */
  const sendingOf = (list, id) => (list || []).find((each) => each.id === id);
  const sendingWords = (item) => ({ title: item.title, line: item.line, state: item.state, over: Boolean(item.over) });

  /** What an agent may sign without asking (passbook_tx.allowances): the line under who it is. */
  function allowanceWords(row) {
    const where = row.contractName ? `${row.contractName} (${shortAddress(row.contract)})` : shortAddress(row.contract);
    return { call: `${row.call} on ${where}, ${row.networkLabel}`,
             used: `${row.usedWords} of $${row.limit} used in the last 24 hours`,
             left: `${row.daysLeft} ${row.daysLeft === 1 ? "day" : "days"} left` };
  }
  /** One allowance with its meter and the button that ends it. `onKey`: on the key's own page, which names it. */
  function allowanceHtml(row, { busy, onKey }) {
    const words = allowanceWords(row);
    return `<div class="row allow">${requestFace({ agent: row.agent, asker: row.asker })}<div class="grow">
        <div><strong>${esc(row.asker)}</strong> up to $${row.limit} a day</div>
        <div class="sub">${onKey ? "" : `<span class="mono">${esc(row.key)}</span> · `}${esc(words.call)}</div>
        <div class="meter" role="meter" aria-label="${esc(words.used)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(row.part * 100)}"><i style="width:${Math.max(row.part ? 2 : 0, row.part * 100)}%"></i></div>
        <div class="sub">${esc(words.used)} · ${esc(words.left)}</div></div>
      <button class="act" data-lock="${esc(row.id)}" ${busy ? "disabled" : ""}>End</button></div>`;
  }

  /** The spans a request can be allowed for: a read's, or the daily limits a transaction offers. */
  function spansOf(p) {
    if (p.kind === "transact") return (p.choices || []).length > 1 ? p.choices : [];
    if (p.kind && p.kind !== "read") return [];
    return p.choices?.length ? p.choices : settings().choices || [];
  }

  /** A request for many keys at once: past `access.wide_request` (passbook_access.WIDE_REQUEST, 10). */
  const wideCount = (p) => new Set(p.keys || []).size;
  const wideRequest = (p) => wideCount(p) > (Number(settings().wide) || 10);

  /** How an Allow is proved here: "touch", "password", or "" when neither exists. Drawn from this, decided by
   *  answer.rs `proof`, which asks whatever the page drew. */
  const allowProof = ({ touch, hasPassword }) => (touch ? "touch" : hasPassword ? "password" : "");

  function answerWords(p, approve, span) {
    const who = askerOf(p) || "The program";
    const keys = (p.keys || []);
    const what = keys.length === 1 ? keys[0] : `these ${keys.length} keys`;
    if (p.kind === "transact") {
      return approve ? { title: "Checking it once more", line: "Then PassBook signs it and sends it." }
        : { title: "Not allowed", line: `${who} was told no. Nothing was signed or sent.` };
    }
    if (!approve) return { title: "Not allowed", line: `${who} was told no. It can ask again if it needs ${keys.length === 1 ? "it" : "them"}.` };
    const label = (p.choices || settings().choices || []).find((c) => c.for === span)?.label || "";
    if (p.kind === "send" && p.risky) {
      // Once, never kept: passbook_broker._send_allowed saves nothing for a risky request.
      return { title: "Allowed once", line: p.stopped ? `${who} had stopped waiting, so nothing was sent. Its next try asks again.`
                 : `${who} can make this one request. The next one asks again.` };
    }
    if (p.kind === "send") {
      // Kept, not once: passbook_broker._send_allowed binds the site to the key, late answers included.
      const sent = keys.length === 1 ? keys[0] : `These ${keys.length} keys`;
      return { title: "Allowed", line: `${sent} can go to ${p.keeps || p.host || "this site"} from now on.`
                 + (p.stopped ? ` ${who}'s next try goes through.` : "") };
    }
    if (p.stopped && !span) {
      return { title: "Allowed", line: `${who}'s next try can use ${what}, once, within ${Math.round((settings().lateSeconds || 1800) / 60)} minutes.` };
    }
    return { title: "Allowed",
             line: !span ? `${who} can use ${what} this once.`
               : span === "forever" ? `${who} can use ${what} until you end it in Permissions.`
               : `${who} can use ${what} for ${label.toLowerCase()} without asking again.` };
  }
  /** Other requests a standing answer settled (passbook_broker._settle_covered): what was on the list
   *  before the answer, for keys this answer covers, and is gone after it. Said on the answered card. */
  function settledAlong(p, span, before, next) {
    if (!span) return "";
    const after = new Set((next?.broker?.pending || []).map((each) => each.id));
    const covered = new Set(p.keys || []);
    const gone = (before || []).filter((each) => each.id !== p.id && !after.has(each.id)
      && (!each.kind || each.kind === "read") && (each.keys || []).every((k) => covered.has(k)));
    return gone.length ? ` ${gone.length === 1 ? "1 other request" : `${gone.length} other requests`} for `
      + `${covered.size === 1 ? "this key" : "these keys"} ${gone.length === 1 ? "was" : "were"} settled too.` : "";
  }

  return { appName, askerOf, claimedBy, plainReason, splitReason, whenWords, requestFace, signerLogo, sendOf, wideCount,
           transactionHtml, spansOf, sendingOf, sendingWords, allowanceHtml, wideRequest, allowProof, answerWords, settledAlong,
           NEEDS_PASSWORD: "Type your PassBook password to allow this." };
};
