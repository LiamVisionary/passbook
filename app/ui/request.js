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
    const id = String(p.agent || "").trim().toLowerCase();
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
           wideRequest, allowProof, answerWords, settledAlong,
           NEEDS_PASSWORD: "Type your PassBook password to allow this." };
};
