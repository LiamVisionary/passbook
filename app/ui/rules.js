// SPDX-License-Identifier: Apache-2.0
// "Confirm it is you": a change to the rules PassBook enforces, waiting for its owner.
//
// While the vault is open the rules in force are a copy PassBook's service sealed under the vault's key, and what
// a command writes to the policy file is a proposal (passbook_rules.py). Putting one in force takes the vault's
// password, because that is what a program running as you does not have. So a change made in this window, by an
// agent, or by a hand edit all arrive here the same way: what would change, and one decision.
//
// Approve brings up Touch ID where the Mac has it, as every other approval in this window does (Liam, 2026-12-05:
// this was the one screen without it). The broker takes Touch ID only from a command the signed app itself started
// (passbook_broker `_owner_proof`). A passkey is offered where the page can run one (`passkeysPossible`), and the
// password is always one press away. Whatever proves it goes only to the native command. After one, this window
// holds a ticket for fifteen minutes and its own next changes are put in force without asking again (main.rs,
// settle_rules); a change somebody else made is still shown here, and then takes one press.
//
// `owner` is what index.html knows about this Mac: `touchId()` names the sensor ("" for none), `passkey()` says
// whether a passkey ceremony can run here, `passkeyProof()` runs one, and `passkeyReason` words its failure.
window.createPassbookRules = function ({ invoke, container, esc, repaint, waiting, refreshed, owner = {} }) {
  let busy = false, error = "", later = "", ticket = false, asked = "", typing = false;

  const pending = () => {
    const rules = waiting();
    return rules && rules.sealed && rules.pending ? rules : null;
  };

  function paint() {
    const rules = pending();
    if (!rules || later === rules.digest) {
      if (container.dataset.rulesDigest) { delete container.dataset.rulesDigest; container.hidden = true; }
      return false;
    }
    // Whether this window still holds a ticket decides whether a password is asked for. Asked once per change.
    if (asked !== rules.digest) {
      asked = rules.digest;
      invoke("rules_ticket").then((held) => { if (ticket !== Boolean(held)) { ticket = Boolean(held); draw(rules, true); } })
        .catch(() => undefined);
    }
    draw(rules, false);
    return true;
  }

  function draw(rules, force) {
    const touch = ticket ? "" : (owner.touchId?.() || "");
    const passkey = !ticket && Boolean(owner.passkey?.());
    // The password box: always where there is no Touch ID, and on request where there is.
    const askPassword = !ticket && (!touch || typing);
    const painted = `${rules.digest}:${ticket}:${busy}:${error}:${touch}:${passkey}:${askPassword}`;
    if (!force && container.dataset.rulesDigest === painted) return;
    const typed = container.querySelector("#rules-password")?.value || "";
    container.dataset.rulesDigest = painted;
    container.hidden = false;
    const lines = (rules.changes || []).map((line) => `<li class="mono">${esc(line)}</li>`).join("");
    container.innerHTML = `<div class="awrap"><div class="acard"><div class="ahead">
        <h1>Approve this change?</h1>
        <p class="aorigin">Something changed your PassBook rules. Nothing below happens until you approve it.</p></div>
      <form class="akeys" id="rules-form">
        <div class="akey"><span class="aplain">What would change</span>
          <ul class="ruleslist">${lines || "<li>The saved rules differ from the ones PassBook is using.</li>"}</ul></div>
        <p class="aorigin">If you did not make this change, or ask an agent to, discard it.</p>
        ${askPassword ? `<div class="akey"><label class="aplain" for="rules-password">PassBook password</label>
          <input id="rules-password" type="password" autocomplete="current-password" maxlength="4096" ${busy ? "disabled" : ""}></div>` : ""}
        ${error ? `<p class="aerr" role="alert">${esc(error)}</p>` : ""}
        <div class="arow"><button class="aghost" type="button" data-rules-discard ${busy ? "disabled" : ""}>Discard</button>
          <button class="aprimary" type="submit" ${busy ? "disabled" : ""}>${busy ? "Approving…"
            : touch && !typing ? `Approve with ${esc(touch)}` : "Approve"}</button></div>
        ${passkey ? `<button class="aalt" type="button" data-rules-passkey ${busy ? "disabled" : ""}>Approve with a passkey</button>` : ""}
      </form><div class="aalts">
        ${touch ? `<button class="alink" data-rules-typing ${busy ? "disabled" : ""}>${typing ? `Use ${esc(touch)} instead`
          : "Use your password instead"}</button>` : ""}
        <button class="alink" data-rules-later ${busy ? "disabled" : ""}>Decide later</button></div></div></div>`;
    const box = container.querySelector("#rules-password");
    if (box) { box.value = typed; if (!busy) box.focus(); }
    container.querySelector("[data-rules-later]").onclick = () => { later = rules.digest; error = ""; paint(); repaint(); };
    container.querySelector("[data-rules-discard]").onclick = () => decide("rules_discard", {});
    const switcher = container.querySelector("[data-rules-typing]");
    if (switcher) switcher.onclick = () => { typing = !typing; error = ""; draw(rules, true); };
    const withPasskey = container.querySelector("[data-rules-passkey]");
    if (withPasskey) withPasskey.onclick = () => void approveWithPasskey(rules);
    container.querySelector("#rules-form").onsubmit = (event) => {
      event.preventDefault();
      if (!askPassword && !ticket && touch) { void decide("rules_confirm_touch_id", { expect: rules.digest }); return; }
      const password = box ? box.value : "";
      if (box) box.value = "";
      if (!ticket && !password) { error = "Type your PassBook password to approve it."; draw(rules, true); return; }
      void decide("rules_confirm", { password, expect: rules.digest });
    };
  }

  /** The passkey ceremony runs here, in the page; only its PRF output goes on, to the native command. */
  async function approveWithPasskey(rules) {
    if (busy) return;
    const started = Date.now();
    let proof;
    busy = true; error = ""; draw(rules, true);
    try {
      proof = await owner.passkeyProof();
    } catch (caught) {
      busy = false; error = owner.passkeyReason ? owner.passkeyReason(caught, started, "Approving with a passkey")
        : String(caught?.message || caught);
      draw(rules, true);
      return;
    }
    busy = false;
    await decide("rules_confirm_passkey", { ...proof, expect: rules.digest });
  }

  async function decide(command, args) {
    if (busy) return;
    busy = true; error = ""; paint();
    try {
      const next = await invoke(command, args);
      // Any proof that put the change in force earned this window a ticket (main.rs keeps it).
      ticket = command === "rules_discard" ? ticket : true;
      later = ""; typing = false;
      refreshed(next);
    } catch (caught) {
      error = String(caught);
      // A ticket that ran out is not an error to show: ask again, the way this Mac asks.
      if (/password|owner/i.test(error) && ticket) {
        ticket = false;
        error = owner.touchId?.() ? "" : "Type your PassBook password to approve it.";
      }
    } finally {
      busy = false; repaint();
    }
  }

  /** For the "needs you" list: is a change waiting that was put off with "Decide later"? */
  const putOff = () => { const rules = pending(); return Boolean(rules && later === rules.digest); };
  const reopen = () => { later = ""; repaint(); };
  return { paint, pending: () => Boolean(pending()), putOff, reopen };
};
