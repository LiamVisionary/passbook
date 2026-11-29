// SPDX-License-Identifier: Apache-2.0
// "Confirm it is you": a change to the rules PassBook enforces, waiting for its owner.
//
// While the vault is open the rules in force are a copy PassBook's service sealed under the vault's key, and what
// a command writes to the policy file is a proposal (passbook_rules.py). Putting one in force takes the vault's
// password, because that is what a program running as you does not have. So a change made in this window, by an
// agent, or by a hand edit all arrive here the same way: what would change, and one decision.
//
// The password goes only to the native command. After one, this window holds a ticket for fifteen minutes and its
// own next changes are put in force without asking again (main.rs, settle_rules); a change somebody else made is
// still shown here, and then takes one press.
window.createPassbookRules = function ({ invoke, container, esc, repaint, waiting, refreshed }) {
  let busy = false, error = "", later = "", ticket = false, asked = "";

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
    const painted = `${rules.digest}:${ticket}:${busy}:${error}`;
    if (!force && container.dataset.rulesDigest === painted) return;
    const typed = container.querySelector("#rules-password")?.value || "";
    container.dataset.rulesDigest = painted;
    container.hidden = false;
    const lines = (rules.changes || []).map((line) => `<li class="mono">${esc(line)}</li>`).join("");
    container.innerHTML = `<div class="awrap"><div class="acard"><div class="ahead">
        <h1>Confirm it is you</h1>
        <p class="aorigin">A change to the rules PassBook enforces is waiting. Nothing below is in force until you put it in force.</p></div>
      <form class="akeys" id="rules-form">
        <div class="akey"><span class="aplain">What would change</span>
          <ul class="ruleslist">${lines || "<li>The rules on disk differ from the ones in force.</li>"}</ul></div>
        <p class="aorigin">If you did not make this change, or ask an agent to, discard it.</p>
        ${ticket ? "" : `<div class="akey"><label class="aplain" for="rules-password">PassBook password</label>
          <input id="rules-password" type="password" autocomplete="current-password" maxlength="4096" ${busy ? "disabled" : ""}></div>`}
        ${error ? `<p class="aerr" role="alert">${esc(error)}</p>` : ""}
        <div class="arow"><button class="aghost" type="button" data-rules-discard ${busy ? "disabled" : ""}>Discard</button>
          <button class="aprimary" type="submit" ${busy ? "disabled" : ""}>${busy ? "Putting it in force…" : "Put in force"}</button></div>
      </form><button class="alink" data-rules-later ${busy ? "disabled" : ""}>Decide later</button></div></div>`;
    const box = container.querySelector("#rules-password");
    if (box) { box.value = typed; if (!busy) box.focus(); }
    container.querySelector("[data-rules-later]").onclick = () => { later = rules.digest; error = ""; paint(); repaint(); };
    container.querySelector("[data-rules-discard]").onclick = () => decide("rules_discard", {});
    container.querySelector("#rules-form").onsubmit = (event) => {
      event.preventDefault();
      const password = box ? box.value : "";
      if (box) box.value = "";
      if (!ticket && !password) { error = "Type this vault's password to put the change in force."; draw(rules, true); return; }
      void decide("rules_confirm", { password, expect: rules.digest });
    };
  }

  async function decide(command, args) {
    if (busy) return;
    busy = true; error = ""; paint();
    try {
      const next = await invoke(command, args);
      ticket = command === "rules_confirm" ? true : ticket;
      later = "";
      refreshed(next);
    } catch (caught) {
      error = String(caught);
      // A ticket that ran out is not an error to show: ask for the password.
      if (/password|owner/i.test(error) && ticket) { ticket = false; error = "Type this vault's password to put the change in force."; }
    } finally {
      busy = false; repaint();
    }
  }

  /** For the "needs you" list: is a change waiting that was put off with "Decide later"? */
  const putOff = () => { const rules = pending(); return Boolean(rules && later === rules.digest); };
  const reopen = () => { later = ""; repaint(); };
  return { paint, pending: () => Boolean(pending()), putOff, reopen };
};
