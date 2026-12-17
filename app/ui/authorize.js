// SPDX-License-Identifier: Apache-2.0
// This sheet uses names-only broker metadata. Passwords go only to the native
// decision command; the requesting application receives a signed status poll.
window.createPassbookAuthorization = function ({ invoke, container, esc, repaint, touchId = () => false }) {
  let current = null, choice = "", sameAs = "", background = false, consent = false;
  let typing = false, busy = false, error = "", done = null, failure = null, needsReload = false, generation = 0;
  const freshName = (rows) => {
    let name = "hivemindos", suffix = 1;
    while (rows.some((row) => row.id === name)) name = `hivemindos-${++suffix}`;
    return name;
  };
  const selected = () => current?.workspaces.find((row) => row.id === choice);
  const creating = () => choice === "new" || !selected()?.hasProfile;
  // HivemindOS may be connected to several workspaces; the ones it has are marked, and the first it lacks is offered.
  const connected = (id) => (current?.connected || []).includes(id);
  // A workspace without a password may take the password of one that has one: two keys that open with the same
  // password, not one. PassBook takes it only once it opens that workspace.
  const keyed = () => (current?.workspaces || []).filter((row) => row.hasProfile && row.id !== choice);
  const matching = () => (creating() ? keyed().find((row) => row.id === sameAs) : undefined);
  const nameOf = (row) => (row.id === "main" && !row.hasProfile ? "HivemindOS (your existing keys)" : row.name);
  // Who asked: proven by the signature of the program it runs under, or only its own word, which the name then
  // says ("Claude Code (not verified)"). A PassBook service from before 2026-12-11 sends no asker.
  const asker = (request) => request.asker || "A program on this computer";
  function paint(force = false) {
    if (!current && !done && !failure) return false;
    const paintedId = failure ? `failure-${failure.id}` : done ? `done-${done.request.id}` : current.request.id;
    if (!force && container.dataset.authorizationId === paintedId) return true;
    container.dataset.authorizationId = paintedId;
    container.hidden = false;
    if (failure) {
      container.innerHTML = `<div class="awrap"><div class="acard"><div class="ahead"><h1>App authorization unavailable</h1><p class="aerr" role="alert">${esc(failure.error)}</p></div><div class="arow"><button class="aprimary" data-auth-close>Close</button></div></div></div>`;
      container.querySelector("[data-auth-close]").onclick = async () => { await invoke("dismiss_authorization", { id: failure.id }); failure = null; delete container.dataset.authorizationId; container.hidden = true; repaint(); };
      return true;
    }
    if (done) {
      const allowed = done.request.status === "approved";
      // `name` is the path's label ("Codex" for `passbook use`, whichever agent ran it); `asker` is who asked.
      const codex = done.request.name === "Codex";
      const who = esc(asker(done.request));
      container.innerHTML = `<div class="awrap"><div class="acard"><div class="ahead"><h1>${allowed ? (codex ? "Request approved" : "HivemindOS authorized") : "Authorization declined"}</h1>
        <p class="aorigin">${allowed ? (codex ? `${who} can continue with this request.` : "Return to HivemindOS to continue. Each agent still needs permission for its work.") : "This request did not grant access."}</p></div>
        ${done.backgroundService?.ok === false ? '<p class="aerr">Connected, but background startup needs attention. Reopen the connection in HivemindOS to retry.</p>' : ""}
        <div class="arow"><button class="aprimary" data-auth-done>Done</button></div></div></div>`;
      container.querySelector("[data-auth-done]").onclick = () => { done = null; delete container.dataset.authorizationId; container.hidden = true; repaint(); };
      return true;
    }
    if (current.operation) return paintOperation();
    const rows = current.workspaces;
    container.innerHTML = `<div class="awrap"><div class="acard"><div class="ahead"><h1>Authorize HivemindOS?</h1>
      <p class="aorigin">Allow this application to use a workspace for connected services and individually approved agent tasks.</p>
      <p class="aorigin">Match this code with HivemindOS: <b>${esc(current.request.code)}</b></p></div>
      <form class="akeys" id="authorize-form">
        <div class="akey"><label class="aplain" for="authorize-workspace">Workspace</label><select id="authorize-workspace" ${busy ? "disabled" : ""}>
          ${rows.map((row) => `<option value="${esc(row.id)}" ${choice === row.id ? "selected" : ""}>${esc(nameOf(row))}${connected(row.id) ? " (connected)" : ""}</option>`).join("")}
          <option value="new" ${choice === "new" ? "selected" : ""}>Create a HivemindOS workspace</option>
        </select>
          ${connected(choice) ? '<span class="ahint">HivemindOS already uses this workspace. Authorizing it again replaces that connection.</span>' : ""}</div>
        ${creating() && keyed().length ? `<div class="asame" role="radiogroup" aria-label="Its password">
            <button type="button" role="radio" aria-checked="${matching() ? "false" : "true"}" data-auth-same="" ${busy ? "disabled" : ""}>A new password</button>
            ${keyed().map((row) => `<button type="button" role="radio" aria-checked="${matching()?.id === row.id ? "true" : "false"}" data-auth-same="${esc(row.id)}" ${busy ? "disabled" : ""}>Same as ${esc(row.name)}</button>`).join("")}
          </div>` : ""}
        ${(() => {
          const same = matching(), fresh = creating() && !same;
          const label = same ? `${esc(same.name)}'s password` : fresh ? "Create a PassBook password" : `${esc(nameOf(selected()))}'s password`;
          // A new password and its confirmation sit side by side where the card is wide enough, so the window keeps
          // its height when the password choice is shown above them.
          const field = `<div class="akey"><label class="aplain" for="authorize-password">${label}</label>
          <input id="authorize-password" type="password" autocomplete="${fresh ? "new-password" : "current-password"}" maxlength="4096" ${fresh ? 'minlength="12"' : ""} required ${busy ? "disabled" : ""}>
          ${same ? '<span class="ahint">Both open with it. Each keeps its own key, so changing one password later leaves the other as it is.</span>' : ""}</div>`;
          return fresh ? `<div class="akey"><div class="apair">${field}
          <div class="akey"><label class="aplain" for="authorize-confirm">Confirm password</label><input id="authorize-confirm" type="password" autocomplete="new-password" maxlength="4096" required ${busy ? "disabled" : ""}></div></div>
          <span class="ahint">12 characters or more. Three or four unrelated words is enough.</span></div>` : field;
        })()}
        <label class="aorigin"><input id="authorize-background" type="checkbox" ${background ? "checked" : ""} ${busy || !current.backgroundAvailable ? "disabled" : ""}> Keep approved tasks running while I am away</label>
        ${!current.backgroundAvailable ? '<p class="aorigin">Background access is unavailable on this device. Approved tasks can use keys while PassBook is open.</p>' : ""}
        <label class="aorigin"><input id="authorize-consent" type="checkbox" ${consent ? "checked" : ""} ${busy ? "disabled" : ""}> I approve this workspace and background choice for HivemindOS</label>
        <p class="aorigin">Only continue if you started this request. The code matches the requesting installation; it does not verify the app publisher.</p>
        ${error ? `<p class="aerr" role="alert">${esc(error)}</p>` : ""}
        <div class="arow"><button class="aghost" type="button" data-auth-deny ${busy ? "disabled" : ""}>Decline</button>
          <button class="aprimary" type="submit" ${busy || !consent ? "disabled" : ""}>${busy ? "Authorizing…" : "Authorize HivemindOS"}</button></div>
      </form><button class="alink" data-auth-later ${busy ? "disabled" : ""}>Close and decide later</button></div></div>`;
    container.querySelector("#authorize-workspace").onchange = (event) => { choice = event.target.value; sameAs = ""; consent = false; error = ""; paint(true); };
    container.querySelectorAll("[data-auth-same]").forEach((button) => button.onclick = () => {
      sameAs = button.dataset.authSame || ""; error = ""; paint(true); container.querySelector("#authorize-password")?.focus();
    });
    container.querySelector("#authorize-background").onchange = (event) => { background = event.target.checked; };
    container.querySelector("#authorize-consent").onchange = (event) => { consent = event.target.checked; container.querySelector('[type="submit"]').disabled = !consent; };
    container.querySelector("#authorize-password").oninput = () => { error = ""; container.querySelector('[role="alert"]')?.remove(); };
    container.querySelector("[data-auth-deny]").onclick = () => decide("deny", "");
    container.querySelector("[data-auth-later]").onclick = async () => {
      try { await invoke("dismiss_authorization", { id: current.request.id }); current = null; delete container.dataset.authorizationId; container.hidden = true; repaint(); }
      catch (caught) { error = String(caught); paint(true); }
    };
    container.querySelector("#authorize-form").onsubmit = (event) => {
      event.preventDefault();
      const password = container.querySelector("#authorize-password").value;
      if (creating() && !matching() && password !== container.querySelector("#authorize-confirm").value) {
        error = "The passwords do not match."; paint(true); return;
      }
      void decide("allow", password);
    };
    return true;
  }
  function paintOperation() {
    const { request, operation, workspaces } = current;
    const canTouch = selected()?.unlocked === true && touchId();
    const useTouch = canTouch && !typing;
    container.innerHTML = `<div class="awrap"><div class="acard"><div class="ahead">
      <h1>Approve ${esc(asker(request))}'s request?</h1>
      ${request.askerVerified ? "" : '<p class="aorigin">PassBook could not confirm which app this is. The name is what the request says.</p>'}
      <p class="aorigin">${esc(operation.reason || operation.operation)}</p>
      <p class="aorigin">Request code ${esc(request.code)}</p></div>
      <form class="akeys" id="authorize-request">
        <div class="akey"><strong>${esc(operation.operation)}</strong>
          <p class="aorigin">${esc(operation.destination)}</p>
          <p class="aorigin">${operation.keys.map(esc).join(", ")}</p></div>
        <div class="akey"><span class="aplain" id="authorize-workspace-label">Workspace</span>
          <div class="asame" role="group" aria-labelledby="authorize-workspace-label">
            ${workspaces.map((row) => `<button type="button" aria-pressed="${choice === row.id}" data-auth-workspace="${esc(row.id)}" ${busy ? "disabled" : ""}>${esc(row.name)}</button>`).join("")}
          </div></div>
        ${useTouch ? "" : `<div class="akey"><label class="aplain" for="authorize-password">PassBook password</label>
          <input id="authorize-password" type="password" autocomplete="current-password" maxlength="4096" required ${busy ? "disabled" : ""}></div>`}
        ${error ? `<p class="aerr" role="alert">${esc(error)}</p>` : ""}
        <div class="arow"><button class="aghost" type="button" data-auth-deny ${busy ? "disabled" : ""}>Decline</button>
          <button class="aprimary" type="submit" ${busy || !choice ? "disabled" : ""}>${busy ? "Approving…" : useTouch ? "Approve once with Touch ID" : "Approve once"}</button></div>
      </form>
      ${canTouch ? `<button class="alink" data-auth-switch ${busy ? "disabled" : ""}>${typing ? "Use Touch ID instead" : "Use PassBook password instead"}</button>` : ""}
      </div></div>`;
    if (canTouch) container.querySelector("[data-auth-switch]").onclick = () => {
      typing = !typing;
      error = "";
      paint(true);
      container.querySelector("#authorize-password")?.focus();
    };
    container.querySelectorAll("[data-auth-workspace]").forEach((button) => button.onclick = () => {
      choice = button.dataset.authWorkspace;
      typing = false;
      error = "";
      paint(true);
      container.querySelector("#authorize-password")?.focus();
    });
    container.querySelector("[data-auth-deny]").onclick = () => decide("deny", "");
    container.querySelector("#authorize-request").onsubmit = (event) => {
      event.preventDefault();
      void decide("allow", useTouch ? "" : container.querySelector("#authorize-password").value, useTouch);
    };
    return true;
  }
  async function decide(decision, password, useTouch = false) {
    if (!current || busy) return;
    const id = current.request.id;
    busy = true; error = ""; paint(true);
    try {
      done = await invoke("decide_authorization", { id, decision, workspace: choice === "new" ? freshName(current.workspaces) : choice,
        createWorkspace: current.operation ? false : creating(), background: current.operation ? false : background,
        consent: current.operation ? decision === "allow" : consent, password, sameAs: matching()?.id || null,
        operationDigest: current.operationDigest ?? null, touchId: useTouch });
      current = null;
    } catch (caught) { error = String(caught); }
    finally { password = ""; busy = false; paint(true); if (needsReload) { needsReload = false; void load(); } }
  }
  async function load() {
    if (busy) { needsReload = true; return; }
    const loading = ++generation;
    try {
      const next = await invoke("pending_authorization");
      if (loading !== generation) return;
      if (next?.ok === false) { failure = next; current = null; done = null; repaint(); paint(true); return; }
      if (!next || current?.request.id === next.request.id) return;
      current = next; done = null; failure = null; error = ""; consent = false; typing = false;
      sameAs = "";
      // Nothing connected yet: the machine's existing keys, as before. Already connected: the first workspace
      // HivemindOS does not have yet, since a second request is how it asks for another.
      const others = (next.connected || []).length ? next.workspaces.filter((row) => !(next.connected || []).includes(row.id)) : [];
      choice = next.operation ? (next.workspace || "") : next.workspace || ((next.connected || []).length ? (others[0]?.id || "new")
        : next.workspaces.some((row) => row.id === "main" && !row.hasProfile) ? "main" : "new");
      background = !next.operation && next.backgroundAvailable === true;
      repaint(); paint(true); container.querySelector("input")?.focus();
    } catch (caught) {
      // A failed lookup is not an authorization request. Preserve any current
      // reviewed request and show the failure without inventing a connection.
      if (current) { error = String(caught); paint(true); }
    }
  }
  return { active: () => Boolean(current || done || failure), paint, load };
};
