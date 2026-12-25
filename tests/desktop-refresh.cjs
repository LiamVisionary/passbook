// Run with Node and Playwright WebKit. All data is synthetic and every resource
// is served from app/ui. No real broker, notifications or network calls.
const assert = require("node:assert/strict");
const path = require("node:path");
const { webkit } = require("playwright");

async function check() {
  const browser = await webkit.launch({ executablePath: process.env.WEBKIT_EXECUTABLE || undefined });
  try {
    const page = await browser.newPage({ viewport: { width: 860, height: 600 } });
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    await page.route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.origin !== "http://localhost") return route.abort();
      return route.fulfill({ path: path.join(__dirname, "../app/ui", url.pathname.slice(1) || "index.html") });
    });
    await page.addInitScript(() => {
      const keys = Array.from({ length: 200 }, (_, i) => "TEST_KEY_" + i);
      const state = window.fixture = {
        store: { keys, updated: {} }, broker: { running: true, pending: [] },
        catalog: { available: true, workspace: "main" }, access: {}, links: {}, record: { rows: [] },
      };
      const card = { fingerprint: "test", code: "sample", words: ["sun", "sea", "snow", "river"] };
      state.broker.sync = { listening: true, trusted: [], devices: { laptop: card } };
      window.notices = [];
      window.attention = [];
      window.pairs = 0;
      window.serviceActions = [];
      window.updates = [];
      window.automatic = true;
      document.hasFocus = () => window.foreground !== false;
      const interval = window.setInterval;
      window.setInterval = (fn, ms, ...args) => {
        if (ms === 60000) window.idleCheck = fn;
        if (ms === 2000) window.pollQueue = fn;
        return interval(fn, ms, ...args);
      };
      window.__TAURI__ = {
        core: { invoke: async (command, args) => {
          switch (command) {
            case "update_state":
              if (window.offline) throw new Error("Offline");
              return {
              automatic: window.automatic,
              app: { current: "1.10.82", latest: "1.10.83", available: true, can_install: true },
              cli: { method: "bundled with the app", installed: "1.10.82", service: "1.10.81", service_behind: true },
            };
            case "set_automatic_updates": return window.automatic = args.enabled;
            case "update_install": window.updates.push(args); return { deferred: true };
            case "broker":
              window.serviceActions.push(args.action);
              if (window.failRestart) throw new Error("Service shutdown timed out");
              if (args.action === "restart") {
                state.broker.running = true;
                state.collectorNote = window.collectorNote;
                sessionStorage.removeItem("failed-boot");
              }
              return JSON.parse(JSON.stringify(state));
            case "state":
              if (sessionStorage.getItem("failed-boot")) throw new Error("Service unavailable");
              return JSON.parse(JSON.stringify(state));
            case "request_queue": return { pending: state.broker.pending.slice(), activeCalls: window.activeCalls, sync: JSON.parse(JSON.stringify(state.broker.sync)) };
            case "sync_status": return { pairing: { ready: true }, devices: [
              { host: "hivemindos-laptop", reachable: true, pairing: { ...card, pairedHere: false } },
            ] };
            case "pair_add":
              window.pairs++;
              return { ok: true, fingerprint: card.fingerprint };
            case "sync_live":
              card.pairedThere = true;
              card.received = Date.now() / 1000;
              card.comparison = { same: 1, matched: ["TEST_KEY_1"], different: [], onlyHere: [], onlyThere: [] };
              state.broker.sync.trusted = ["test"];
              return { checked: 1 };
            case "copy_key": window.copyRequest = args; return null;
            case "vault_state": return { supported: true, unlocked: true, fully_sealed: false,
              workspace: "main", signed_in_profile: "test", profiles: [{ id: "test", label: "Test", factors: [], kinds: [] }],
              plaintext: ["TEST_KEY_1", "TEST_KEY_2"], readable_settings: ["TEST_KEY_1"],
              readable_rules: { TEST_KEY_1: "TEST_KEY_1" }, sealed: ["TEST_KEY_0"] };
            case "oauth_state": return [];
            case "request_attention": window.attention.push(args); return null;
            case "agent_invite": return { ok: true, inviteId: "invite", message: "Pair with PassBook", expiresIn: 600 };
            case "agent_invite_status": return { ok: true, status: "answered", agent: { name: "Test agent" } };
            default: return null;
          }
        } },
        notification: { onAction: fn => { window.clickedNotification = fn; }, isPermissionGranted: async () => true, sendNotification: n => window.notices.push(n) },
      };
    });
    await page.goto("http://localhost/");
    await page.waitForSelector(".navfoot");
    assert.match(await page.locator(".navfoot").textContent(), /1 unencrypted/);
    assert.match(await page.locator('[data-keyrow="TEST_KEY_1"]').textContent(), /Readable by rule/);
    await page.click(".navfoot-main");
    await page.waitForSelector("#seal-go");
    assert.match(await page.locator("main").textContent(), /Why 1 setting stays readable/);
    assert.match(await page.locator("#seal-go").textContent(), /Encrypt 1 entry/);
    await page.click("[data-page=keys]");
    await page.click("[data-addopen]");
    await page.fill("#k", "EXAMPLE");
    await page.fill("#v", "synthetic");
    await page.evaluate(() => {
      document.querySelector("main").scrollTop = 1900;
      window.fixture.broker.pending = [{ id: "a", app: "codex", kind: "read", keys: ["TEST_KEY_1"],
        asked: new Date().toISOString(), reason: "Check a test" }];
    });
    await page.waitForFunction(() => document.querySelector(".inbox .navcount").textContent === "1");
    assert.equal(await page.evaluate(() => document.activeElement.id), "v");
    await page.locator("#v").blur();
    await page.evaluate(() => { window.fixture.store.updated.TEST_KEY_1 = Date.now() / 1000; });
    await page.waitForSelector(".keyage", { state: "attached" });
    assert.equal(await page.inputValue("#v"), "synthetic");
    assert.equal(await page.inputValue("#k"), "EXAMPLE");
    assert.equal(await page.evaluate(() => document.querySelector("main").scrollTop), 1900);
    assert.equal(await page.evaluate(() => window.notices.length), 1);
    await page.evaluate(() => {
      const main = document.querySelector("main");
      main.scrollTop = main.scrollHeight - 700;
    });
    await page.waitForFunction(() => document.querySelectorAll("[data-keyrow]").length > 60);
    assert.ok(await page.evaluate(() => document.querySelector("main").scrollTop > 1900));
    await page.evaluate(() => {
      window.foreground = false;
      window.idleCheck();
      window.clickedNotification();
    });
    assert.equal(await page.inputValue("#v"), "synthetic");
    assert.equal(await page.locator("#req").isVisible(), false);
    await page.click("[data-addopen]");
    await page.evaluate(() => { window.idleCheck(); window.foreground = true; });
    assert.equal(await page.evaluate(() => window.updates.length), 0);
    await page.click("[data-page=requests]");
    await page.waitForSelector('[data-ok="a"]');
    await page.evaluate(() => window.clickedNotification());
    await page.waitForSelector("[data-rok]");
    await page.evaluate(async () => { window.fixture.broker.pending = []; await window.pollQueue(); });
    await page.locator("#req").waitFor({ state: "hidden" });
    await page.click("[data-page=keys]");
    await page.evaluate(() => window.clickedNotification());
    await page.waitForSelector("[data-addopen]");
    assert.ok(!(await page.locator("body").innerText()).includes("no longer open"));
    await page.click("[data-page=machines]");
    assert.equal(await page.locator("[data-pair-open]").count(), 1);
    assert.equal(await page.locator("#pair-pw").count(), 0);
    await page.click("[data-pair-mismatch]");
    assert.equal(await page.locator("#pair-pw").count(), 0);
    await page.click("[data-pair-cancel]");
    if (process.env.PAIR_PREVIEW) await page.screenshot({path: process.env.PAIR_PREVIEW});
    await page.click("[data-pair-open]");
    assert.equal(await page.locator(".pairwords").count(), 0);
    await page.fill("#pair-pw", "example");
    await page.press("#pair-pw", "Enter");
    await page.getByText("Confirmed on this Mac", {exact:false}).waitFor();
    await page.click("[data-page=keys]");
    await page.click("[data-page=machines]");
    assert.equal(await page.locator("[data-pair-open], #pair-pw").count(), 0);
    await page.evaluate(() => window.fixture.broker.sync.devices.laptop.pairedThere = true);
    await page.click("[data-live-check]", { timeout: 12000 });
    await page.getByText(/1 shared key matches/).waitFor();
    assert.equal(await page.evaluate(() => window.pairs), 1);
    await page.click("[data-page=keys]");
    await page.waitForFunction(() => document.querySelector(".syncstate").textContent.trim() === "Keys synced");
    await page.evaluate(() => {
      const main = document.querySelector("main");
      main.scrollTop = 1150;
      window.fixture.broker.sync.devices.laptop.comparison = null;
    });
    await page.waitForFunction(() => document.querySelector(".syncstate").textContent.includes("Syncing keys"));
    assert.equal(await page.evaluate(() => document.querySelector("main").scrollTop), 1150);
    assert.ok((await page.locator(".syncstate").boundingBox()).y >= 0);
    if (process.env.SYNC_PREVIEW) await page.screenshot({ path: process.env.SYNC_PREVIEW });
    await page.click("[data-page=settings]");
    await page.click("[data-goto=updates]", { timeout: 4000 });
    await page.getByRole("button", { name: "Finish when idle" }).click({ timeout: 4000 });
    assert.deepEqual(await page.evaluate(() => window.serviceActions), ["finish-update"]);
    const restart = page.getByRole("button", { name: "Restart service", exact: true });
    await page.evaluate(() => { window.failRestart = true; });
    await restart.click({ timeout: 4000 });
    await page.getByText("Service shutdown timed out").waitFor({ timeout: 4000 });
    await page.evaluate(() => { window.failRestart = false; });
    await restart.click({ timeout: 4000 });
    await page.getByText("Service restarted.").waitFor({ timeout: 4000 });
    assert.deepEqual(await page.evaluate(() => window.serviceActions), ["finish-update", "restart", "restart"]);
    const toggle = page.getByRole("switch", { name: "Automatic updates" });
    assert.equal(await toggle.getAttribute("aria-checked"), "true");
    assert.match(await page.locator("main").textContent(), /Updates wait until PassBook is in the background and idle/);
    await toggle.click();
    assert.equal(await toggle.getAttribute("aria-checked"), "false");
    assert.match(await page.locator("main").textContent(), /You choose when to install an update/);
    await page.evaluate(() => { window.foreground = false; window.idleCheck(); });
    assert.equal(await page.evaluate(() => window.updates.length), 0);
    await toggle.click();
    await page.evaluate(() => { window.foreground = true; window.idleCheck(); });
    assert.equal(await page.evaluate(() => window.updates.length), 0);
    await page.evaluate(() => { window.foreground = false; window.idleCheck(); });
    await page.waitForFunction(() => {
      if (!window.updates.length) window.idleCheck();
      return window.updates.length > 0;
    }, null, { timeout: 3000 });
    assert.deepEqual(await page.evaluate(() => window.updates), [{ automatic: true, appOnly: true }]);
    // A quiet service is taken at once, by the queue read every two seconds, not at the next minute's look. On
    // 2026-12-26 a release waited nearly half an hour on a Mac whose agents left the service quiet for seconds.
    const tries = calls => page.evaluate(async n => {
      window.activeCalls = n; await window.pollQueue(); await new Promise(done => setTimeout(done, 50));
      return window.updates.length;
    }, calls);
    const later = seconds => page.evaluate(s => {
      const clock = window.clockBefore ||= Date.now, by = window.clockSkips = (window.clockSkips || 0) + s * 1000;
      Date.now = () => clock.call(Date) + by;
    }, seconds);
    assert.equal(await tries(0), 1, "not twice within ten seconds");
    await later(11);
    assert.equal(await tries(1), 1, "a call is open");
    assert.equal(await tries(undefined), 1, "an older service does not say");
    assert.equal(await tries(0), 2, "quiet: tried at once");
    await later(11);
    await page.evaluate(() => { window.foreground = true; });
    assert.equal(await tries(0), 2, "somebody is in the window");
    await page.evaluate(() => { window.updates.length = 1; window.activeCalls = undefined; Date.now = window.clockBefore; });
    await page.evaluate(() => { window.foreground = true; });
    await page.click("[data-page=settings]");
    await page.click("[data-goto=broker]", { timeout: 4000 });
    await page.evaluate(() => { window.collectorNote = "The local collector is connected to PassBook."; });
    await restart.click({ timeout: 4000 });
    await page.getByText("Service restarted. The local collector is connected to PassBook.").waitFor({ timeout: 4000 });
    assert.equal(await restart.count(), 1);
    assert.equal(await page.evaluate(() => window.serviceActions.length), 4);
    await page.click("[data-page=keys]");
    await page.click('[data-copy="TEST_KEY_0"]');
    assert.deepEqual(await page.evaluate(() => window.copyRequest),
      { name: "TEST_KEY_0", workspace: "main", profile: "test" });
    await page.evaluate(() => { window.foreground = false; window.idleCheck(); });
    assert.equal(await page.evaluate(() => window.updates.length), 1);
    // A waiting request is opened by the window itself, wherever it finds the window. It used to open only
    // after a banner went out with the window in the background (Liam, 2026-12-21: "I opened up the passbook
    // app. There was no notification.").
    const asks = id => ({ id, app: "codex", kind: "read", keys: ["TEST_KEY_1"],
      asked: new Date().toISOString(), reason: "Check a test" });
    const arrives = (...ids) => page.evaluate(async requests => {
      window.fixture.broker.pending = requests; await window.pollQueue(); await window.pollQueue();
    }, ids.map(asks));
    const bar = () => page.evaluate(() => { const b = document.getElementById("waitbar"); return b.hidden ? "" : b.textContent; });
    const cardShown = () => page.locator("#req [data-rok]").isVisible();
    const answered = async () => { await arrives(); await page.locator("#req").waitFor({ state: "hidden" }); };
    await answered();
    // In front, on another page, nothing in the way: it opens.
    await page.click("[data-page=keys]");
    await page.evaluate(() => { window.foreground = true; });
    await arrives("in-front");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    assert.equal(await bar(), "");
    // Closed unanswered: it is not opened again, and a bar over the window says it is still waiting.
    await page.keyboard.press("Escape");
    await page.locator("#req").waitFor({ state: "hidden" });
    await arrives("in-front");
    assert.equal(await cardShown(), false);
    assert.match(await bar(), /asking to use TEST_KEY_1\s*Show/);
    await page.click("#waitbar");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    await answered();
    assert.equal(await bar(), "");
    // The cursor in the search box is not somebody typing a value.
    await page.click("[data-page=keys]");
    await page.locator("main input.search").focus();
    await arrives("searching");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    await answered();
    // A half-typed value is left alone: the bar says so at once, opens the card over it when pressed, and
    // the next request opens by itself once the value is done with.
    await page.click("[data-page=keys]");
    await page.click("[data-addopen]");
    await page.fill("#k", "HALF");
    await page.fill("#v", "typed");
    await arrives("typing");
    assert.equal(await cardShown(), false);
    assert.match(await bar(), /asking to use TEST_KEY_1\s*Show/);
    await page.click("#waitbar");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    assert.equal(await page.inputValue("#v"), "typed");
    await page.keyboard.press("Escape");
    await page.locator("#req").waitFor({ state: "hidden" });
    await page.click("[data-addopen]");
    await arrives("typing", "after");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    assert.match(await page.locator("#req .rcount").textContent(), /Request 2 of 2/);
    await answered();
    // An agent paired a moment ago sends its first request while the sheet still says it is connected
    // (2026-12-20 18:48 UTC: paired at :32, asked at :50, and the request ran out behind that sheet).
    await page.click("[data-page=keys]");
    await page.click("[data-add-agent]");
    await page.click('[data-ag-app=""]');
    await page.click("[data-ag-continue]");
    await page.getByText("is connected").waitFor({ timeout: 6000 });
    await arrives("first-ask");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    assert.equal(await page.evaluate(() => {
      const box = document.querySelector("#req [data-rok]").getBoundingClientRect();
      return Boolean(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2)?.closest("#req"));
    }), true);
    await answered();
    await page.click("[data-ag-done]");
    // Any other sheet is left as it is, with the bar over it; pressing the bar opens the card over the sheet.
    await page.click("[data-add-agent]");
    await arrives("over-sheet");
    assert.equal(await cardShown(), false);
    assert.match(await bar(), /asking to use TEST_KEY_1\s*Show/);
    await page.click("#waitbar");
    await page.waitForSelector("#req [data-rok]", { timeout: 4000 });
    assert.equal(await page.evaluate(() => {
      const box = document.querySelector("#req [data-rok]").getBoundingClientRect();
      return Boolean(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2)?.closest("#req"));
    }), true);
    await answered();
    assert.equal(await page.locator("#ask").isVisible(), true);
    await page.click("[data-ag-close]");
    // Arriving with the window in the background, it is already open when the window is next looked at.
    await page.click("[data-page=keys]");
    await page.evaluate(() => { window.foreground = false; });
    await arrives("background");
    assert.equal(await cardShown(), true);
    await page.evaluate(() => { window.foreground = true; });
    await answered();

    // A request nobody has looked at is shown by PassBook itself, because macOS may mute the banner:
    // attention at once, the window put forward if it stays unseen, and everything undone afterwards.
    const waitingRequest = id => ({ id, app: "codex", kind: "read", keys: ["TEST_KEY_1"],
      asked: new Date().toISOString(), reason: "Check a test" });
    const attention = () => page.evaluate(() => window.attention.splice(0));
    await page.evaluate(async () => { window.fixture.broker.pending = []; await window.pollQueue(); });
    await attention();
    await page.evaluate(async request => {
      window.foreground = false;
      window.fixture.broker.pending = [request];
      await window.pollQueue();
      await window.pollQueue();
    }, waitingRequest("b"));
    assert.deepEqual(await attention(), [{ waiting: 1, unseen: 1, forward: false }]);
    await page.evaluate(async () => {
      window.realNow = Date.now;
      Date.now = () => window.realNow() + 13000;
      await window.pollQueue();
    });
    assert.deepEqual(await attention(), [{ waiting: 1, unseen: 1, forward: true }]);
    // A hidden app's page still claims the focus. That is not its owner looking.
    await page.evaluate(async () => {
      window.foreground = true;
      Object.defineProperty(document, "visibilityState", { configurable: true, get: () => window.shownState || "visible" });
      window.shownState = "hidden";
      await window.pollQueue();
      window.shownState = "visible";
      window.foreground = false;
    });
    assert.deepEqual(await attention(), []);
    // Its owner looks at the window, then goes back to their work: that request is not asked about again.
    await page.evaluate(async () => { window.foreground = true; await window.pollQueue(); });
    assert.deepEqual(await attention(), [{ waiting: 1, unseen: 0, forward: false }]);
    await page.evaluate(async () => { window.foreground = false; await window.pollQueue(); });
    assert.deepEqual(await attention(), []);
    // A second request that arrives while the first still waits is asked about by itself.
    await page.evaluate(async request => {
      window.fixture.broker.pending = [...window.fixture.broker.pending, request];
      await window.pollQueue();
    }, waitingRequest("c"));
    assert.deepEqual(await attention(), [{ waiting: 2, unseen: 1, forward: false }]);
    await page.evaluate(async () => {
      window.fixture.broker.pending = [];
      await window.pollQueue();
      Date.now = window.realNow;
    });
    assert.deepEqual(await attention(), [{ waiting: 0, unseen: 0, forward: false }]);
    // Recovery is independent of both the initial state fetch and GitHub.
    await page.evaluate(() => sessionStorage.setItem("failed-boot", "1"));
    await page.reload();
    await page.getByText("Service unavailable", { exact: true }).waitFor({ timeout: 4000 });
    await restart.click({ timeout: 4000 });
    await page.waitForSelector(".navfoot", { timeout: 4000 });
    await page.evaluate(() => { window.offline = true; window.fixture.broker.running = false; });
    await page.click("[data-page=settings]");
    await page.click("[data-goto=updates]", { timeout: 4000 });
    await page.click("[data-update-check]", { timeout: 4000 });
    await restart.click({ timeout: 4000 });
    await page.getByText("Service restarted.").waitFor({ timeout: 4000 });
    assert.deepEqual(await page.evaluate(() => window.serviceActions), ["restart"]);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}

check().catch(error => { console.error(error); process.exitCode = 1; });
