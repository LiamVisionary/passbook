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
            case "request_queue": return { pending: state.broker.pending.slice(), sync: JSON.parse(JSON.stringify(state.broker.sync)) };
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
