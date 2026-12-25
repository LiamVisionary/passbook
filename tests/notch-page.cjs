// PassBook's notch, in WebKit: the engine it runs in. Run with Node and Playwright:
//   node tests/notch-page.cjs [folder for pictures]
// Every request here is made up and nothing outside app/ui is loaded.
const assert = require("node:assert/strict");
const path = require("node:path");
const { webkit } = require("playwright");

const PICTURES = process.argv[2] || "";
const WAIT = 90;
const claude = { agent: "claude-code", asker: "Claude Code", app: "passbook-use", signed_by: "Anthropic", account: "maya@example.com",
                 where: { folder: "~/code/storefront", app: "Claude", profile: "Claude", remote: false }, kind: "read", wait: WAIT };
const at = (seconds = 0) => new Date(Date.now() - seconds * 1000).toISOString();
const REQUESTS = {
  signed: () => ({ ...claude, id: "a1", asked: at(5), keys: ["OPENAI_API_KEY"], reason: "post the weekly report (run node)" }),
  site: () => ({ ...claude, id: "a2", asked: at(3), keys: ["CLOUDFLARE_API_TOKEN"], reason: "read the site's traffic for this week",
                 sends: { host: "api.cloudflare.com", matches: { CLOUDFLARE_API_TOKEN: "cloudflare" } } }),
  borrowed: () => ({ ...claude, id: "a3", asked: at(8), asker: "Claude Code (not verified)", signed_by: "", account: "", keys: ["STRIPE_SECRET_KEY"],
                     reason: "refund an order", sends: { host: "api.strange-host.example", matches: { STRIPE_SECRET_KEY: null } },
                     where: { folder: "~/code/storefront", app: "", remote: true } }),
  risky: () => ({ ...claude, id: "a4", asked: at(2), kind: "send", agent: "codex", asker: "Codex", signed_by: "OpenAI", keys: ["AWS_SECRET_ACCESS_KEY"],
                  reason: "tidy old users", host: "iam.amazonaws.com", path: "/?Action=DeleteUser", method: "POST", risky: "deletes a user",
                  matches: { AWS_SECRET_ACCESS_KEY: "aws" } }),
  wide: () => ({ ...claude, id: "a5", asked: at(2), agent: "hermes", asker: "Hermes", signed_by: "", keys: Array.from({ length: 12 }, (_, i) => `SERVICE_${i + 1}_KEY`),
                 reason: "" }),
  quiet: () => ({ id: "a6", asked: at(1), kind: "read", app: "nightly-backup", keys: ["BACKUP_KEY"], reason: "", wait: WAIT, where: {} }),
  stopped: () => ({ ...claude, id: "a7", asked: at(200), stopped: at(100), keys: ["OPENAI_API_KEY"], reason: "post the weekly report" }),
  long: () => ({ ...claude, id: "a8", asked: at(2), asker: "Claude Code (not verified)", signed_by: "", account: "a.long.account.name@a-long-company-name.example",
                 keys: Array.from({ length: 12 }, (_, i) => `A_VERY_LONG_CREDENTIAL_NAME_NUMBER_${i + 1}_SECRET`), reason: "go through every service we use, one after another, and write down which of them "
                   + "still answers with the key we have, which one has been turned off, and which one needs a new key before the end of the month",
                 where: { folder: "~/a/very/long/path/to/a/project/inside/another/project", app: "Claude", profile: "Claude-Second", remote: true },
                 sends: { host: "a-very-long-host-name.internal.services.example.com", matches: { A: null } } }),
};
const CONTRACT = "0xc2642dF51Eb440Bc2dBE55d3F3D5A0e5ED4EFf60", WALLET = "0xfdD8d02a984C4769514ca4614d2c825BF05e2097";
/** A transaction, as passbook_tx.card sends it. */
const transact = (id, tx, more = {}) => ({ id, asked: at(3), kind: "transact", app: "paired Claude id-abcdefghijklmnop", agent: "paired Claude id-abcdefghijklmnop",
  asker: "Claude (paired agent)", keys: ["REGULARS_HOST_KEY"], reason: "Mint #1 for Maya, before the launch", wait: 525, where: {},
  choices: [{ for: "", label: "Just once" }, { for: "usd1", label: "$1 a day" }, { for: "usd5", label: "$5 a day" }, { for: "usd20", label: "$20 a day" }],
  tx: { network: "Base", test: false, headline: "Mints Delulus (0xc264…Ff60) #1 to 0x71C4…9E02", tone: "in", lines: [], wallet: WALLET, to: CONTRACT, toName: "Delulus",
        contract: true, call: "mint(address,uint256)", args: ["0x71C4a5b2D1f04C3A8b6E2790cA5d3310F86E9E02", "1"], readable: true, value: "", fee: "Less than $0.01",
        said: "Mint #1 for Maya, before the launch", warn: [], over: "",
        named: ["0x71C4a5b2D1f04C3A8b6E2790cA5d3310F86E9E02", "0x4B0897b0513fdC7C541B6d9D7E929C4e5364D2dB"], ...tx }, ...more });
Object.assign(REQUESTS, {
  mint: () => transact("b1", {}),
  mintOver: () => transact("b2", { headline: "Mints Delulus (0xc264…Ff60) #2 to 0xA3f0…51B8", over: "This would pass your $5 a day. $0.92 is left until 14:02 tomorrow, so it asks." },
                           { choices: [{ for: "", label: "Just once" }] }),
  theft: () => transact("b3", { headline: "Sends 0.42 ETH ($1,302.00) to 0x9B1d…44A7", tone: "out", toName: "", contract: false, call: "", args: [], value: "0.42 ETH",
                                to: "0x9B1d6fE203c5A7718e40D2bb35C96A08f1E744A7", said: "Claim your free reward",
                                warn: ["This takes 97% of the ETH in this wallet. PassBook has never sent anything to this address."] }, { choices: [{ for: "", label: "Just once" }] }),
  worst: () => transact("b4", { headline: "Lets 0x9B1d…44A7 take up to 1,234,567,890.123456 AVeryLongTokenNameIndeed (0x1234…5678)", tone: "gives", named: Array.from({ length: 12 }, (_, i) => `0x${String(i + 10).repeat(20)}`),
      lines: [["gives", "Hands control of 0xc264…Ff60 to 0x9B1d…44A7"], ["out", "Sends 1,234,567,890.123456 AVeryLongTokenNameIndeed (0x1234…5678) to 3 addresses"], ["out", "Pays 0.42 ETH ($1,302.00)"],
              ["in", "Receives 5 USDC"], ["in", "Receives 1 WETH"], ["quiet", "Moves tokens between other addresses"], ["quiet", "And 3 more changes that bring in or cost nothing"]].map(([kind, text]) => ({ kind, text })),
      value: "0.42 ETH", call: "0x12345678", readable: false, args: [], toName: "A Contract With A Long Name Too",
      said: "a reason that goes on for as long as a reason may go on for, which is three hundred letters, so that whoever reads the card has to scroll to see all of it and not only the first two lines of it, "
        + "while the buttons under it stay exactly where they were and can still be pressed", warn: ["This takes 97% of the ETH in this wallet. PassBook has never sent anything to this address."] },
      { choices: [{ for: "", label: "Just once" }] }),
});
const FACTS = { choices: [{ for: "", label: "Just once" }, { for: "1h", label: "1 hour" }, { for: "7d", label: "1 week" }, { for: "30d", label: "1 month" },
                          { for: "forever", label: "Until I end it" }],
                lateSeconds: 1800, wide: 10, storeSize: 40, passwords: ["main"], touch: true, touchLabel: "Touch ID" };
const NOTCHED = { panelWidth: 720, notchWidth: 185, notchHeight: 32, menuBarHeight: 37 };

async function open(browser, { pending = [], facts = {}, screen = NOTCHED, refuse = "" } = {}) {
  const page = await browser.newPage({ viewport: { width: 720, height: 520 }, deviceScaleFactor: 2 });
  page.errors = [];
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => page.errors.push(error.message));
  await page.route("**/*", (route) => {
    const name = new URL(route.request().url()).pathname.slice(1);
    return route.fulfill({ path: path.join(__dirname, "../app/ui", name === "notch" ? "notch.html" : name) });
  });
  await page.addInitScript(({ pending, facts, screen, refuse }) => {
    const heard = {}; const calls = (window.calls = []);
    window.queue = pending;
    window.say = (event, payload) => (heard[event] || []).forEach((each) => each({ payload }));
    window.__TAURI__ = {
      event: { listen: async (event, handler) => { (heard[event] ||= []).push(handler); } },
      core: { invoke: async (command, args) => {
        calls.push([command, args]);
        if (command === "notch_geometry") return screen;
        if (command === "notch_facts") return facts;
        if (command === "notch_home") return { keys: 40, unlocked: true };
        if (command === "request_queue") return { pending: window.queue, sending: window.sending || [] };
        if (command === "resolve") {
          await new Promise((done) => setTimeout(done, 60));
          if (refuse) throw refuse;
          window.queue = window.queue.filter((p) => p.id !== args.id);
          return { broker: { pending: window.queue } };
        }
      } },
    };
  }, { pending, facts: { ...FACTS, ...facts }, screen, refuse });
  await page.goto("http://localhost:17817/notch");
  await page.waitForFunction(() => window.calls.some(([name]) => name === "request_queue"))
    .catch((error) => { throw new Error(page.errors.join("; ") || String(error)); });
  return page;
}
const still = async (page) => { await page.waitForTimeout(520); };
const text = (page) => page.locator("#island").innerText();
const view = (page) => page.locator("#island").getAttribute("data-view");
const last = (page, name) => page.evaluate((name) => window.calls.filter(([each]) => each === name).pop()?.[1], name);
async function picture(page, name) {
  if (!PICTURES) return;
  await page.evaluate(() => { document.documentElement.style.background = "#6b7f95"; });
  await page.screenshot({ path: path.join(PICTURES, `${name}.png`) });
}
/** Everything the card holds is inside it, and it is inside the panel. */
async function fits(page, name) {
  const found = await page.evaluate(() => {
    const island = document.getElementById("island").getBoundingClientRect(), out = [];
    for (const el of document.querySelectorAll("#island button, #island input, #island .note, #island .why, #island .name, #island .from span, #island .site, #island .chip, #island .tx-head, #island .tx-lines li, #island .tx-rows dd, #island .tx-note, #island .tx-said")) {
      if (el.closest(".chips.all, .tx.open .tx-rows")) continue;
      const box = el.getBoundingClientRect();
      if (box.left < island.left - 1 || box.right > island.right + 1 || box.bottom > island.bottom + 1) out.push(el.className || el.tagName);
    }
    return { out, height: island.height, width: island.width };
  });
  assert.deepEqual(found.out, [], `${name}: outside the card`);
  assert.ok(found.height <= 480.5, `${name}: ${found.height}px tall`);
  return found;
}

const checks = {
  async "each request says who, from where and why, and fits"(browser) {
    const sizes = {};
    for (let [name, make] of Object.entries(REQUESTS)) {
      const page = await open(browser, { pending: [make()] });
      if (name === "stopped") { assert.equal(await view(page), "pill", "a request nobody waits for does not come out by itself"); await page.locator("#island").click(); }
      await still(page);
      sizes[name] = Math.round((await fits(page, name)).height);
      const words = await text(page);
      if (name === "signed") for (const said of ["Claude Code", "Signed by Anthropic", "~/code/storefront", "maya@example.com", "Post the weekly report", "OPENAI_API_KEY", "Runs node"]) assert.ok(words.includes(said), said);
      if (name === "borrowed") { assert.ok(words.includes("Not verified") && words.includes("SSH") && words.includes("names this site")); assert.ok(!words.includes("(not verified)")); }
      if (name === "risky") { assert.ok(words.includes("This request deletes a user.")); assert.equal(await page.locator(".seg").count(), 0, "a yes to this is for once"); }
      if (name === "mint") for (const said of ["Mints Delulus (0xc264…Ff60) #1", "REGULARS_HOST_KEY", "says: “Mint #1 for Maya", "$5 a day", "Sign and send"]) assert.ok(words.includes(said), said);
      if (name === "mintOver") { assert.ok(words.includes("This would pass your $5 a day.")); assert.equal(await page.locator(".seg").count(), 0); }
      if (name === "theft" || name === "worst") assert.ok(words.includes("97% of the ETH") && await page.locator(".tx-note.bad").count() === 1);
      if (name === "worst") for (const line of REQUESTS.worst().tx.lines) assert.ok(words.includes(line.text), `never left out: ${line.text}`);
      if (REQUESTS[name]().kind === "transact") {
        await picture(page, name);
        await page.locator("[data-txmore]").click(); await still(page);
        await fits(page, `${name}, open`);
        const open_ = await text(page);
        for (const whole of [WALLET, ...REQUESTS[name]().tx.named]) assert.ok(open_.includes(whole), "the whole address");
        assert.ok(open_.includes("can still act differently"));
        name += "-open";
      }
      if (name === "quiet") assert.ok(words.includes("nightly-backup") && words.includes("It gave no reason."));
      await picture(page, name);
      assert.deepEqual(page.errors, []);
      await page.close();
    }
    console.log("  heights:", JSON.stringify(sizes));
  },
  async "allowing answers once, says so, and gives the front back"(browser) {
    const page = await open(browser, { pending: [REQUESTS.signed()] });
    await still(page);
    await page.locator('[data-span="7d"]').click();
    await page.locator("[data-yes]").click();
    await page.waitForFunction(() => document.getElementById("island").dataset.view === "done");
    assert.deepEqual(await last(page, "resolve"), { id: "a1", approve: true, remember: "7d", password: null });
    assert.ok((await text(page)).includes("Claude Code can use OPENAI_API_KEY for 1 week without asking again."));
    await still(page); await picture(page, "done");
    await page.waitForFunction(() => document.getElementById("island").dataset.view === "rest");
    assert.ok(await page.evaluate(() => window.calls.some(([name]) => name === "notch_step_back")));
    assert.equal(await page.evaluate(() => window.calls.filter(([name]) => name === "resolve").length), 1);
    await page.close();
  },
  async "a limit is picked, and the sending is followed to its end"(browser) {
    const page = await open(browser, { pending: [REQUESTS.mint()] });
    await still(page);
    assert.ok((await text(page)).includes("For this one transaction."));
    const before = await page.locator("#island").evaluate((el) => el.offsetHeight);
    await page.locator('[data-span="usd5"]').click(); await still(page);
    assert.ok((await text(page)).includes("again without asking, with other values too, up to $5 a day"));
    assert.equal(await page.locator("#island").evaluate((el) => el.offsetHeight), before, "picking a limit moves nothing");
    await picture(page, "mint-limit");
    await page.locator("[data-yes]").click();
    await page.waitForFunction(() => document.getElementById("island").innerText.includes("Checking it once more"));
    assert.equal((await last(page, "resolve")).remember, "usd5");
    await page.evaluate(() => { window.sending = [{ id: "b1", state: "sent", title: "Sent", line: "Waiting for Base to confirm it." }]; });
    await page.waitForFunction(() => document.getElementById("island").innerText.includes("Waiting for Base"));
    await still(page); await picture(page, "sending");
    await page.evaluate(() => { window.sending = [{ id: "b1", state: "confirmed", over: true, title: "Done", line: "Base has it. The network fee was 0.000002 ETH." }]; });
    await page.waitForFunction(() => document.getElementById("island").innerText.includes("Base has it"));
    await still(page); await picture(page, "sent");
    await page.waitForFunction(() => document.getElementById("island").dataset.view === "rest");
    assert.deepEqual(page.errors, []);
    await page.close();
  },
  async "put away, a sending goes on without the notch, and one that stopped is not a tick"(browser) {
    for (const over of [false, true]) {
      const page = await open(browser, { pending: [REQUESTS.mint()] });
      await still(page);
      await page.locator("[data-yes]").click();
      await page.waitForFunction(() => document.getElementById("island").dataset.view === "done");
      if (over) {
        await page.evaluate(() => { window.sending = [{ id: "b1", state: "stopped", over: true, title: "Not sent", line: "Allowed, but not signed. It would now mint #2." }]; });
        await page.waitForFunction(() => document.getElementById("island").innerText.includes("Not sent"));
        assert.equal(await page.locator(".tick.no").count(), 1);
        await still(page); await picture(page, "stopped-sending");
      }
      await page.locator("[data-away]").click();
      await page.waitForFunction(() => document.getElementById("island").dataset.view === "rest");
      await page.close();
    }
  },
  async "several are answered one after another"(browser) {
    const page = await open(browser, { pending: [REQUESTS.signed(), REQUESTS.site()] });
    await still(page);
    assert.ok((await text(page)).includes("1 of 2"));
    await picture(page, "two");
    await page.locator("[data-no]").click();
    await page.waitForFunction(() => document.getElementById("island").innerText.includes("CLOUDFLARE_API_TOKEN"));
    assert.equal((await last(page, "resolve")).approve, false);
    await page.locator("[data-away]").click();
    await still(page);
    assert.equal(await view(page), "pill", "put away, it waits as a count");
    await picture(page, "pill");
    const rect = (await last(page, "notch_shape")).rect;
    assert.ok(rect.h <= 40 && rect.w < 300, "the pointer is given back around the smaller shape");
    await page.evaluate(() => window.say("passbook://queue", { pending: window.queue }));
    assert.equal(await view(page), "pill", "and does not come out again by itself");
    await page.locator("#island").click();
    assert.equal(await view(page), "card");
    await page.close();
  },
  async "with no Touch ID it asks for the password, and keeps what was typed out of the page after"(browser) {
    const page = await open(browser, { pending: [REQUESTS.signed()], facts: { touch: false } });
    await still(page);
    await page.locator("[data-yes]").click();
    assert.ok((await text(page)).includes("Type your PassBook password"));
    assert.equal(await last(page, "resolve"), undefined);
    await page.locator("[data-pw]").fill("made-up");
    await page.evaluate(() => window.say("passbook://queue", { pending: [...window.queue, { ...window.queue[0], id: "zz" }] }));
    assert.equal(await page.locator("[data-pw]").inputValue(), "made-up", "a refresh does not wipe a half-typed password");
    await still(page); await fits(page, "password"); await picture(page, "password");
    await page.locator("[data-pw]").press("Enter");
    await page.waitForFunction(() => window.calls.some(([name]) => name === "resolve"));
    assert.equal((await last(page, "resolve")).password, "made-up");
    assert.ok(!(await page.content()).includes("made-up"));
    await page.close();
  },
  async "many keys wait for the tick, and a refusal is said on the card"(browser) {
    const page = await open(browser, { pending: [REQUESTS.wide()], refuse: "The vault is locked." });
    await still(page);
    assert.ok(await page.locator("[data-yes]").isDisabled());
    await page.locator("[data-ack]").check();
    await page.locator("[data-yes]").click();
    await page.waitForFunction(() => document.getElementById("island").innerText.includes("The vault is locked."));
    assert.equal(await view(page), "card", "the request still waits");
    await page.locator("[data-keys]").click();
    await still(page); await fits(page, "refused"); await picture(page, "refused");
    await page.close();
  },
  async "it keeps out of the way of PassBook's own window, and leaves when answered there"(browser) {
    const page = await open(browser);
    await page.evaluate(() => window.say("passbook://notch-window", true));
    await page.evaluate((p) => window.say("passbook://queue", { pending: (window.queue = [p]) }), REQUESTS.signed());
    assert.equal(await view(page), "pill");
    await page.evaluate(() => window.say("passbook://notch-window", false));
    assert.equal(await view(page), "card");
    await page.evaluate(() => window.say("passbook://queue", { pending: (window.queue = []) }));
    assert.equal(await view(page), "rest");
    await page.close();
  },
  async "with nothing waiting it is the notch, and says so when pointed at"(browser) {
    const page = await open(browser);
    await still(page);
    assert.deepEqual((await last(page, "notch_shape")).rect, { x: 267.5, y: 0, w: 185, h: 32 });
    await page.evaluate(() => window.say("passbook://notch-hover", true));
    await page.waitForFunction(() => document.getElementById("island").dataset.view === "home");
    assert.ok((await text(page)).includes("Vault open · 40 keys"));
    await still(page); await fits(page, "home"); await picture(page, "home");
    await page.locator("[data-window]").click();
    assert.deepEqual(await last(page, "notch_open_window"), { id: "", span: "" });
    await page.close();
  },
  async "on a display with no notch nothing is there until something waits"(browser) {
    const page = await open(browser, { screen: { panelWidth: 720, notchWidth: 0, notchHeight: 0, menuBarHeight: 24 } });
    await still(page);
    assert.equal((await last(page, "notch_shape")).rect.w, 0, "it takes no clicks from the menu bar");
    assert.equal(await page.locator("#island").evaluate((el) => getComputedStyle(el).opacity), "0");
    await page.evaluate((p) => window.say("passbook://queue", { pending: (window.queue = [p]) }), REQUESTS.site());
    await still(page); await fits(page, "plain display"); await picture(page, "plain");
    await page.close();
  },
};

(async () => {
  const browser = await webkit.launch({ executablePath: process.env.WEBKIT_EXECUTABLE || undefined });
  let failed = 0;
  await Promise.all(Object.entries(checks).map(async ([name, check]) => {
    try { await check(browser); console.log("ok  ", name); } catch (error) { failed++; console.log("FAIL", name, "\n", String(error.stack || error).slice(0, 900)); }
  }));
  await browser.close();
  process.exit(failed ? 1 : 0);
})();
