# Changelog

All notable changes to PassBook are recorded here. Dates are ISO-8601.

## [Unreleased]

## [1.10.106] — 2027-01-01

### On Windows and Linux too, PassBook does not ask you for its own work

macOS tells PassBook which programs its signed app started. Windows and Linux do not, so with a connected app the window's
own balances, account lookups, sign-ins and GitHub pages put up a card for the keys they read.

- **The background service now does that work itself** and hands the window the result. No key's value is in the answer,
  and nobody is asked. Setting up balance alerts works the same way. An agent is asked as before.
- **Only those features.** The service runs a short list of its own commands for this. Showing a key, an export, a backup
  or a push is not on it.
- **A card that says "PassBook" there says "(not verified)"**, since nothing on those systems can prove it.
- **Only a Telegram bot's token is sent to Telegram.** Which key holds it is a setting, and any key named there was sent.

## [1.10.105] — 2027-01-01

### PassBook does not ask you for keys in its own name

PassBook reads your balances every hour. On a very busy Mac, one of those readings put up "passbook-app wants to use this
key" for one key of 47, which looked like something pretending to be PassBook.

- **Its own work never asks.** Balances and their alerts, looking up who owns a key, finding old copies of a replaced
  key, telling your phone a request waits, your GitHub connection and your sign-ins use the keys they need. A key set to
  "never", or kept to another app, workspace or project, is still left out.
- **The hourly check for balance alerts, and the ping to your phone, are known as PassBook's too.** The background service
  runs them, not the window, so with a connected app they would have asked for every key they read.
- **A copy that leaves PassBook is unchanged.** Showing a key, an export, a backup, another computer or a service it is
  pushed to still puts up a card when you set that key to "ask".
- **Nothing else can ask as PassBook.** On a Mac, a program or agent that uses PassBook's name and was not started by the
  signed app is refused with no card, and Activity records it as "not PassBook". A command attached to a key's services
  is not PassBook either, even when the window runs it.
- **The cause:** PassBook knows its own app by looking at which process started which. It ran `ps` for that, again for
  every key, and one of those took 51 seconds and came back with nothing. It now asks macOS directly, once for a request.

## [1.10.104] — 2026-12-26

### The plugin stops asking in the app every time

- **"Always allow" in Claude now works for everyday calls.** Claude keeps checking a tool that is marked destructive, whatever
  you set, and the plugin had one tool for every request, so it had to be marked. `credential_use` now reads, asks and
  creates, without that mark. A request that changes or deletes something goes through the new `credential_change`, which
  has it. The relay looks at each request and sends nothing when it came through the wrong one.
- **Pairing again keeps your longer answers.** A chat with the plugin that was also given a pasted message renamed the
  account's connection, and every "1 week" given before it was lost. A connection now keeps its name.
- PassBook's own card is unchanged: it asks once for a key, and not again for as long as you chose.

### An update is installed at the first quiet moment, not at a lucky one

- **Automatic updates no longer wait for a coincidence.** PassBook replaces itself only while nothing is using it,
  but it looked for that moment once a minute, and then needed a second one right after its download, which it threw
  away when the second was missed. Where agents use keys all day the service is quiet for seconds at a time, so on
  2026-12-26 a published update waited nearly half an hour on such a Mac. The window now tries as soon as the last open
  call ends (it already reads the queue every two seconds), and a downloaded, verified release is kept for up to an hour
  between tries. What it waits for is unchanged: automatic updates on, nobody in PassBook's window, no request
  waiting, and no call or approved command running.

## [1.10.103] — 2026-12-26

### Sign a transaction an agent proposes, without giving it the key

- **A paired agent can propose one transaction on Base** for a key that is a wallet's private key. PassBook tries it on the
  network first and shows what it would really do: what is minted, sent, paid or handed over, to whom, and the fee. You
  sign it with Touch ID or your password. The agent gets the result, never the key or a signed copy.
- **Small daily limits.** On that card, choose $1, $5 or $20 a day. The same agent can then make the same call on the same
  contract without asking, with the network fee counted, for 30 days. End it under Permissions or on the key's page.
- **These ask every time:** ETH sent to a wallet, anything that takes a token or an NFT from you or lets someone else take
  one, a call that carries other calls, and one that does something PassBook cannot read. The card says so.
- **These are refused with no card:** an approval with no limit, a transaction that would fail, and one where two network
  nodes disagree about what it does.
- PassBook checks again right before it signs, under a daily limit too. If the result or who gets it has changed, nothing
  is sent. A wallet sends one transaction at a time, and two nodes have to agree before one counts as done. One
  that is stuck for an hour can be replaced: the next card says which one it takes the place of, and only one of the two
  can ever go through.
- If one that was not confirmed goes through later, the agent hears that before it can send the same thing again.
- What the card shows is the result of trying it. A contract can still act differently once it is sent.
- You answer on your computer, not on a phone: the relay that carries the phone's page also carries the agent's request.
- The plugin and the connector have the new tool, `transaction_send`. An older PassBook says it needs an update.

## [1.10.102] — 2026-12-25

### A request asks once, and never takes your keyboard

- **A new request no longer brings PassBook's window to the front** while you work in something else. Since the notch, a
  request that arrived while PassBook was running showed and focused its window. It now asks in the notch or a banner.
- **Deny ends it.** A balance reading, an account lookup and a scan for old copies ask for their keys on one card. They
  used to ask a second time when any of the keys was guarded, or on a device that seals reads, whether you had pressed
  Deny or Allow. A card nobody answers is not put up again by the same command either.
- For contributors: the test suite can no longer open PassBook or post a banner on the Mac it runs on.

## [1.10.101] — 2026-12-25

### Connect an app once, for every chat

- **PassBook is a plugin for Claude, ChatGPT, Codex and other apps.** Press Add agent and choose Claude. It opens with
  PassBook's name and address filled in: add it, press Connect, tap the number, and use Touch ID. Every chat on that
  account can then ask to use your keys, and none of them pairs again. ChatGPT works the same, with an address to paste.
- **Asking is unchanged.** Agents see the names of your keys, never the keys, and requests come up on the same card.
- **PassBook says who is asking by where the answer goes**, not by the name an app gives itself, and warns you about a
  site it does not know.
- Ending its access in Settings, under Apps, disconnects every chat at once, and the app asks to be connected again.
- Requests from a connected app pass through PassBook's relay, which can read them and their answers, but never a key. A
  message you paste to an agent that can run commands is still sealed end to end.
- Relay: chats that share one connection no longer overwrite each other's waiting requests. A self-hosted relay needs the
  new `passbook_plugin_grants` table from `relay/schema.sql`.

## [1.10.100] — 2026-12-25

### Share one key with an agent

- **Every key has a Share button.** Choose single use, 1 hour, 1 day, 1 week, 1 month or until you end it, then use
  Touch ID. A message is copied. Paste it to your agent and it connects by itself: no keys to pick, no number to tap.
- **The agent never gets the key.** It asks PassBook to make each call, and PassBook puts the key in on this Mac.
- **The message works for one agent, within 15 minutes.** PassBook tells you which agent used it, and you can end its
  access in Settings, under Apps. A site the key has never been sent to is still asked about, and so is a risky request.
- Sharing with an agent you already paired adds the key to what it has.

### A key's settings, laid out again

- **The settings under a key are two clear cards**: who can use it, and about this key. The fields had been landing on
  top of each other. Each now has its name above it and room for its choices, in a wide window or a narrow one.
- **You can see and copy every key, with Touch ID.** Some keys said "guarded" and refused you as well as your agents.
  That word is gone. Where a key is kept to certain sites or commands, its settings say which, and that still holds for
  agents and programs. They still never see it.

### Fixed

- **A yes to one paired agent is no longer a yes to another of the same name.** Two agents that both call themselves
  "Claude Code" shared what you allowed either of them. What you allow now belongs to the one agent you allowed. Agents
  you have already paired will ask once more for what they had a standing yes for.
- **A program on this computer can no longer call itself a paired agent** to use what you allowed that agent.
- Ending an agent's access also ends any standing yes it had.

### PassBook in the notch (Mac)

- **A waiting request comes out of the notch**, or down from the top of a screen without one, over the app you are in and
  without taking the keyboard. It says who is asking, whether PassBook checked who made it, which app and folder it runs
  in, and why. Then the keys, how long, Deny and Allow, on one compact card. Put it away and it waits as a number.
- **Every Allow there is proved as it is in the window**: Touch ID, or your PassBook password.
- **One notch at a time.** While HivemindOS is running, its notch shows these requests and PassBook's stays away. If
  HivemindOS is closed, not installed, or has its notch switched off, PassBook's is the one you see.
- **Closing the window leaves PassBook in the notch.** Command-Q quits. Settings, "PassBook in the notch", turns it off,
  and then closing the window quits as before.
- The notch may list waiting requests and answer one. It cannot reveal, copy, add or change a key.

### Claude Code is recognised in scripts it leaves running

- A script that Claude Code started and left running showed as "Claude Code (not verified)", with no app beside it. Its
  own parent had ended, so walking up from it never reached Claude Code. PassBook now also asks macOS which program it
  holds responsible for the script, and checks that program's signature the same way.

## [1.10.99] — 2026-12-22

### PassBook's own upkeep never asks you for keys

Changing one key in PassBook's window could bring up a card saying "PassBook background scan" wants to use 61 keys.
That was PassBook itself, looking for old copies of the key just replaced, held to the rule for agents.

- **The scan for old copies runs without a card**, whatever the rules for agents say. A key you shut off with "never",
  or limited to another app, workspace or project, stays shut to it. A locked vault is left locked.
- **The scan is no longer given your keys.** PassBook's service makes the salted hashes it searches by, and hands over a
  current value only for a file that holds a real old value of that key. A made-up entry in the scan's record, which any
  program running as you could write, gets nothing; such a copy is reported in `stale.log` and left as it was.
- **Replacing or rotating a key no longer asks for the old value**, or for the other keys you replaced lately.
- Old values remembered before this version are reported, not changed, by the background scan. `passbook stale --fix`
  still changes them.

### Every Allow is proved the same way

The window and HivemindOS's notch followed two rules. The notch asked for Touch ID every time. The window asked only from a
week up, and with Touch ID unavailable (a closed lid) it took even "Until I end it" on a press alone.

- **Every Allow asks for Touch ID**, in the window and from the notch, for any key and any length of time.
- **With no Touch ID, the window asks for your PassBook password.** A device with neither goes by the press, as before.
- **Touch ID says the same sentence** wherever you pressed Allow, and says it rightly for a change to a key and for a
  request that is let through once.

## [1.10.98] — 2026-12-22

### A yes to one AWS request is for that request

Nearly every AWS request goes to one address, so the address does not say what it does. In 1.10.97 that let one yes
cover more than its card said.

- **A yes to one risky AWS request no longer runs another.** Two sent together shared a card: allowing `TagUser` also
  ran `CreateAccessKey`. Each has its own card now, and the yes is for exactly that request.
- **A card can no longer name the wrong action.** A request could say `DescribeInstances` where AWS does not look and
  `TerminateInstances` where it does. PassBook reads the name where AWS reads it, and refuses a request that says two
  or none.
- **Risky actions are asked about every time at every AWS service**, not at nine of them: buying something, making a
  key, handing out a token, changing who has access, running commands on a server. The rest go by a standing yes.
- **More AWS addresses are signed for rightly**: buckets named like a region, private addresses and `api.aws`.

### Also

- `passbook stale` asked right after a rotation waits for the search that rotation started and then answers. It used to
  say "A sweep is already running.", also to `--json`.
- An agent keeps sending a request for 28 seconds while the relay fails, up from 8. The relay's database refused everyone
  for at least 11 seconds at a time on 2026-12-22.

## [1.10.97] — 2026-12-22

### Agents can use AWS keys

AWS never takes a secret key with a request. It takes a signature made with the key, so an agent that could use every
other key was stuck at AWS, and its owner was asked to paste the secret somewhere else.

- **PassBook signs AWS requests on this computer.** The agent names the access key id and the secret, and PassBook sends
  the signature. The secret goes neither to the agent nor to AWS. It works for paired agents, `passbook use` and MCP.
- **Agents already paired learn it by themselves.** The list of keys says how, from a PassBook that can do it.
- **The request card names the action**, such as `CreateRemoteAccessSession`, because one AWS address answers for all.
- **Only AWS's own addresses are signed for**, and the service comes from the address, not from the agent.
- **Services that give out access are asked about every time**: IAM, STS, Secrets Manager, KMS and the like.

### An agent with two of your computers says which one answered

On 2026-12-22 an agent paired with one Mac was given a pairing for another. Before its owner tapped the number, it read
the first Mac's keys and said the tap had gone through. PassBook had connected nothing.

- **An answer says which PassBook it came from** when an agent has more than one, and that the new pairing is still waiting.
- **A pairing that ran out or was declined is reported as that**, not as "connected" because of an older one.
- Chat apps get this with the relay's next update.

## [1.10.96] — 2026-12-22

### An agent sends its request again when the relay fails for a moment

On 2026-12-22 the relay answered two Macs with an error, twice. PassBook looks for requests again every few seconds,
so it recovered by itself. An agent that was sending one just then was told to try again, and it was up to the agent to do so.

- **The agent tries up to five times over about eight seconds.** Each try carries the same id, and the relay keeps one
  request per id, so nothing runs twice.
- **A relay that stays down is still reported**, with the relay's own words.

## [1.10.95] — 2026-12-22

### A long answer reaches a paired agent whole

On 2026-12-22 an agent asked PostHog a question. PostHog put 34 KB of notes before the rows, PassBook cut the answer to the 36 KB its relay carried, and the agent got the notes without the rows. An answer now arrives with everything PassBook reads from a service, which is up to 256 KB.

- **An agent says how long an answer it can read.** One that does not, which is every agent before this version, gets about 110 KB: three times what it got.
- **Chat apps get about 70 KB.** They put the whole answer in the conversation.
- **A relay that is older, or a slow connection, still delivers an answer.** It is the short one, marked as cut, and the request does not run again.
- **The list of keys stays short**, with search for the notes, because an agent reads all of it.

This needs both the relay and PassBook to be updated. With only one of them, answers are as they were.

## [1.10.94] — 2026-12-22

### A paired agent's request never goes quiet

On 2026-12-22 an agent told its owner to allow two requests that were on no screen, and then to restart PassBook for them. Both had been let through by a yes for a week, and both had run. Their answers were too long for the relay and were lost, which 1.10.93 fixes. Looking for every other way a request could end with nothing said found seven more. Each is fixed, with a test.

- **An answer is kept until the agent has it.** PassBook tried for fifteen seconds and gave up. It now tries for as long as the relay keeps the request, about an hour. An answer lost on its way to the agent is read again from PassBook, and the request does not run twice.
- **A restart no longer swallows a request.** One that PassBook had taken when it stopped is answered when it is back: "it did not run, send it again", or "it may have gone through, check first".
- **An agent PassBook does not know is told to pair again.** It used to wait for ever. That includes one ended while the relay could not be reached.
- **The list of paired agents is safe from two writers and from a failed read.** Either could forget an agent that had just been paired.
- **An answer the relay refuses, or that cannot be written as text, is replaced by one that arrives.** Failures of this kind are in `passbook-agents.log`.

### An agent says what is really happening

An agent with no answer yet used to say it was waiting for you to allow the request, whatever the reason. It now asks PassBook, and says which it is: a request is on the screen of a named computer, PassBook there is locked and asking you to sign in, it is working and there is nothing to allow, or that computer is asleep or PassBook is not running there. It asks you to allow something only when a request is really on the screen.

### More time to answer a paired agent

A paired agent's request stays on the screen for almost nine minutes. It was a minute and a half, or three with a phone linked, and less when the agent asked for a short wait.

## [1.10.93] — 2026-12-21

### A paired agent always gets an answer, however long it is

On 2026-12-21 an agent paired with a PassBook of 668 keys asked for their names and never heard back. PassBook's relay carries at most 64 KB at a time, which is about 36 KB of answer. PassBook sent more, the relay refused it, and PassBook counted that as delivered. The agent then told its owner to allow a request that was never on the screen. API responses over that size were lost the same way.

PassBook now makes every answer fit before it sends it. A long list of keys keeps every name and leaves out the notes, and `list_credentials` and `passbook agent keys` take a search that brings the notes back. A long response arrives cut short and marked `truncated`. Anything else too long says so.

## [1.10.92] — 2026-12-21

### The open window shows every waiting request

A request opened on its own card only when a notification had gone out while the window was in the background and the window then came forward. One that arrived with the window already in front changed nothing except a number in the sidebar. So did one that found the cursor in the search box: its single attempt to open was spent and never made again. On 2026-12-20 an agent paired at 18:48:32 UTC sent its first request eighteen seconds later, and it ran out behind the sheet that said the agent was connected.

The window now asks on every read of the queue. A request that has not been on the screen opens as soon as nothing would be lost by it, including over the sheet that says an agent is connected. While a half-typed value, another sheet or the sign-in screen is in the way, a bar over everything says who is asking; pressing it opens the card over what is there, and the card opens by itself when the way clears. A card closed without an answer is not opened again, and the bar stays for it.

### A waiting request no longer depends on a macOS banner

PassBook told its owner about a new request with a macOS notification and nothing else. macOS shows no banner and plays no sound while the display is shared, mirrored or being captured, while a Focus is on, or with notifications off, and PassBook cannot read any of those. On 2026-12-21, with an agent capturing the screen, every banner on two Macs was muted for five hours and every request made in that time expired unanswered with its owner at the keyboard.

A request nobody has looked at now makes the Dock icon bounce and carry the number waiting. If it is still unseen after twelve seconds, the PassBook window is put in front of other apps without being made active, so the keyboard stays where it was. When the request is answered or expires, a window that was hidden or minimised and never touched goes back to that. On Windows and Linux the taskbar button asks for attention.

A paired agent told to wait is now told which computer the request is on. The pairing screen says when its checks keep failing instead of waiting silently.

## [1.10.91] — 2026-12-20

### Reconnect the Mac collector after Restart service

The collector can start before the vault reopens and run without a PassBook connection. Restart service and desktop updates now check the connection after sign-in, wait for active chats, and report whether the collector reconnected. Existing agent pairings stay in place.

## [1.10.90] — 2026-12-20

### Restart the service in Settings and keep paired agents connected through updates

- **Restart service** in Settings → Advanced or Updates works with a stopped or current service. PassBook checks that a new process answers and reports any failure in the window.
- Desktop updates no longer wait on grant records left by completed commands. On Mac, PassBook refreshes the local HivemindOS collector when idle and leaves HivemindOS software updates separate.
- Paired agents can keep listing authorized names when an update replaces the app folder. The service now starts in a stable working directory.

## [1.10.89] — 2026-12-19

### An update you can see, in the sidebar

- When a release is out, a card above Settings says so, with **Install and restart**. Until now the only sign was a small dot on Settings. With automatic updates on it says the release installs when PassBook is idle, and you can still install it now. The × puts it away until PassBook next opens, and Attention keeps it until then. A Linux package, which cannot replace itself, gets **How to update** instead.

### `passbook update` no longer "could not check"

- It reads the release's `latest.json`, the file the app's updater reads, and asks GitHub's API only for a release published without one. The API answers a computer without a GitHub sign-in 60 times an hour, and a Mac running many agents was refused while 1.10.88 was out.

## [1.10.88] — 2026-12-18

### The maker's logo beside "Signed by"

- A card from Claude Code or Codex shows Anthropic's or OpenAI's logo beside "Signed by". It is the one Balances already keeps, fetched from the company's own site, never from a logo service. A card never waits for it: until PassBook has it, the name stands alone.

## [1.10.87] — 2026-12-18

### Your own apps are linked, not asked

- PassBook's own Balances no longer asks for every service key. A read that the signed PassBook app started is its owner's own, and nothing else that uses its name is.
- What the signed HivemindOS app starts reads its connected workspace with no card, the same way the app itself does. The agents it runs are still asked, as is anything outside it that uses the same name.

### No more cards for "every key"

- A `passbook run` that names no keys gets what needs no answer and leaves out the rest, with one line saying how to ask for them by name. The card that listed the whole store, and its red warning, no longer comes from a run like that. `hive-env-run` takes `--only` for the same reason.

### Cards say who made the agent

- A request from Claude Code or Codex says who signed it ("Signed by Anthropic"), checked by the system and not taken from the request. A program that only uses an agent's name says plainly that PassBook could not check it.

### "1 week" means a week for that agent and that key

- A span picked for a guarded key (Cloudflare's, for one) now lets that agent use the key in any command until the span ends. It used to cover only the one command line on the card, so the agent's next command asked again. Its other cards for the same key close with the same answer. A program that only names itself is still held to the command it was allowed, and the key still never comes back as a value.

## [1.10.86] — 2026-12-18

### A connected workspace asks instead of refusing

- `passbook run`, `run_with_credentials` and `proxy_request` no longer refuse every key of a workspace connected to an app with "requires a verified connection". Each one goes to the request card, and only the owner's own answer or a span picked there lets the key through. A standing "always" rule is not that answer, and a refusal the owner set still stands.
- Agents still never receive a connected key's value: `get_credential` and `get_oauth_token` stay closed there, and `passbook check` reports such a key as asked about before each use without opening a request.

### Expired requests leave the screen

- A request whose agent stopped waiting is no longer kept on the card, so a night away no longer leaves a stack to decline one by one. The same agent asking again brings back the same card rather than a new one. A request with Touch ID already raised from the agent's chat stays until it is answered.

## [1.10.85] — 2026-12-18

### Copy with Touch ID on Mac

- Copy asks for fresh device authentication for each key. The signed Mac app can copy from an unlocked connected workspace without giving agents a way to read values. Guarded keys and sealed reads still prohibit copying.
- The copy indicator can expire without disturbing a draft or scroll position.

### See which settings stay readable and why

- Security lists the rule for each readable setting separately from entries that need encryption. Keys and Attention use the same distinction.
- An open vault can repair named unencrypted entries after checking the held key, without changing the sync timestamps or exception rules.

## [1.10.84] — 2026-12-18

- Settings explains when automatic updates run, reflects your current preference and distinguishes the bundled command line from a separate terminal installation.

## [1.10.83] — 2026-12-18

### Automatic updates on Mac

- Each Mac checks for signed releases and updates in the background when idle. Change this in Settings → Updates.
- Old notifications now leave your current view alone. A request answered elsewhere closes quietly.
- Includes the recent live sync, pairing, request delivery and large attachment fixes.

## [1.10.82] — 2026-12-18

- `passbook use` and `credential_use` now support HTTP operations up to 16 MiB, including inline images. `proxy_request` supports a 16 MiB JSON body. PassBook checks the running service before uploading.
- Large attachments stay out of approval records. PassBook checks the attachment against the approved digest before sending it.
- The desktop updater waits for active calls, approvals and credential grants to clear. An older app leaves a newer service running.

## [1.10.81] — 2026-12-18

- Keys shows sync progress while you work. Open the status for the latest
  comparison of shared keys on each connected device.
- Each Mac shows one pairing step at a time. Confirm the four words first,
  then authorize once per Mac. Duplicate discovery no longer creates another prompt.
- Sync now checks the signed snapshot directly. Repeated confirmations keep
  the original pairing and its replay protection.

## [1.10.80] — 2026-12-18

### Requests from local agents

- A local agent using MCP can now send a request to PassBook even when it has no host app connection. You see the usual notification and approval choices. Existing restrictions still apply.
- Evidence Lab can request a local signature for a bee-self-test change. Each approval shows the fingerprint and paths, covers one change and returns only its public signature. The private key stays in PassBook.

### Live sync and a dedicated Requests inbox

- Open PassBook on both devices and compare the four words in Devices if prompted.
  Paired devices with open vaults subscribe to encrypted updates over Tailscale.
  Shared keys keep their access guards. Device-only keys stay local.
- Verified app connections no longer hide the vault’s own pairing identity from sync.
- Requests appear in the sidebar while you edit. A connection failure while returning an
  answer retries the encrypted reply without running the approved action again.
- The keys list keeps your place through refreshes and while loading more rows.

## [1.10.79] — 2026-12-14

### A key can go in a request's body, asked about on the request card

- An agent moving a key to Cloudflare was turned away: Cloudflare takes a secret's value in the request body, and
  PassBook refused any key outside an authentication header, without asking you. Now a key can go in a header or
  the body (never the address). PassBook fills it in itself, so a JSON body stays valid whatever the value holds,
  and removes it from the reply; the agent never sees it.
- It is asked about on the request card like any use. Writing a secret is asked about every time, and that yes is
  not kept. A key the request did not name still cannot be slipped in.

## [1.10.78] — 2026-12-14

### One card for one request

- When an agent asked to use a key at a site the key had not gone to before, PassBook asked twice in a row: first
  whether the agent may use the key and for how long, then, on a second card, whether the key may go to that
  site. The first card now asks both. It names the site, says what Allow does there, and carries the same
  warnings (a request that changes API keys or money is let through once and asked again next time; a key whose
  name does not name the site is flagged). One Allow answers both, and the site is kept for the key.
- A request whose key you already allowed for a while, going to a new site, still asks about the site alone.

## [1.10.77] — 2026-12-14

### Paired agents: told the truth about your vault

- A paired agent's request was told "PassBook is locked" while your vault stood open, so it never reached you.
  PassBook's background service kept a second copy of its own state, in which no vault had ever been opened, and
  the paired-agent requests read that copy. There is now one copy: a request comes to you on the request card
  whenever your vault is open.
- On a Mac with verified connections, the eye on a key said "encrypted and the vault is shut. Sign in" to someone
  already signed in. It now says what happened: the vault is open, and this workspace does not hand values to
  programs, the window's eye included.

## [1.10.76] — 2026-12-14

### Paired agents: a locked vault asks you to sign in, instead of failing

- A paired agent's request that arrived while your vault was locked failed with "PassBook failed on its own side
  (BrokenPipeError ...)" and never reached you. PassBook's background service tried to print "PassBook is locked" to
  an error output nothing reads once the service has started. It now asks you to sign in, as any other request does.
- The service no longer writes to that output at all once it is running, so no other step can fail the same way.

## [1.10.75] — 2026-12-14

### Advent doors: replace, shut or take down a post again on a Mac with verified connections

- The HiveVerse Advent connection now carries every call of the door tool: replace a door's post, shut a door, take
  one down, and read the votes and prize deliveries, beside setting a door and reading the doors. Before, it took
  only set and show, so a door's post could not be replaced from a Mac with verified connections.
- Nothing about its safety changes: every call waits for your yes on its own card, goes only to the world's door
  address and is signed over its exact body. A call on one door must name that door and nothing else. Replacing,
  shutting and taking down are asked about every time; no earlier yes covers them.

### Paired agents: an honest "not connected yet", and a failure that says where

- While a pairing still waits for its number to be tapped, the agent is told plainly it is not connected yet and
  shown the number to give you; only a finished pairing reads as connected.
- When PassBook itself fails on a paired agent's request, the answer says so, with where it failed (never the data),
  and the same line goes to PassBook's agents log, instead of a bare "could not complete this request".

## [1.10.74] — 2026-12-14

### Give an agent access: it uses your keys and never sees them

- A new "Give an agent access" button pairs PassBook with any AI agent:
  Claude, Claude Code, ChatGPT or a cloud agent. Copy one message into the
  agent's chat, then tap the number the agent shows. One wrong tap ends the
  pairing. Confirm with Touch ID or your PassBook password.
- A paired agent sends its requests to this PassBook sealed end to end.
  PassBook makes each call itself, puts the key only in the auth header,
  and sends back the answer. The agent never holds a key, and the relay
  in between can read neither the requests nor the answers.
- Each call goes on the usual request card, named "(paired agent)", with
  the same choices of how long to allow. The Agents list shows every
  paired agent, with End access for each.
- Agents that can run commands use `passbook agent pair`. Claude Code has
  a plugin: `/plugin marketplace add LiamVisionary/passbook`. Chat apps
  that cannot run anything add PassBook as a connector.

### Limit a key to one endpoint

- A key's allowed destinations can now name a method and a path, such as
  `POST api.openai.com/v1/chat/completions`. Calls that create keys,
  change members or webhooks, or move money are asked every time and are
  never remembered.

## [1.10.73] — 2026-12-13

### Approve one-time requests with Touch ID

- On a Mac with Touch ID, you can approve a single request in an unlocked
  workspace with your fingerprint. The one-time approval window also lets
  you choose your PassBook password.
- PassBook now explains when permissions block a request, a workspace is
  locked, or a request has changed. You can tell when to wait and when
  to check your settings.

## [1.10.72] — 2026-12-13

### Faster unlocking for large vaults and clearer messages when a push is blocked

- Fixed a sign-in timeout that could leave the window stuck on “Unlocking…”
  even after the vault opened. PassBook now checks long access histories
  in the background while you work.
- Fixed a case where the background service stopped while you were entering
  your password. PassBook starts it again before submitting your sign-in.
- `passbook push` now explains when a workspace blocks a direct push or an
  approval is pending or declined. It asks you to sign in only when the vault
  is locked.

## [1.10.71] — 2026-12-11

- One updater. Updating the app now moves the background service onto the new
  version in the same press, and the app checks again at every start, so a copy
  installed by hand moves it too. The restart drops the vault's key, which
  lives only in the service's memory, so the app opens the vault again at once
  with this computer's device key: silently where you chose to open it at
  login, otherwise with one Touch ID. Before, the service kept the old code
  until you found the Restart button and signed in again. `passbook broker
  --json` now says which version the running service is.

### An approved request is no longer turned away before it reaches the service

Liam, 2026-12-11, after approving a studio quote that came straight back refused: "We should never have an issue
where it so quickly times out like that. If I fill it in and the request needs to go through, it can't be blocked
before it reaches the studio or wherever it needs to go."

The request went out under urllib's default client name ("Python-urllib/3.x"). Cloudflare refuses that name at its
edge with 403 "error code: 1010", so a request to any workers.dev service was answered by Cloudflare and never reached
the service. The approval was spent on it, and the answer read like the service's own no. Only the Advent door
request named a client, added for the same refusal on 2026-12-10.

- Every request `passbook use`, the app's managed connection and `proxy_request` send now names its client as
  `PassBook` when it names none (`passbook_managed_http.py`, `passbook_grant.py`). One that sets its own
  `User-Agent` keeps it.
- A Cloudflare edge refusal (403 with a body of only `error code: 1006` to `1020`) is answered as
  `ok: false` with "Cloudflare refused this request before it reached the service (error N). The key was not
  rejected.", so nobody reads it as a bad key or the service's decision. A service's own 403 is returned unchanged.
- Tests: `test_every_request_names_its_client_so_an_edge_does_not_refuse_it`,
  `test_an_edge_refusal_is_said_as_one_and_not_as_the_services_answer`, and one line in the grant proxy's test.
  `tests/test_passbook_grant.py`, `test_passbook_managed_authorize.py`, `test_passbook_use_requests.py` and
  `test_passbook_integrations.py` and `test_passbook_run_approval.py`: 157 passed. The whole suite was not finished (the Mac's disk filled while it ran).
- Not changed: an approval given once is still spent when its request is sent, whatever comes back.

## [1.10.70] — 2026-12-11

- A guarded key asked for by a command its guard does not name is asked about
  on PassBook's own key card, not silently withheld. Until now `passbook run`
  started the command without the key and a note ("is guarded and this command
  is not one of its N allowed pattern(s)"), and nobody could say yes, not even
  the owner running it himself. The card is the one every key uses (Allow
  once, an hour, a day, and a week, a month or until ended with Touch ID or a
  passkey) with the command written on it. The span covers that key in that
  exact command; a different command asks again, and the guard is unchanged.

## [1.10.69] — 2026-12-11

### `passbook use` is asked about on the request card, not in a password window

Liam, 2026-12-11, of the window `passbook use` opened since 1.10.64: "it seems to be all duplicate of our other
approval request. But made worse. It doesn't have passkey. It doesn't have the fingerprints ... I need to be able to
approve the agent using whatever it's trying to use for the 1 week, 1 day, whatever ... I don't want to get 5 of these
requests for 5 things he needs to do in Cloudflare", and: "I'm not even getting notifications for this."

A workspace connected to an app refuses `passbook run` and the MCP tools, so an agent working outside that app could
only use `passbook use`, and that had an approval of its own: the vault password, one request at a time, no span, no
notification, nothing in HivemindOS's notch or on a phone.

- A `passbook use` request goes on the same queue as every other use of a key. It is the same card, with **Just
  once**, **1 hour**, **1 week**, **1 month** and **Until I end it**, Touch ID where the window asks for it, a
  notification, and it reaches HivemindOS and a linked phone.
- A yes for a span covers that agent's next requests for the same keys: they run without asking (about half a second
  each, measured). A second request for the same keys while one is open joins it instead of making another card.
- A key's first trip to a site is its own question, once, as it already is for a proxied request, and the yes is kept
  for that key and site.
- A request nobody answered in time stays answerable for 30 minutes, marked as stopped, and a yes given then lets the
  agent's next try through. The command says so instead of "expired".
- A locked vault asks for a sign-in first, in PassBook, and then asks the question.
- What a yes means changed with this, on purpose: it is "this agent may use these keys", once or for the span, where
  the password window approved one exact request. Where a key may be sent is still limited to the sites its owner
  allowed.
- Not loosened: a rule that says "always" does not answer for `passbook use`, only its owner's own answer does; an
  approval is still sealed with the key the service holds, so a record edited on disk is not one; a name PassBook
  cannot prove is kept apart from the real agent's permission; a program that gives no name is allowed once at a time.
- "Answer everything without asking, for a while" on the Permissions page covers these requests too, for as long as
  it is on.
- Many requests under one yes no longer run into "Wait a moment before starting another app authorization": a request
  that has been answered stops counting two minutes later instead of ten.
- The password window is still what a command line or a background service from before this update opens.
- When several requests are waiting, the focused card sits on a stack, says "Request 2 of 5", has previous and next,
  and after an answer shows the next one instead of closing. One that is no longer open offers **Next request**.

- Approved Codex requests continue through temporary database contention while
  waiting for approval, starting the operation, or saving its result.

## [1.10.68] — 2026-12-11

- `passbook use` names the agent that asked instead of calling every caller
  Codex. PassBook proves Claude Code or Codex by the signature of the program
  the request runs under; a name it cannot prove is shown as "(not verified)",
  and a request that names nobody as "A program on this computer". The
  approval window and the record both carry it. Who is allowed what is
  unchanged: the operation is still judged as the `passbook use` path.

## [1.10.67] — 2026-12-10

- Codex retries a temporary approval-database lock once, and browser sync no
  longer holds that database open while waiting for the network.

## [1.10.66] — 2026-12-10

- PassBook identifies itself when sending approved HiveVerse Advent requests so
  Cloudflare accepts the connection.

## [1.10.65] — 2026-12-10

### Codex opens PassBook for approval

Codex can open PassBook directly to review a key request. Choose the workspace,
review what Codex wants to do, and approve once. The request continues after
approval. PassBook also explains when a direct key request needs an approval
instead of telling you to sign in again.

## [1.10.63] — 2026-12-06

### A request for many keys can be allowed from HivemindOS's notch

Liam, 2026-12-06: allowing a request for many keys from the Scout notch took Touch ID, then opened PassBook for its
tick, then asked again: "I don't want anything to pull me out of my flow when I have the Scout notch ... I should be
able to checkbox, press the checkbox there, and then you do the Touch ID from there."

- `passbook://answer` takes `wide=1`: the asking app drew the many-keys warning and the owner ticked it there. Such a
  link asks for Touch ID at once instead of opening the window. Without the mark, a request past `wide_request` (10)
  still opens in the window, so an app that never drew the warning cannot skip it.
- The mark proves nothing on its own; Touch ID is still the proof. Its sentence now leads with how many keys: "let
  Claude Code use 47 keys at once (A_KEY, B_KEY and 45 more) for 1 week".
- A Mac with no Touch ID, or a span the request does not offer, still goes to the window, tick or not.

## [1.10.62] — 2026-12-06

### HivemindOS can use several workspaces, and a workspace can take another's password

Liam, 2026-12-06: "what if i want to connect more than 1 passbook workspace to hivemindos?", and of a workspace with no
password of its own: "ask for a password mandatory with the option to use same password as another account (would
require signing in with that account's password obv)".

- One app can be connected to several workspaces. Approving a second request from HivemindOS adds a connection beside
  the first instead of refusing it. Each keeps its own approvals and its own pause and background switches, and
  disconnecting one leaves the rest. Signed requests name the workspace in `connection`; one that names none is for
  the first connection, as before (docs/MANAGED_PROTOCOL.md, "Several workspaces, and one password for two").
- "Authorize HivemindOS?" marks the workspaces it already has, offers the first it lacks, and no longer locks the
  workspace list once one is connected. A workspace with its own password asks for "<name>'s password"; it never says
  "Create a PassBook password" for one that has one.
- A workspace without a password (a new one, or one made before workspaces had their own) is given a new password, or
  "Same as <workspace>" with that workspace's password. PassBook takes it only once it opens that workspace. They stay
  two keys that open with one password: changing one later leaves the other as it was. The create-workspace form
  offers the same choice, and `passbook profile create --same-as WORKSPACE` does it from the command line.
- A request that names no workspace goes to the first connection still live, so disconnecting the first workspace and
  keeping another does not leave HivemindOS "not connected".
- A new password and its confirmation sit side by side in the authorization window, so it fits PassBook's smallest
  window (860x600) with the password choice shown. It did not fit there before.
- The buttons on the sign-in and create-workspace cards draw at 14px: their `font` shorthand was invalid and dropped.

## [1.10.61] — 2026-12-06

### A key's first trip to a website is a question in PassBook, not a refusal

Liam, 2026-12-05, after an agent's `proxy_request` for the Alchemy keys came back "has no allowed destinations;
bind one with: passbook guard KEY --to <host>" and the agent stopped: "You can request the keys, and then I just
open up Passbook and approve it ... I don't want these blockers."

- A key sent through PassBook (`proxy_request`, the broker's `proxy`) to a host it has not been allowed to go to
  now asks its owner in PassBook's window: "Claude Code wants to send this key to base-mainnet.g.alchemy.com". The
  call waits for the answer, as a key that waits on its owner does.
- Allow keeps that host for that key from now on, the same entry `passbook guard KEY --to HOST` makes, added to
  the hosts already there. It shows on the key's page and comes off there. Each later use still needs the key's
  own permission; only the host question is settled.
- When no word of the key's name is in the site's name (an `OPENAI_API_KEY` going to `collect.example`), the card
  says so in red. A key sent somewhere it does not belong is how it gets stolen.
- Allow takes Touch ID where the Mac has it, as any answer that lasts does: in PassBook's window, and from
  HivemindOS's notch and Alerts, which hand it to PassBook to ask. Touch ID says where the key goes and that the
  yes is kept: "let Claude Code send ALCHEMY_API_KEY to base-mainnet.g.alchemy.com from now on", never "this once".
- An answer that comes after the agent stopped waiting still counts, for 30 minutes: Allow saves the host, and the
  agent's next try goes through. The same question asked twice is one card.
- Nothing is asked when the request would fail anyway (plain http, or another key in it refused), and the
  question is never offered in a chat or on a phone: a yes to a new host is given where the host can be read in
  full. A send cannot be remembered for a span; its yes is already kept, for that key and host only.
- `passbook approve` lists it with its host, and the refusal an agent meets when it cannot be asked names the host
  and says the owner can allow it in PassBook.

## [1.10.60] — 2026-12-05

### "Approve this change?" takes Touch ID, and a passkey

Liam, 2026-12-05: the screen that approves a change to your rules was the one approval with no Touch ID or passkey.
It only ever drew a password box. The service already accepted a passkey for it; nothing above the service sent one.

- Approve now brings up Touch ID on a Mac that has it, as the key approvals do. "Use your password instead" is one
  press away, and a Mac without Touch ID sees the screen as before.
- The service takes Touch ID for a rules change only from a command the signed PassBook app started itself, the same
  check a standing approval given in the window passes. A program that says "Touch ID was done" is refused. This is a
  lower bar than the password: Touch ID rests on the app's code signature, not on something that opens the vault.
- `passbook policy --accept --passkey CREDENTIAL_ID` approves with a passkey, its PRF secret on stdin, the way
  `passbook signin --passkey` takes it. The window offers "Approve with a passkey" where a passkey ceremony can run.
  That is never inside the desktop window today (its web view has no platform authenticator), the same as pairing's
  passkey button.

### The background scan for old copies of keys is started by the service, and says what it is for

- The scan that finds and updates old copies of replaced keys on this device is started by PassBook's service, not by
  the command that noticed it was due. Only a scan the service started itself is shown as "PassBook background scan".
- Its requests, notifications and Touch ID prompt say what the keys are for ("to find and update old copies of
  replaced keys on this device") before naming them. With an older service running, the scan starts as before.

## [1.10.59] — 2026-12-03

### Touch ID comes up as you pick "1 week", not after the agent's next turn

Liam, 2026-12-03: "the one through the Scout notch, when I press 1 week, it usually takes like 5 to 10 seconds before
I get the passkey prompt."

The answer reached Claude Code at once. Touch ID then waited for the agent to take its next turn and run its command
again: Claude Code's transcripts for 2026-12-02 show 1.8 to 7 seconds between the answer and that re-run (once 57).

- PassBook's Claude Code hook now also runs as the question card returns (PostToolUse on AskUserQuestion). A week, a
  month or until-ended opens the request and raises Touch ID right then. The agent's re-run finds the key already
  granted, or joins that same request: one card, one prompt.
- Once, an hour and Don't allow are unchanged: the chat answers those itself, at the re-run.
- The app reads only the waiting requests before it asks for Touch ID (`approve --json`, 0.12 s, in place of the whole
  state, 0.39 s).
- `passbook brief install` (and `passbook update`) add the PostToolUse entry beside the others.

## [1.10.58] — 2026-12-03

### A key's note reaches the agent and its owner before the key is used

2026-12-03: an agent ran `passbook run --only OPENAI_API_KEY,...` for a model-builder trial. The hook's question card
said only "Let Claude Code use OPENAI_API_KEY? For: ...", and Liam answered "1 week" twice on a key whose note says
"Never use where Liam's ChatGPT subscription can do it". The note was in the account record all along, but only
`passbook check` and the MCP listings read it, and the agent had called neither. Liam: "you should always read a note
before accessing the key if there is a note included in it."

- The Claude Code hook stops the first `passbook run` (or PassBook MCP call) in a chat that names a key with a note,
  in every permission mode and whether or not the key would wait on its owner, and shows the agent the note: if the
  job goes against it, stop and tell the owner; if not, run the same command again, which is its acknowledgement.
  Shown once a chat, and again when the note changes. What was shown is remembered as hashes only
  (`hook-notes-read.json` beside the store).
- The owner's question card, and Claude Code's own permission prompt, carry the note ("Your note on KEY: ...").
- `passbook run --only KEY` prints the note on stderr before the command starts, for agents without the hook.
- MCP `run_with_credentials` puts the note in the owner's question and returns it as `notes` with the answer.
- One reader for all of them, `passbook_accounts.notes_for`, which keeps a closed umbrella's note from a project
  outside it, as the MCP listing already did.

## [1.10.57] — 2026-12-03

### Claude Code's MCP calls are asked about with the question card

Liam, 2026-12-02, after 1.10.56: "No card appeared. I got a Passbook macOS notification." Claude Code's desktop app
declined PassBook's MCP form within a second without drawing it (14:21:09 to 14:21:10 that day), so the agent's
`run_with_credentials` waited in PassBook's window and ran out.

- PassBook's Claude Code hook now also stops a call to PassBook's own MCP tools that would wait (`run_with_credentials`,
  `proxy_request`, under whatever name the server has) and has the agent ask with the same question card as
  `passbook run`, then call the tool again with the same arguments.
- **Allow once** and **1 hour** are spent by that chat's MCP call only: the answer is bound to the processes above the
  hook (that chat's Claude Code process) and to the same keys and command. A program outside that chat, or another
  command, sending the same call waits like any request.
- **1 week** (or longer, typed) brings up Touch ID at once, as for `passbook run`.
- `passbook brief install` registers the hook for these tools beside Bash; an install from before keeps one Bash
  entry and gains the MCP one.

## [1.10.56] — 2026-12-02

### "1 week" on the chat's MCP card brings up Touch ID too

Liam, 2026-12-02: "We need to make sure that the MCP card that appears in the chat, if I press 1 week, it also
surfaces the Touch ID."

The card `passbook mcp` draws in a chat offered Allow once and Allow for 1 hour, and nothing longer. A longer
span that did come back from it was quietly granted as once.

- The card now also offers **Allow for 1 week**, **Allow for 1 month** and **Allow until I end it**, each marked
  "(Touch ID)". Picking one grants nothing in the chat: PassBook asks for Touch ID at once for that request and
  span (as 1.10.55 does for the question card), and the agent's call waits and runs once you give it.
- A week, a month or until-ended answered through any chat is never turned into "once" any more: it goes to
  Touch ID or, unanswered, waits in PassBook.

## [1.10.55] — 2026-12-02

### "1 week" in the chat's PassBook question brings up Touch ID at once

Liam, 2026-12-02: "When I press 1 week in the Scout notch for the approval, it does nothing at all. It's supposed
to bring up the Touch ID prompt, but it's not. And I'm not sure it's even giving permission."

It was not giving permission. The notch was showing Claude Code's PassBook question (Allow once, 1 hour, 1 week,
Don't allow). A week is never granted from a chat, so the command that followed queued an ordinary request in
PassBook's window, which waited for another press there and then for Touch ID. Nothing came up where he was
looking. The record shows "1 week" picked four times between 10:42 and 10:53 UTC, and each request ran out.

- A week, a month or "until I end it" picked in that question is now remembered for three minutes. When the same
  agent's command queues the request, PassBook's app is handed it with that span and asks for Touch ID at once:
  "PassBook is trying to let Claude Code use KEY for 1 week". Touch ID grants it; nothing else does. A span typed
  under Other that the request does not offer (for example "2 weeks") is left to the window, as before.
- The request carries the span (`touch_id`), and PassBook's window opens it with that span picked if you answer
  there instead.

### Allowing a key from HivemindOS's notch card asks for Touch ID, in PassBook

The notch also has a card of its own for PassBook's requests, on HivemindOS main and not yet in an installed
HivemindOS (1.1.3 here). It could not have worked either. Three things stood in the way, and any one of them was
enough:

- The notch handed a week to the HivemindOS main window, and the installed HivemindOS app (1.1.3) did not accept
  that hand-off, so nothing opened.
- That app's Touch ID check did not offer the kind of check a key needs, so even the main window could not grant
  longer than an hour.
- Since 1.10.53 the service takes an allow only from PassBook's own window, a phone, or the signed HivemindOS app.
  HivemindOS answers from its collector, which is none of those, so every allow from the notch was refused there,
  Just once included. Tested against the signed interpreter the service runs on: refused from a shell and from a
  process shaped like the collector.

Now:

- **`passbook://answer?id=…&for=…`** asks PassBook to confirm one waiting request. PassBook asks for Touch ID at
  once ("PassBook is trying to let Claude Code use OPENAI_API_KEY for 1 week") and answers it as its own window.
  Any program can open a link, so every allow through it takes Touch ID, Just once included, and one prompt is up
  at a time.
- What a link may not answer opens in the window instead, in focus, with the span picked: a request for more than
  10 keys (its tick is there), a Mac with no Touch ID, or a span the request does not offer. A cancelled prompt
  leaves the request waiting and shows nothing. An allow that Touch ID proved and the service still refused opens
  the window on it.
- An allow given this way while the window is not in front is said back in a notification.
- HivemindOS (its notch and its Alerts) sends Allow through this link once PassBook 1.10.55 is installed; with an
  older PassBook it answers as before. Don't allow still goes straight to PassBook from there.

### A link that only says `passbook://` brings the window forward

HivemindOS opened a bare `passbook://` in three places to "open PassBook", and anyone who types
`open passbook://` sends the same thing. The app read it as an action with no name and refused it: a notice in
the window saying "PassBook does not know how to .", and a minimised window left minimised.

- **`passbook://`, `passbook:` and `passbook:///` now mean "show me PassBook".** The window is restored if it
  was minimised, shown and focused. Nothing is asked, nothing is left waiting and no notice is shown.
- **Every other refusal is as it was.** `passbook://nonsense` is still refused with the same sentence. A link
  with a query and no action (`passbook://?key=K`) is still refused, now in a whole sentence: "That link does not
  say what PassBook should do."

HivemindOS stopped sending the bare link on 2026-12-02, but installed copies keep sending it until their next
update, which is why this is fixed here as well.

Checked on the installed 1.10.51 app: a bare link opened in the background left its window where it was, behind
other apps' windows. Not checked: the fixed app on a screen. The reading of the link is covered by tests; the three
window calls are the same ones the other links have always made.

## [1.10.54] — 2026-12-02

### The key Touch ID opens the vault with is kept by the app, not where any program can fetch it

Liam, 2026-12-02: "The vault key can be fetched from the keychain. Try to devise a solution for that too."

It could. Touch ID in the window rested on a device key the command line had put in the login keychain with
`/usr/bin/security`. An item made that way trusts `security`, so `security find-generic-password -w` printed the
key for any program running as you, with no prompt, and with it and the vault file every credential opened
without the password. `passbook signin --device` did the same in one step. The prompt was a lock on the window.

- **The app makes the key and keeps it.** It is in a login-keychain item the signed PassBook app created, which
  macOS hands to that app and to nothing else without asking for your Mac password. The command line never
  stores it and never looks for it: the app hands it over on stdin for one sign-in, to its own copy of the
  command line and from there to its own service, and to no other program even if one is installed in its place.
- **A Mac set up before is moved over without asking you anything.** When the app starts, or at your next Touch
  ID sign-in, a new key is made, the vault is wrapped under it, and the old key is removed from the vault file and
  forgotten from the keystore. Nothing to type. If the move cannot be made, the vault opens the old way and the
  move is tried again next time.
- **`passbook signin --device` from another program opens nothing** on a Mac moved over: it is told the key is
  kept by the PassBook app. HivemindOS's "unlock PassBook" used that command, so it now shows that message until
  it is changed to open PassBook's window instead.
- **"Open at restart" in the app no longer puts a key in the keystore.** A login agent starts PassBook, which
  opens the vault with the key it keeps and leaves. Whether you turned this on is written inside the keychain
  item beside the key, so starting the app that way on a Mac where it is off opens nothing. What it costs is
  said in the window: after a restart the vault is open with nobody asked. Turning it off keeps Touch ID.
- **Turning Touch ID on for a workspace other than the main one** wrapped the main vault's key, or failed on
  the password. It now uses the workspace you were signing in to.

What this does not do. The key is not bound to your fingerprint: that needs the data-protection keychain, which
a Developer ID app reaches only with a provisioning profile, so the Touch ID prompt is still the app's own.
Another program can delete the item, which costs one typed password. If something copied the old key and the
vault file before this update, removing the old key does not take that copy back: only a new vault key would,
and there is no command for that yet. The keystore is still what `passbook profile trust-device` and
`passbook vault --stay-open on` use from a terminal, for machines with nobody at them, and what a connected
app's background access uses. Linux and Windows have no keychain that knows which program made an item.

## [1.10.53] — 2026-12-02

### An agent cannot answer its own request, and cannot drop its name to avoid being asked

Liam, 2026-12-02: "by default, we have it now set to where the agent has to ask for the key. You're telling me
that in that case, the agent can approve its own request? If so, then we need to be able to fix that."

It could. Whose answer an allow was, and which agent was asking, were both whatever the caller arranged: what it
said about itself, and which process had started it. A command an agent starts in the background and leaves to
the system has no parent in common with the session that asked, so that agent's own `passbook approve`, for any
span, was accepted and written down as yours. And `env -u CLAUDECODE passbook run …` took the agent's name off,
and with it the rule that agents ask. On a Mac this no longer rests on the caller's word:

- **An allow needs proof of you.** It counts when it comes from PassBook's own window, from your phone, or with
  your vault password. "From the window" is the system's word, not the caller's: the answering process has to
  have been started directly by the signed PassBook app. Anything else that runs the same command, an agent
  included, is not the app's child. `passbook unlock`, which opens every key ahead of time, is held to the same.
- **`passbook approve` in a terminal asks for your vault password**, every time. It used to ask only when it could
  tell it was running inside the session that had asked.
- **HivemindOS can still answer for you**, from its notch and its Inbox: a process running under your signed
  HivemindOS app is accepted, as long as it is not an agent's and not the session that asked. HivemindOS makes
  its own check of you first.
- **An agent is known by the program it runs under.** Claude Code and Codex are signed programs, and everything
  one of them runs, runs under it. A command under one is that agent, whatever it says or leaves unsaid.
- **A borrowed name gets nothing of the real agent's.** Something that calls itself Claude Code and is not running
  under it is still asked, shown as "Claude Code (not verified)", and what you allowed the real one does not
  cover it.
- **The record says what proved an answer**: "PassBook window", "HivemindOS", or "owner, with the vault password",
  in place of whatever the caller called itself.
- **The check under all of this had never worked.** PassBook asked macOS whose signed program a caller was, in a
  way macOS could not answer, so every caller was recorded as "unsigned", the signed app included.

What this does not close. A program that leaves an agent's process tree altogether (a job it hands to launchd)
is not under that agent, and is treated as an ordinary program: on a machine where ordinary programs are allowed
without asking, it is not asked. An agent that can drive your screen can still press Allow in the window; Touch ID
guards anything wider or longer than once. An answer given in an agent's own chat is still the chat's word. And
on Linux and Windows, where there is no signature to ask about, the earlier rule stands.

### Pushing a guarded key says what is in the way

- **`passbook push` of a guarded key no longer says the vault is shut.** A guarded key is left out of a plain read
  whatever the reads mode, so `push` could not read it, never asked the broker for it, and told an owner who was
  signed in "encrypted and the vault is shut. Sign in to push it" (2026-12-02, a Cloudflare release token pushed
  to a GitHub environment). Now a push of a guarded key goes through the broker, as `balances` does, and the guard
  decides: pushed if this command is one its owner allowed, refused otherwise with the exact
  `passbook guard KEY --into '…'` line that allows this one push and nothing wider.

## [1.10.52] — 2026-12-02

### Six holes from a review on 2026-12-02, closed

Liam, 2026-12-02: "make sure that there's no other holes by which people can get access to the keys, or the keys
can end up in transcripts or be seen in plain text". A review of 1.10.51 found these, each a way for a program
running as you to reach keys, or to pass as you, without you. None changes how you use PassBook.

- **A password somebody adds to the vault file is not yours.** The three checks that stand for "the owner is here"
  (an answer's password, a change to the rules, pairing a machine) unwrapped a key from `vault.json`, threw it away
  and said yes. That file is yours to write, so a program running as you could add a password of its own, and it
  passed all three. That undid the rules only their owner can change. The key a password, a recovery code or a
  passkey opens now has to be the key the service is holding.
- **A row added to the connections file is nobody's approval.** Connected apps and linked browsers are recorded in
  `passbook-integrations.sqlite3`, and a row was believed as found: one added by hand had the service hand out
  values, or seal a whole workspace to a stranger's key and post it wherever the row said, every fifteen minutes.
  Each row now carries a seal made where your password produced the workspace's key, and is checked with the key
  the service holds. A linked browser's address also has to be HivemindOS's whatever its row says, and this
  machine's own pairing keys are never part of what a browser or a connected app is given, or may write.
  **After this update a connected app or linked browser asks you to approve it once more**, with your password:
  the rows made before it carry no seal.
- **A run's token is the command's own.** The handle a command is given on its keys (`PASSBOOK_GRANT`) also came
  back to whoever asked for the run, who could present it for twelve hours and be handed those keys in plaintext,
  past "Allow once", a guard and sealed reads alike. It no longer comes back, and a command that prints it has
  it filtered out like a key.
- **A copied value leaves the clipboard again.** On a Mac it is marked as a secret for clipboard managers, kept
  off your other devices, and cleared after a minute if nothing else was copied since. Elsewhere it is cleared
  after a minute. While it is there, any program running as you can still read it.
- **The Activity page makes a count a number.** It put a row's key count into the page as it came from the record
  file, so a row carrying markup for its count became part of the page, one click from "open every key for a
  week". And an agent calling itself `constructor` could stop every request card from drawing.
- **The record is checked before it is signed.** PassBook's service signed whatever the access record had become
  when it added a row, so a record rewritten while the vault was open then checked as intact. It now looks first:
  its own last row has to be where it left it, with everything since chained onto it. If not, it writes that into
  the record, ahead of the row it was adding. Rows other programs add are ordinary and raise nothing.

Not closed by this, and waiting on a decision: an agent can still approve its own request by leaving its session's
ancestry, a program running as you can still fetch the vault's key from the keychain where "trust this device" is
on, a command given a key still holds it, `passbook services attach --command` still needs nobody's approval, and
two machines running an older or unpaired collector still hand out their keys.

## [1.10.51] — 2026-12-02

### Allowing an agent for a month settles its other requests

Liam, 2026-12-01: "if I've given an agent the permission to use a key or a set of keys for 1 month, and there are
previous requests for that same key or same set of keys, then those should clear from the request screen. And if
it's the same agent, then they should be granted."

- Any answer that stands for a while (an hour, a week, a month, until you end it), given in the window, a terminal,
  the chat or `passbook unlock`, now goes back over the open requests. The same agent's requests for those keys,
  from another project or another of its commands, are granted on the spot under the span you already set; one
  that asked for more asks only for the rest. Each is written in the record as covered by the earlier answer.
- Another agent's request for the same keys is taken off the screen if it already stopped waiting. It is given
  nothing: its next try asks again. One that a command is still waiting on stays, since clearing it would be a no.
- The answer says what else it settled, in the window ("1 other request for this key was settled too") and in
  `passbook approve` and `passbook unlock`.
- Codex is one agent. Its MCP client calls itself `codex-mcp-client` and its shell commands `codex`, so a month
  given to one was not given to the other. Grants already on disk under the old name still count.

## [1.10.50] — 2026-12-01

### A request you answer late still counts

Liam, 2026-12-01: "by the time I get to it, the request is already bad and the agent already said it timed out."
In two days, 1,634 of the 1,688 requests that reached the window ran out of time, and one task asked 13 times.

- A request to use keys no longer disappears when its agent stops waiting. It stays in PassBook for half an hour,
  marked "stopped waiting at …". Allow it then and the agent's next try with those keys goes through without asking,
  once. A longer span you pick then is a standing grant as usual.
- An agent that asks again while its request is still open joins it: one card, not a new one each try.
- The agent's command waits a minute and a half for you, up from one (three minutes with a phone, as before).
- Agents are told that `no answer in time` means not yet: tell the owner, and run the same command again once they
  allow it. `declined` still means stop.

### Asked in the chat in bypass mode too

Liam, 2026-12-01: "I'm not seeing it in the chat". A Claude Code chat in `bypassPermissions` mode never asked in the
chat: every request went to the window. It now gets the question card (Allow once, 1 hour, 1 week, Don't allow); only
Claude Code's plain permission card, which that mode does not show, is skipped. `dontAsk` still asks in PassBook.

## [1.10.49] — 2026-12-01

### A request for more than 10 keys is drawn in red, and needs a tick and Touch ID

Liam, 2026-12-01: "it's so easy to ignore that. It's not even in red ... have the user tick a checkbox, like a
mandatory checkbox ... they must use their touch ID ... That's a hard requirement."

- A request for more than 10 keys used to be a yellow line under the keys, and only past 20. It is now a red block
  saying how many keys it wants and what a yes hands over, with a tickbox ("I know this is not ordinary…") that Allow
  waits for, in the focused request and on the Permissions page alike.
- Allowing it asks for Touch ID where the Mac has it, for every span, "Just once" included. Where it has none, the
  vault's password is asked for instead, and the broker checks it. The window counts the keys itself from the broker's
  list, so the proof does not depend on what the page drew.
- Such a request is never asked about in the agent's own chat, whatever the chat setting: it waits in PassBook.
- `passbook approve <id> --password-stdin` proves an answer with the vault's password. A password sent with any answer
  is now checked wherever the answer came from; a wrong one is refused and recorded. Before, it was read only when the
  answer came from inside the session that asked.

## [1.10.48] — 2026-12-01

### Pick how long, right in the chat

Liam, 2026-11-30: "we need the duration buttons too man", and the rule to follow: "Like the window".

- When an agent in Claude Code needs a key that waits for you, it now asks with Claude Code's question card:
  "🔑 Let Claude Code use PEXELS_API_KEY? For: …" with **Allow once**, **1 hour**, **1 week** and **Don't allow** (and
  Other, where you can type "a day"). Once, an hour or a day apply straight away. A week or longer is answered in
  PassBook, with Touch ID, the same as in its window. Don't allow runs nothing.
- If the agent doesn't ask, Claude Code's plain card asks instead (Allow once or Deny), now with one short line: "the
  agent never sees the key".
- An Allow given by another program's hook rather than by you (Claude Code lets any PermissionRequest hook answer) is
  now recorded as that after the command has run. 1.10.46 tried to catch it before the command ran, which cannot
  work: Claude Code writes that answer down only afterwards.

## [1.10.47] — 2026-11-30

### The prompt in the chat leads with the key, and "in force" is gone

Liam, 2026-11-30, of Claude Code's prompt: "very ugly"; and "why do i keep seeing 'in force' like what the fuck does
that mean and how will most end users know??"

- Claude Code's prompt now opens with the key: "🔑 PEXELS_API_KEY · once · fetch a photo", then one short line, then
  the command exactly as the agent wrote it. It used to show a line exporting PassBook's ticket, with the ticket on
  screen, and a paragraph Claude Code ran together and cut off. PassBook now matches the Allow to the run by the chat it
  happened in and the command.
- A change to your rules asks "Approve this change?", with Approve and Discard, and lists what changes in words, like
  "Answering in an agent's chat: once, in the chat → never". It used to say "Nothing below is in force until you put
  it in force" and list `chat: once → off`. The command line says approve too.

## [1.10.46] — 2026-11-30

### An Allow that a hook gave is not yours

- 1.10.44's prompt was answered without you on Liam's Mac: Claude Code lets any PermissionRequest hook answer its own
  permission prompt, and HivemindOS's hook allowed the key request by the chat's mode, two seconds after it was raised.
  No prompt was ever shown and the key was used.
- PassBook now reads the chat's transcript when the Allow is spent. Claude Code writes a hook's answer there before the
  command runs. If a hook answered, or the call cannot be found, the request waits in PassBook instead and the record
  says why. An Allow pressed in a hook's own window (HivemindOS's notch) counts as a hook's and is asked again in
  PassBook.
- What a person's own click in the chat looks like before the command runs is not written anywhere, so this catches
  answers that are recorded as a hook's. HivemindOS is changing its chat modes to never answer a PassBook key request.

## [1.10.45] — 2026-11-30

### A presence check asks for nothing

Liam, 2026-11-30: 'i often get "presence check wants to use 582 keys" why? why do my agents often request all my keys
instead of just what they need?'

- `passbook check ONE_KEY` opened every sealed value in the store to answer for one name, so with agents made to ask,
  an agent checking one key sent you a request for all of them. Agents are told to run `passbook check` first, so this
  was the most common request you got. It now opens only the keys it names.
- A key that would wait for you is reported from its name alone ("set; its owner is asked before each use"), with the
  `passbook run --only` that uses it. Nothing is asked and nothing waits: you are asked when the key is used.
- Not fixed here: a background job that runs `hive-env-run` with no key list still asks for everything. That is the
  job's own setting, in HivemindOS.

## [1.10.44] — 2026-11-30

### Claude Code asks for a key in its own chat

Liam, 2026-11-30: "i dont want to always have to open passbook or press a passbook notification."

- When an agent in Claude Code runs `passbook run --only KEY -- <command>` on a key that would wait for you, Claude
  Code shows its own Allow/Deny prompt in that chat, saying which agent and account, which keys and why. Allow runs
  that command once with the key. Before this, nothing showed in the chat. Claude Code in the desktop app declines
  PassBook's MCP form in under a second without drawing it, so the request waited in the window.
- It is a hook in `~/.claude/settings.json`, which `passbook brief install` adds next to your own hooks and
  `passbook brief remove` takes out. It stays quiet in `bypassPermissions` and `dontAsk` modes, which would not show
  you a prompt, and for a command run sooner than anyone could press Allow: those wait in PassBook.
- **An answer in a chat now allows once, and nothing longer.** "Up to 1 hour" and "Any length" are gone; the setting
  is Never or Once (`passbook policy --chat off|once`). An hour or longer is answered in PassBook. Reason: the chat,
  its hooks and the agent's commands run as you, so an agent that set out to cheat could produce a chat answer for
  itself. That was already true of MCP chat answers since 1.10.36, where it could have given itself an hour. Every
  chat answer is recorded, and `passbook policy --chat off` turns them off.

## [1.10.43] — 2026-11-30

### The account asking is easy to see, and every request has a face

Liam, 2026-11-30: "what users always need to be able to quickly see at a glance is, okay, it's Claude Code and it's
this Claude Code account ... not something that they have to kind of strain their eye to read", and "use logos and
agent PFPs if they're available. The same logic that we have in hivemind.os.app/chat for our agents".

- The account sits under the agent's name in a pill with a person icon, in full-strength text; the Claude desktop
  profile is a second pill beside it. An agent that gives no account says "No account given".
- The face is chosen the way HivemindOS's chat chooses it: the agent's own picture (a HivePunk, any NFT agent, an
  upload) zoomed to its face; else the logo of the app it runs in (Claude Code, Codex, Hermes, OpenClaw, Aeon, the same
  tiles HivemindOS uses, `app/ui/marks`); else its initial.
- An agent sends its picture with `PASSBOOK_AGENT_PICTURE=<file>` and its kind with `PASSBOOK_AGENT_KIND` (`hivepunkz`
  frames a HivePunk's chest-up portrait). PNG, JPEG or WebP, checked by its bytes; over 96 KB it is shrunk to 128
  pixels on a Mac and otherwise left out.

## [1.10.42] — 2026-11-30

### A request says who is asking, from which account and from where, and why, at a glance

Liam, 2026-11-30: "it's not just saying Claude Code is asking for access ... say the exact Claude account's email that
is being used, and also to have a timestamp ... and to say the reason why it's requested", and of a request for every
key: "it's a massive wall ... showing a few keys and then saying plus X other keys ... cap it at maybe half of this
height ... the blur fade at the bottom ... once you scroll down, the top gets the blur fade".

- The card leads with the agent, the account it says it is signed in to (Claude desktop gives each session its
  account; the Claude desktop profile, such as `Claude-Second`, is shown beside it), and when it asked. The reason is
  the headline; the command PassBook added to it ("run node") moves to the details, and a request with no reason says
  so.
- Below, what the system reports about the asking process, which an impostor cannot simply claim: the folder it runs
  in, the app it runs under, and a warning when it came in over SSH.
- Five keys show, then "+N more". Opened, the rest scroll in a box about a third of the card high, fading at the
  bottom while there is more below and at the top once scrolled.
- A request for every key in the store (`passbook run` without `--only`) says so in a warning: allowing it hands over
  all of them.

The account is still the agent's own word: a second agent running as you can read the same login. The folder and the
app are what the system reports, and those are the details worth checking.
- No coloured stripe down the side of a card anywhere in the window (Liam: "I don't like ever any accents on the side of
  a card"). The request card is a whole card with a quiet border, rounded corners and a soft shadow; an answered card
  tints all of it. The key list's keyboard row has a thin ring instead of a bar.

## [1.10.41] — 2026-11-30

1.10.40 was built and never published; everything in it is in this release.

### One press answers a request, and the answer is said back before the card leaves

Liam, 2026-11-30: "It seems like I have to press approve twice before the card disappears ... There's no success
[state] for like the permission being granted or anything, and no smooth transition of the card, leaving the view."

- A click on PassBook's window while another app is in front now reaches the button (`accept_first_mouse`). macOS
  used the first click to make the window active, so Allow had to be pressed twice.
- The window no longer repaints while a mouse button is held: a repaint between press and release swapped the button
  out and lost the click.
- After Allow or Don't allow, the card says what now holds ("Allowed: Claude Code can use OPENAI_API_KEY for 1 week
  without asking again", or "Not allowed") with a tick that pops in, for about a second; then the card folds away and
  the list closes over it. The focused card does the same, then shrinks up into the requests page.

### Your Allow in PassBook's window is no longer refused as an agent's

Liam, 2026-11-30: "i pressed approve and got: This answer came from a coding agent's own session, so it was not
accepted." PassBook tells an agent's own answer by the variables a coding agent sets (`CLAUDECODE` and others). The app
had been started from an agent's shell, by the background service or by hand, inherited them, and passed them to every
command it ran, so each Allow its owner pressed was refused as the agent's own.

- The window strips those variables from every command it runs, and the background service no longer passes them to
  the app when it starts it.

### The request a notification was about opens on its own, then goes back into the list

Liam, 2026-11-30, after a notification click opened the whole Permissions page: "I don't know which one is the one
that he was asking me for. Like, that needs to be in primary focus ... once that one is approved, it can animate that
one away and into the view with the rest of the permissions."

- Clicking a request's notification shows that request alone, over the requests page: who is asking, the keys, what
  for, until when it waits, one row of durations, and Allow and Don't allow. The Allow button says the span you picked
  ("Allow for 1 week"). A line says how many other requests are waiting, with a link to all of them.
- Once answered, the card shrinks up and away and the requests page comes clear, with whatever else is waiting.
  Escape, or "See all requests", goes there without answering.
- If the request stops waiting while it is on screen, the card says so and offers Close.

## [1.10.39] — 2026-11-30

### Clicking a request's notification opens the request

Liam, 2026-11-30: "I press on those test notifications and it just opens Passbook. It doesn't open any approval screen
or anything." On a computer the notification plugin never reports a click to the window (only phones get that), so
PassBook came forward on whatever page was last open, with the request three clicks away in Settings, Permissions.

- When the window comes forward after it has announced a request you have not seen, it opens the requests, with the
  waiting one at the top. If the request stopped waiting in the meantime (an agent waits about a minute), it says so
  instead of showing an empty page.

### PassBook notices when macOS has its notifications switched off

The same morning: "Allow notifications" was off for PassBook in System Settings, so macOS took every notification it
posted and showed none, whatever Focus was on. PassBook could not tell: the notification plugin reports permission as
granted on every computer.

- `passbook focus` and the window read macOS's own setting for PassBook. When it is off, the step after sign-in and
  Settings, Permissions say so first, and "Turn on" opens PassBook's page in Notifications.

## [1.10.38] — 2026-11-30

### Requests are announced while PassBook's window is out of sight

Liam, 2026-11-30: "im still not fucking getting the passbook permission requests". Fifteen requests were waiting and
PassBook had posted no notification for twelve hours. The window's page is what notices a request and posts the
notification, every five seconds, and WebKit throttles a page whose window is covered, minimised or started hidden
(as the background service starts it), then suspends it after about five minutes. Measured: in one minute the window
ran no check at all. Earlier the same day it worked only while the window happened to be in view.

- The window's page is no longer throttled or suspended when it is out of sight (`background_throttling` disabled on
  the main window; macOS 14 and later). A request is announced within five seconds whether or not the window is
  showing.

### Agents are shown your note on a key when they are about to use it

Liam, 2026-11-29: an agent saved "never use where Liam's ChatGPT subscription can do it; API bills per call" on
`OPENAI_API_KEY`. The note was kept, but an agent could read it only through `list_accounts`, which says it is for
finding which account to sign in to, so an agent about to spend money with the key had no reason to look.

- **`list_credentials` and `check_credentials` carry the note** beside the key's name: the note only, never the
  account's email. The MCP server's instructions and both tools' descriptions tell an agent to read and follow it.
- A key under a closed umbrella does not show its note to a caller outside that umbrella, the same as its group.
- `record_account`, `passbook account set --note` and the key's page in the window describe the note as what it
  is: one line every agent is shown beside the key.
- A note is advice for an agent, not a rule the broker enforces. The rules that keep a key from an agent are
  unchanged.

### PassBook tells you when a Focus mode would hide its requests, and opens the setting that fixes it

Liam, 2026-11-29, after a Work Focus had silently hidden a hundred requests: "when users are setting up passkey on a
device with a do not disturb feature, its worth it to guide them or even better to have buttons for them to do it
during the setup for do not disturb/work mode allowancce".

- Right after you sign in (and after the Touch ID offer), if anything would hide an agent's request, a step says what:
  PassBook's notifications being off, a Focus mode that is on now and silences PassBook, and the other modes that
  would. "Turn on" asks for notification permission, or opens PassBook's notification settings when macOS will not ask
  again. "Open Focus settings" opens Focus in System Settings, with one line saying where to add PassBook. "Check
  again" reads it again. Seen once for a given set of problems; it comes back only when something new would hide a
  request.
- The same is always under Settings, Permissions, "Whether requests reach you".
- `passbook focus` says it at a terminal (`--json` for a program, `--open focus|notifications` for the settings page).
- It reads macOS's own Focus settings and never writes them: there is no supported way for an app to add itself to a
  Focus mode. A mode macOS's files do not describe clearly is reported as "cannot tell", never guessed.
- On Windows there is nothing PassBook can read, so Settings shows a button to the Do Not Disturb settings instead.
  Linux shows only whether notifications are on.
  nothing in the environment asks for PassBook to run differently. So the service holding the key runs code no
  program of yours can edit, and the window signs in to it without a restart. A checkout runs its own, as before.

What this does not close: a program trying hard can listen, hand the socket to a second process, and turn itself
into a real service, so that for a moment the process the system names passes every check. That is a deliberate
race, not a replacement. Closing it needs the system's help (a socket only root can write, or a service that is a
signed program rather than an interpreter). The command in your terminal is not checked: its own files are yours
to change, which is the larger hole, and `passbook harden` is what closes that. Windows is not checked yet.

## [1.10.37] — 2026-11-29

### A chat that declines PassBook's question by itself is no longer taken as your answer

Liam, 2026-11-29: "All my agents are asking me if I got the prompt and if I approved it ... but I'm not getting
anything. Not in the chats, not notifications, nothing." PassBook's record showed six questions asked in an agent's
chat and each "declined in the agent's chat" within the same second. Claude Code in the desktop app says it can show
these questions, then declined them without drawing them, and PassBook recorded each as the owner's no.

- An answer from a chat that comes back in under two seconds is not taken as the owner's, yes or no: nobody reads
  the question and presses a button that fast. The request waits in PassBook instead, where the window, a phone or
  a host app answers it, and that chat is not asked again while it is connected.

The same evening the notifications had a cause outside PassBook: they were all delivered (100 that day), and a Work
Focus that lets no app through put every one silently into Notification Center.

### The window gives your password only to the service the app runs

Signing in hands the vault's password to whatever answers on PassBook's socket, `~/.hivemindos/broker.sock`, a file
in your home folder. Any program running as you could take its place and receive the password. Once the window ran
its own sealed command line (below), that socket was the easiest way left to the password (found in a review,
2026-11-29).

- **The app's command line checks who is listening before it sends a secret**: a password, a recovery code, a
  passkey's secret, values to seal. The process holding the socket has to be the app's own interpreter, by the path
  the system reports for it, started as this store's service, and started the way the app starts it (its modules
  from inside the app only; nothing that adds code to an interpreter; none of PassBook's switches that turn its
  own checks off). Anything else gets nothing, and the window offers **Restart the service from PassBook**.
- **A service started from the terminal is the app's, when the app is installed.** `passbook broker start` (and
  everything that starts the service for you) runs the installed app's service when it is at least as new and

### The app's interpreter reads no compiled code from outside the app

The app ran its interpreter with a bytecode cache in `~/.cache/passbook/pycache`, and the service it started
inherited it. Python runs a compiled file from there when its header matches the source's size and time, and both
are readable by anyone. So any program running as you could leave a compiled `passbook_vault` there and it would
run inside the window's command line and the service, with your password passing through. It was tried against
this release's interpreter on 2026-11-29 and it ran.

- No cache folder. The app's interpreter never writes compiled code, and reads only what was compiled when the
  app was built: every module, hash-checked against its source, sealed inside the app. The release checks that it
  is there.
- Faster than compiling on each start would be: about 380 ms a command against 720.
- The Windows shims that run the app's copy from a terminal had the same cache under `%TEMP%`. Gone the same way.

### A new vault password is at least twelve characters, and a vault password can be changed

The floor was eight characters and nothing else, so `password` was a vault password. And once one was chosen,
nothing could change it: the vault could rewrap its key under a new password and no command or screen asked it to.

- **Twelve characters, and not one of the handful anybody tries first**: a common word with a year on the end, one
  key repeated, a run along the keyboard, only digits. Nothing about capitals, digits or symbols. Whoever gets a copy
  of the store pays for length, and three or four unrelated words is long.
- **It is the vault's rule, said the same everywhere a password is chosen**: `passbook signin` on a new machine,
  `passbook secure`, a new profile or workspace, a connection HivemindOS sets up, and the window. In a terminal it
  is said after the first typing, not after the second.
- **`passbook password` changes it**, and so does Settings → Encryption → "Change the vault password…". It takes the
  password the vault has now. Nothing is re-encrypted, nobody is signed out, and a passkey, this device and the
  recovery code keep working. It is this machine's password; another machine keeps its own.
- **A vault from before still opens.** Signing in with a password that would not be accepted today says so, in one
  line in a terminal and on the Encryption page in the window, with the way to change it.
- **An export's passphrase has the same floor of twelve.** An export is the copy made to leave the machine. One
  made with a shorter passphrase still imports.

This refuses the obvious. It does not measure strength, and a password it accepts can still be a poor one.

### A key you declined is no longer reported as a locked vault

Seen on Liam's Mac on 2026-11-29, the day agents were first made to ask. He declined a request, and `passbook run`
told the agent "In the store but encrypted, and not readable here … Sign in to read them". The vault was open. An
agent repeats that to its owner as a request to sign in, which is the mistake the brief exists to prevent, now caused
by the feature itself.

- `passbook run` says what the owner answered: "Not allowed: KEY: its owner did not allow it" or "… did not answer
  in time", and runs without the key. Nothing about signing in. When a whole store was asked for, it is one line, not
  one per key.
- It was already right for a key that is not encrypted, and for a store that seals reads. This was the third path:
  an encrypted key on a machine whose reads are open, where the broker's answer came back as values and nothing else.

### An agent whose command runs in the background could still approve its own request

Found on 2026-11-29 on Liam's Mac, minutes after "agents ask first" was switched on for real. The check that shipped
in 1.10.36 tells an answer from the session that asked by ancestry: which process started which. A request started
the way agents start anything slow, `( passbook run … & )`, is left with no parent, so nothing tied it to the agent,
and that agent's next command, `passbook approve <id>`, was accepted. The command ran holding the key.

- **An answer from inside a coding agent is refused, whatever its ancestry.** `passbook approve` and `passbook unlock`
  say when they are running inside one (the same signs that make an agent ask: Claude Code, Codex, Cursor, Gemini
  CLI, `PASSBOOK_AGENT`), and the broker refuses the approval and records it. Declining is still accepted. A person
  at a terminal inside one is asked for the vault password, as before. Ancestry is still checked, for the caller that
  does not say what it is.
- **An agent cannot switch the asking off.** `passbook policy --mode always`, `--chat` to a looser setting,
  `--reads open` and `passbook approved --add / --everyone` are refused when they run inside a coding agent with no
  person at a terminal. Tightening is never refused.

Still true: both rest on what a command says about where it is running, so an agent that strips those variables
(`env -u CLAUDECODE …`) and also leaves its ancestry is not caught, and the policy is a file its owner's programs can
write. This closes what an agent does when it is trying to be helpful, which is what happened.

### The app runs its own command line, on its own Python

Liam, 2026-11-29, asked whether the app should carry its own runtime: "whatever is best for longterm", then "now do
the app's own runtime". The window types the vault's password into the command line it starts, and reads revealed
values back from it. On macOS and Linux that was the `passbook` in your home folder, then one on PATH, then the
app's copy run by whichever `python3` was found. Any program running as you can replace all three.

- **Every release carries an interpreter, and the window runs nothing else.** The app's own copy of the command
  line, on a Python inside the app: pinned by hash, cut down to what PassBook uses, about 40 MB on disk. It is
  inside the signed app, which macOS does not let another program change without asking you.
- **Nothing around the app can add code to it.** Python's own switches (`PYTHONPATH`, `PYTHONSTARTUP`), the
  loader's (`DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`), a file named like a standard module in the folder the app was
  started from, your own site-packages: none of them reaches the interpreter, or the service it starts. In a
  release, PassBook's own environment switches do not either.
- **The window's command line is always the app's version.** The Updates page says so. A `passbook` you installed
  for the terminal is a separate copy, updated with `passbook update` as before, and agents use that one.
- **`cryptography` is pinned by version and hash** for every platform's build (`scripts/runtime-requirements.txt`).
  It was resolved afresh at each release, as `>=41`, into the program that holds the vault's key.
- **An Intel Mac gets `cryptography` 48.0.1; the others get 50.0.2.** `cryptography` 49 stopped publishing Intel
  macOS wheels, so 48.0.1 is the newest there is for one. What it lacks is 50.0.0's fix for CVE-2026-69247, in
  PKCS#7 decryption, which PassBook does not call, and the newer OpenSSL that 50.0.x bundles. The first build of
  this release stopped on the missing wheel, and on Linux on a link inside the interpreter's archive; both are
  fixed, and the Linux app no longer carries a second, unused 66 MB copy of the Python library.
- **On Windows** the app already carried an interpreter and used it only when nothing else was installed. It uses
  its own first now, like the others.

Checked on this Mac's architecture: the staged interpreter set up a vault, signed in, ran the service and a
command holding a key, wrote nothing into the app's folders, and did not import a planted `json.py` from the
current folder. The release build starts each interpreter where its runner can (the Intel one under Rosetta), and
checks the Mac app's signature covers it. Not checked by a build: Apple's notarisation of the interpreter inside the
app, and the window itself running on it.

### The rules can be changed only by you

Liam, 2026-11-29, choosing what to build next from the two things the review left open: "Owner-proof policy". Which
keys are guarded, whether agents ask, whether values are handed out at all, is a file in your home folder, and the
service read it afresh for every request. Anything running as you could rewrite it, or delete it, which reads as
"allow everything". Earlier fixes made the command refuse when it could tell an agent was running it. That is the
command being honest; this does not depend on anybody's honesty.

- **While the vault is open, the service enforces its own sealed copy of the rules**, kept in memory from sign-in
  and on disk under a key made from the vault's key (`passbook_rules.py`). Rewriting the policy file, deleting it,
  or deleting the sealed copy changes nothing that is enforced. Tested against a real vault and service.
- **A command's change waits for you.** It is put in force with the vault's password, a passkey or the recovery
  code. What a caller says about itself counts for nothing.
- **In the window: "Confirm it is you", once.** It shows what would change and asks for the password. For fifteen
  minutes after, changes you make in the window go into force without asking; a change somebody else made is
  still shown, and then takes one press. Decide later keeps it on the Attention page.
- **In a terminal** the command asks for the password and puts its change in force. `passbook policy --accept`
  and `--discard` decide one that is waiting.
- **An agent's `passbook guard` or `passbook policy` is saved and says it is waiting.** It is not in force.
- **Standing approvals are the service's too.** A row added to `passbook-sessions.json` by anything else is
  ignored while the vault is open.

Not done by this, and said in the README: nothing is enforced from the sealed copy while the vault is locked;
removing the sealed copy makes the next sign-in take the policy file as the rules, and Activity says so; a machine
set to open its own vault gives the same key to anything running as you.

### Keys travel only between paired machines, sealed to each

Liam, 2026-11-29, asked how sync should work after a review found how it did: "Paired only". Until now every key
without a guard was posted in plaintext, over http, to any machine on the tailnet that accepted a connection on a
collector port (8787 is also where `wrangler dev` listens), and read back from any of them, with the timestamp the
other side claimed. Nothing checked who was answering. One device on a tailnet could read every such key and plant
its own, including PassBook's record of the shell commands that push a key to its services. Measured against a
bare listener: `{"entries": {"DEMO_API_KEY": "sk-demo…"}}`, with no credential of any kind on the request.

- **Every key that leaves is sealed to a machine you paired.** The envelope that carried guarded keys between
  paired machines carries the rest too, as plain keys: encrypted to the other machine's key, signed by this one,
  taken by the rules sync always kept (newer wins, an undated value here is left alone, a removed key stays
  removed, nothing from the future). A guarded key still arrives guarded.
- **A machine that is not paired gets nothing, and nothing is taken from it.** The Devices page says "Not paired"
  on its row, with the Pair button that was already there. Pairing is one press on each machine and four words
  that match.
- **`passbook add` posts nothing.** The broker seals the new key for the paired machines and each takes it at its
  next pass, about ten minutes, or at once with Sync now. The window says "Sealed for your paired device".
- **`passbook sync` only carries envelopes.** `--conflict`, `--push-missing`, `--retry-pending` and `--repair`
  steered the plaintext sync; they are accepted and do nothing. What the old sync still owed a machine is dropped.
- **A vault is no longer started on values fetched from the network.** A machine with encrypted values and no vault
  used to ask the tailnet for them in plaintext and seal whatever came back. It says what is wrong and points at a
  backup.
- **The collector is told.** PassBook writes `passbook-sync.json` beside the store. HivemindOS's collector, from the
  matching change there, then serves no value in plaintext to a machine that asks, writes none it is posted, and
  posts none: only the sealed envelopes and the names.

What you have to do: update PassBook on every machine, and pair the ones that should share keys. A machine still on
an older PassBook keeps serving its unguarded keys in plaintext to whatever asks, until it is updated. Sync needs
the vault: a machine exchanges keys while it is signed in.

### The access record notices rows that were cut

`passbook access --verify` checked that the rows agree with each other. The hashes are plain SHA-256, so anything
that could write the file could drop the newest rows, or remove one and redo every hash after it, and the check
passed (measured: both). SECURITY.md has always listed that as something PassBook answers for.

- The signed-in service now keeps a head beside the record: the hash of the last row it wrote, with a MAC under a
  key derived from the vault's data key. A record that no longer holds that row has been cut or rewritten, and
  nothing without the key can make a head that says otherwise. Verify reports it, and at sign-in a record changed
  while nobody was signed in is written into the record itself.
- With the vault locked the check is reported as not made, never as passed.
- Not caught: an older record put back together with the head that went with it, after the service restarts. Both
  were genuine once. While the service runs it remembers the newest head and notices the swap.

### Smaller things from the same review

- **The actions that build and sign a release are named by commit, not by tag.** The release workflow holds the
  update-signing key; a moved tag would have run somebody else's code beside it. A test fails if a tag comes back,
  and docs/SIGNING.md says how to take a newer version on purpose.
- **A sign-in's callback listens on this machine only.** `passbook oauth connect` bound every network interface
  while it waited and turned away callers that were not local. It binds `127.0.0.1` and `::1` by name now, and a
  request that is not this login's answer no longer ends the wait.

## [1.10.36] — 2026-11-29

### Agents ask before they use a key, and you choose how long the answer stands

Liam, 2026-11-29: "even when I'm signed in, then they kind of just go ahead and use the keys as they want. But is it
possible also to have an option where they have to ask for the keys ... presented in whichever AI chat in a smart
formatted way, like a card ... approve for 1 week, approve for a month, approve forever, or approve until access
revoked."

- **Coding agents can be made to ask, and nothing else is.** Settings → Permissions → Coding agents → Ask me first,
  or `passbook policy --app @agents --mode ask`. A nightly job and your own programs keep working. An agent is known
  by what its runtime sets (Claude Code, Codex, Cursor, Gemini CLI), by calling over MCP, or by `PASSBOOK_AGENT`.
  The old way to do this was `ask` for every caller, which asked a 3am job and so was never left on.
- **The answer is a span you choose.** Just once, 1 hour, 1 week, 1 month, or until you end it. A request used to be
  allowed once or for an hour, and an unlock could not outlast a week. A longer grant is for one agent and the keys
  it asked for, never for everything, and it follows the agent whatever its commands call themselves.
- **The request is a card.** In PassBook's window: who is asking, the keys, what for, one row of spans, Allow and
  Don't allow. What you allowed is listed under "Allowed without asking" with an End button on each row. A week or
  longer asks for Touch ID where the Mac has it.
- **The card appears in the agent's own chat where the chat can draw one.** `passbook mcp` asks the chat program to
  show the question (MCP elicitation), so it is answered beside the conversation that caused it. What a chat answer
  may grant is your setting: never, once or an hour (the default), or any length. A guarded key is never asked about
  in chat. A chat that cannot draw it changes nothing.
- **A run that is waiting says so.** `passbook run` prints what it is waiting for instead of sitting silent.
- `passbook approve --json` and `--by <surface>`, and `wait`, `choices`, `agent` and `asker` on each waiting request,
  so a host app can show the same card and offer the same spans.

### The program that asked can no longer answer its own request

Found while building the above, and true since `ask` existed: `passbook approve <id>` was accepted from anything that
could reach the broker, and the thing best placed to do that is the agent that is waiting. `passbook approve` printed
the command. Every older test in the suite asks and answers from one process.

- An approval from inside the session that asked is refused and recorded (`passbook_lineage.py`: which process
  started which, read from the kernel). So is a `passbook unlock` from a session that was made to ask. Declining is
  always accepted. The window, a phone, a host app and your own terminal are outside that session and answer as
  before. At a terminal inside it, `passbook approve` asks for the vault password, typed there.
- A span that could not be granted (`--for "a while"`) marked the request approved and then failed to remember it.
  It is refused before anything is decided, and the request keeps waiting.
- A command that was allowed to run holding a key was asked a second time when it read that key through the library.

Not closed, and said in the README: an agent that hides what it is is not asked, a program that sets out to cheat can
leave its own ancestry, and a key that is not encrypted can be read from the file without asking anyone. Windows has
no ancestry check yet, so an answer there is accepted from anywhere, as before.

### `run_with_credentials` over MCP gave up after two seconds

It waited for the broker as long as a status call does. Any command that ran longer came back as "the broker did not
answer" while it was still running, and a key set to `ask` could not be used through MCP at all. It now waits for the
command's own time plus the time a person has to answer.

### Five ways a key or the window could be reached by somebody else, closed

Liam, 2026-11-29, asking for the code to be vetted: "we have to make sure that there is no possible way that any data
can be taken or stolen". The review found nine things. These are the five that needed no decision from him. Nothing
here changes what a person sees or does.

- **The window can no longer be answered by another program.** The window opens `http://localhost:17817`, and
  `localhost` is two addresses. PassBook held `127.0.0.1` and not `::1`, which is the one a page loader tries first
  (measured: curl, Python and Apple's URLSession, ten times in ten). Any program on the machine, another account's or
  a container's included, could hold `[::1]:17817` and have its page drawn in the PassBook window, with every command
  the window may call and a sign-in form that looked like ours. PassBook now takes a port only when it holds both
  addresses. Checked by running the app beside a listener on `::1`: the app moved to the next port and the listener
  was never asked for anything.
- **Commands are granted to the window's own port.** The grant was `http://localhost:*`: any page on any local port,
  had it ever been loaded in the window. It is made at launch now, for the one port in use, and the window refuses to
  go to any other address.
- **The window's page says what may run in it.** A Content-Security-Policy: only PassBook's own scripts run, and the
  page can load from and talk to nothing but itself. No text drawn in the window was found to run as script; this is
  for the day one does.
- **`proxy_request` no longer follows a redirect.** A key is bound to the hosts its owner named, and that was checked
  on the address the caller gave. A redirect from that host then carried the same `Authorization` header to wherever
  it pointed, plain http included. The redirect now comes back as its status and `Location`, as the standard already
  required of `--capture`.
- **A key for the macOS keychain is no longer an argument.** `security add-generic-password -w <key>` showed the key
  that opens the vault to every account on the machine through `ps` while it ran. It goes on stdin (`security -i`),
  for the device factor, standing access and the old v1 sealing key alike.
- **Windows: PassBook checks whose pipe it is talking to.** A pipe's name can be worked out by anyone and is shared by
  the whole machine, so another account could create it first and be sent the vault password at the next sign-in. The
  broker now refuses to start on a name somebody else holds, and a client checks the pipe's owner before it writes
  anything, and no longer lets the other end act as it.
- **The app's Python cache is private, and it will not run a command line another account could have replaced.** On
  Linux the cache was in `/tmp`, where another account could leave compiled code for the app to run. It is under
  `~/.cache/passbook` now, closed to everyone else.

Not fixed by this, and still true: a program running as you can replace your own `~/.local/bin/passbook`, which the
window pipes the vault password to. Closing that means the app carrying its own runtime on every platform.

## [1.10.35] — 2026-11-28

### Pair your devices from the Devices page, with one press and four matching words

Liam, 2026-11-28: "i really hope the UI has a very simple, easy, intutitive way to do this since most users wont want
to use command line". Pairing two devices took a code and a fingerprint typed across, in a terminal, both ways. Now:

- **Pair on the device's row.** Each device's PassBook keeps a public card: its pairing code and fingerprint, which
  devices it is paired with, and whom it asks to pair back. The collector serves it as `guardSync`, and the Devices
  page reads it with the sync check. A device you are not paired with has a **Pair** button.
- **Four matching words, checked before anything is paired.** Each device shows four words on the other's row,
  made from both fingerprints (`pair_words`), before either side pairs. Pair asks you to open PassBook on the other
  device and go ahead only if this device's row there shows the same words. A card swapped on the other device's
  collector cannot show the same words on both screens, so it is caught before the password is typed and before any
  guarded key is sealed to it.
- **The other device is asked.** After you pair, the other device's Devices page (and Attention) shows "*this device*
  asks to pair with this device" with those words, and one **Confirm**. Its guarded keys are sealed for the new pair
  at once (Sync now), not at the next ten-minute pass.
- **Confirmed with this vault's password.** A program running as you can press a button but does not know the
  password, so it cannot pair a device of its own. The desktop window's Touch ID opens the device factor, which any
  such program can open too, so it is not offered for this. A passkey is accepted (`pair add --passkey`), where its
  ceremony can run.
- **Paired** rows say so, with **Unpair**. A device whose PassBook is older than this says it needs updating there.
- `passbook sync --status --json` carries `pairing` (this device's fingerprint) and a `pairing` object on each device
  row. `passbook pair add`/`remove` take `--json`; a failure's reason goes to stderr, where the window reads it.

### Fixed: a guard set before guards were dated now reaches a paired device

Every guard on the NYC Mac predated guard dates, so each envelope said the guard was set at time 0. The M2 then kept
all 19 keys as "unguarded here since" and went on serving them in plaintext. Where a device never decided anything
about a key (no guard, no dated change), an undated guard is now taken, toward guarded. A cleared guard there stays
cleared, and two different undated rules keep each device's own. `RULES` now goes into each envelope's digest, so
this release issues every envelope afresh. A device that took an envelope under older rules reads it once more
under these, whichever of the two devices updates first.

## [1.10.34] — 2026-11-28

### Guarded keys travel between your paired machines, sealed to each and still guarded

Liam, 2026-11-28: "i designed passbook to keep keys in sync", then "Yes, build it". A guarded key may not leave its
machine as plaintext (1.10.33), which left his two Macs out of step on exactly the keys that matter most. Now:

- **`passbook pair`** (`code`, `add`, `list`, `remove`). Run `passbook pair code` on each machine and
  `passbook pair add CODE --fingerprint …` on the other, both ways. Adding asks for this vault's password (or
  `--recovery`). A process running as the owner can approve a broker request, but it does not know the password, so
  it cannot pair a device of its own and have every guarded key sealed to it. `add` lists the guarded keys that will
  go to that machine.
- **Sealed to the machine, signed by this one.** On each `passbook sync --apply` (the collector runs it every ten
  minutes) the broker seals every guarded key whose reach is `tailnet` to each paired machine. That is an ephemeral
  X25519 exchange with HKDF and AES-GCM, signed with Ed25519, as `passbook link` seals a grant. The collector serves
  only the ciphertext, as `guardedFor` beside the values.
- **Opened only in the broker.** This machine's guard-sync keys and its paired machines are store keys sealed under
  the vault's data key (`PASSBOOK_GUARD_SYNC_DEVICE`, `PASSBOOK_GUARD_SYNC_PEERS`), and only the guard-sync steps can
  read or write them:
  - every other door (a request, `passbook run`, a proxy, a standing read) leaves them out;
  - `seal_values` refuses to write them;
  - a line written into the store file by hand is ignored;
  - they never sync.
- **The guard first, then the value, sealed at rest.** Each key arrives guarded as it was on the sender. A guard
  cleared on one machine travels as a dated note and clears the other.
- **The rules plain sync keeps.**
  - The newer value wins, by the sender's own stamp.
  - An identical value is not rewritten and moves no stamp.
  - A key removed here is not brought back.
  - Stamps from the future are refused.
  - An envelope is bound to its issuer, its audience and its issue time, so a replay is refused.
- Verification: `tests/test_passbook_guardsync.py` (8 tests) passes.
  - The format and the rules are tested directly.
  - Two real brokers over two sealed stores, end to end:
    - pairing refuses a wrong password and a swapped fingerprint;
    - the key arrives sealed and guarded, and a second pass leaves the same envelope, changes nothing and moves no
      stamp;
    - a rotation arrives as a new envelope, and the old one offered after it is refused as a replay.
  - The two attacks found in review are both checked; each test fails with its fix removed:
    - a request that opens an ordinary key does not open the device keys;
    - a paired machine written through `seal_values`, or by hand into the store file, is not trusted.
  - The sync pass takes only the envelope addressed to this machine, and seals nothing on a dry run.

## [1.10.33] — 2026-11-28

1.10.32 was tagged and never published: its build failed two GitHub-push tests because the release commit's
parents had written `src/passbook_cli.py` without its executable bit, so the CLI could not run itself again from a
checkout. The bit is back; everything below ships here.

### A guarded key never leaves its machine by sync

Liam, 2026-11-28: "Yes, close it now". A key guarded only `--to` a host was let into the collector's grant, and
`sendable` (what `passbook add` and `passbook sync` send) checked no guard at all. So a guarded key went to every
paired machine in plaintext and landed there unguarded.

- **`may_leave_machine` refuses a guarded key** ("guarded here; a guard keeps it on this machine"). That covers
  `passbook sync` pushes, `passbook add`'s replication, and what the Devices summary expects on other machines.
  Clearing the guard lets it travel again.
- Keys already copied to other machines stay there. A rotation of a guarded key no longer reaches them, until a guarded
  key can travel sealed to a paired machine with its guard (the design is with Liam).
- Verification: the whole suite passes (1,762, 3 skipped). The new test covers a `--to` guard and an `--into` guard
  kept, a plain key sent, and a cleared guard travelling again.

### A guard change reaches the other machines, and a guarded key is said as guarded

Liam, 2026-11-28: "why are my macs passbooks not sync … i designed passbook to keep keys in sync". The M2 Max held
`CLOUDFLARE_GATEWAY_RELEASE_TOKEN` back from the NYC Mac. The Devices summary said it would come once that machine was
signed in, and it was signed in. Clearing its guard (`passbook guard KEY --clear`) still sent nothing until the
collector there was restarted by hand.

- **Every guard set or cleared keeps when** (`guardChanges` in the policy file; `set_guard`, `clear_guard`). A
  collector holding a grant from before the change takes a fresh one (hivemindos `hive-env-add`), so a cleared key
  goes out on the next pass. Setting the same guard again is not a change.
- **A key a guard keeps on its machine is said as guarded there** (`guardedThere` in `passbook sync --status` and on
  the Devices page), not "held … until that machine is signed in". It is not counted as missing there either.
- **`passbook check` for a key not on this machine** says that another machine may hold it, and where to see which.
- Verification: the whole suite passes (1,761, 3 skipped), with two new tests: a guard change keeps its time and on
  disk, and a guarded key is reported apart and is not missing.
- The plaintext leak found here the same day is closed in the entry above.

## [1.10.31] — 2026-11-27

### Who's working? lines up, whatever the workspaces are called

Liam, 2026-11-27, of the workspace picker with eight workspaces on it: "whats with this terrible ui wtf". A tile was
as wide as its name, so one long name ("International Partnerships and Regulatory Affairs Working Group for Asia
Pacific") stretched its tile across half the window and threw every row out of line.

- **Every tile is the same width.** A name wraps to two lines and stops with an ellipsis; the full name is on hover.
  The "No key yet" and "Open" labels sit on one line across a row, whether the name above took one line or two.
- **Smaller tiles** (96px, from 118px), so six fit on a row in a normal window instead of four or five.
- **The subtitle no longer leaves "key." on a line by itself.**
- **Group headings in the key list are back to their own style.** The picker's name rule shared a class with them and
  had been turning them grey and 14px; it now applies to the picker only.

## [1.10.30] — 2026-11-26

### A backup's passphrase is made by PassBook, not chosen

Liam, 2026-11-26, asking whether a backup on the relay "cant be stolen", and of the answer (use a passphrase you
generate, keep the code apart from it, there is no reset): "do this first". The honest answer was that the copy can
be taken and only the passphrase stands in the way, and PassBook was asking people to invent one of at least 8
characters. So the three pieces of advice are what the product does now.

- **PassBook makes the passphrase.** `passbook backup store`, and Back up now in the window, show one it generated:
  25 characters in five groups, 125 random bits, in the alphabet recovery codes already use. It is shown once, for a
  password manager, and nothing is uploaded until you say it is saved. Typed back later in lower case, with spaces
  or without its dashes, it still opens the backup.
- **Your own passphrase is the second choice, and held to 16 characters** (it was 8). Press a key at the prompt, or
  "Use my own passphrase instead". An export to a file on your own disk keeps its old floor; this one is for a copy
  kept on somebody else's computer.
- **The recovery code comes after, on its own screen, with one instruction:** keep it somewhere other than the
  passphrase. The code fetches the backup and the passphrase opens it.
- **There is no reset, and it says so** where the passphrase is shown, not only in the README.
- A passphrase PassBook made is never printed into a pipe. It goes to a terminal or to the app; anything else is
  refused, so an agent's transcript cannot hold one.


## [1.10.29] — 2026-11-26

### The relay's source, and plans: PassBook Sync and PassBook Teams

Liam, 2026-11-26: "I want to monetize Passbook ... still free for most users for most functionality", then, of the
tier split that came out of it: "publish the relay code in the passbook repo. and build ALL OF THIS completely end to
end with the subscribe ui and payments". Everything that runs on one machine stays free and Apache-2.0. What is sold
is what the default relay carries, because that is the part that costs money to run.

- **`relay/`** is the relay PassBook uses, published. It ran from a private repository and `docs/SPEC.md` did not
  describe it, so `PASSBOOK_WEB_RELAYS` let a machine point at another relay when there was no relay to point at.
  It is a Cloudflare Worker over D1, with its own tests (`cd relay && npm test`). A relay you run has no plans and
  no billing. `docs/SPEC.md` has a section on what any relay must hold to.
- **Plans** (`passbook plan`, and Plan in Settings). Free: 3 computers through the default relay. PassBook Sync,
  $5 a month or $48 a year: 50 computers, a backup kept on the relay, answers from a phone. PassBook Teams, $8 a
  person a month: all of that, and sharing with other people. A plan belongs to this machine's key, so there is no
  account; a linked machine is covered by the plan of the one that lends to it; a paid HivemindOS plan includes Sync
  for the PassBook its browser is linked to. `passbook plan subscribe` opens Stripe's checkout and nothing else:
  the address is checked to be Stripe's before it is opened. A limit is checked when something is added, so a plan
  that ends removes nothing.
- **A backup on the relay** (`passbook backup store | list | restore | remove`). The text `passbook export` makes,
  encrypted with a passphrase that never leaves this machine. `store` prints a recovery code once (`pbb1.…`); a
  machine that has nothing needs the code and the passphrase. The relay holds the ciphertext and a hash of the
  code's secret.
- **Answering from a phone** (`passbook phone add | list | remove`). A request the policy says to ask about goes to
  a linked phone as well as the window. The question is encrypted to a key in the phone's browser; the answer is
  signed by the phone together with a digest of the exact question, and checked here against the key accepted when
  the phone was linked. Linking needs the code shown on this machine and then a person's yes. A phone can only
  allow a request to use a key, once or for an hour. With a phone linked a request waits three minutes, not one.
  There is no push notification: the page must be open, and a Telegram bot already used for balance alerts is told
  that something is waiting.
- **Sharing with other people** (`passbook team invite | list | activity | remove`). A member is another person's
  PassBook that named keys are lent to, with a name and a role in the signed grant. `--role use` (the default) lands
  the keys guarded: usable through their broker, never printed there. Each member's PassBook reports uses of the
  lent keys every ten minutes, sealed to the owner; `team activity` reads them. Removing a member lists the keys to
  rotate.
- What PassBook sends to a linked browser is now signed with the machine's key (`X-PassBook-Proof`), as every
  machine route already was. The relay keeps who signed, and takes fresh envelopes for that browser from that
  machine alone; before, anyone who knew a browser's id could replace what the relay held for it.

Said plainly, in the README's "What it does not claim": a role is not a wall; what members report is what their
machines volunteer; the page a phone opens is served by the relay, so the phone protocol holds against a relay that
stores and forwards and not against one changed to serve a different page; and nothing gets safer when you pay.

#### Fixed

- **The 1.10.28 window could not start.** `index.html` loaded `/adddevice.js`, which the window's own server
  neither embedded nor served, so the running app answered 404 and the first line that used it threw before the
  window finished loading. It is embedded and routed now, and a test checks that for every script tag.
- **A relay that was busy no longer ends an invite.** `passbook link complete` read any answer but 200 as
  "expired" and threw the invite away, a rate limit included. Only a 404 or the relay saying so ends one now.
- A link refused at the relay's limit is no longer recorded as lent: nothing was delivered.
- **Windows: several writers creating a new store at once could fail with "Permission denied".** Each found the
  new lock file empty and tried to write its first byte; the second one's write landed on a byte the first already
  held. It waits for the lock now. Found by `test_concurrent_writers_keep_unrelated_keys_and_lock_is_per_store`
  failing once on Windows; it only ever happened on a store's very first writes.


## [1.10.28] — 2026-11-26

### Devices: add a computer with one line, choose what it gets, and keep it current

Liam, 2026-11-26: "does passbook have easy pairing to other machines? say for example, a user wants to create a bot
machine". It did not. Linking was three terminal steps on two machines, two strings carried by hand and a code typed
twice, and the keys that arrived were a snapshot that never changed and never left, whatever the grant's end date said.

- **Add a device** on the Devices page: choose what the machine gets (Everything, Groups, Projects and umbrellas,
  or single Keys; a key whose reach is not lendable is shown as staying here), then run the one line it shows on the
  new machine: `passbook join pbj1.…`. The window answers the join itself. From a terminal: `passbook link invite
  --group AI` (or `--keys`, `--project`, `--umbrella`, `--all`) on the machine with the keys.
- **Advanced** sets how long a grant lasts, whether it stays up to date or is these keys as they are now, and the
  limits applied where the keys land: which hosts they may reach, which commands receive them, which apps may read
  them. The limits are signed into the grant, so whatever carries it cannot strip them. A spending limit is not
  offered: PassBook cannot enforce one on a key, and the sheet says to set it at the provider.
- **Kept current.** The window re-seals a joined machine's keys every ten minutes when they changed or its grant is
  within ten days of ending (`passbook link refresh`), and never opens the vault to do it. The joined machine checks
  every ten minutes (`passbook link pull`, scheduled by `join` with launchd, a systemd user timer or a Windows task;
  `--no-schedule` to skip, `passbook link pull --unschedule` to stop).
- **Unlinking and expiry now take keys back** from a machine that is still checking in: it removes each key it was
  sent, unless that key was changed there since. Unlinking still lists the keys to rotate at the provider, since a
  machine that stopped checking in keeps what it had.
- **What the relay sees.** The invite's secret never reaches it: the joining machine proves it holds the invite with
  an HMAC that this machine checks, which is what the code comparison used to do. Every relay call is signed by the
  machine making it, envelopes stay sealed to the receiving machine, and an older envelope cannot be replayed to roll
  a machine's keys back. The relay routes are new (hivemindos-passbook-relay, `/api/passbook/machine-invites` and
  `/api/passbook/machines/:did`) and need no HivemindOS account.
- `passbook link approve` / `accept` are unchanged and still work with no relay at all.

## [1.10.27] — 2026-11-26

### Balances: a bar for the API credits a Claude plan adds each month

Liam, 2026-11-26: "i need to see the a bar like how some of the other keys show bars with remianing amount. i
have claude subscritpions that include api credits every momnth". An Anthropic row said only "$22.55 used, this
month so far": Anthropic reports spend to a key, never the credits left.

- **Monthly credits from a plan.** Open an Anthropic row, Enter credits, and pick the plan: Max adds $100 a month,
  Ultra $200 (Anthropic's help center, "Monthly API credits for Max, Ultra, and Team plans"); Team or anything else
  is typed. Give the plan's billing day, since unused credits expire at the end of each billing cycle. The row
  then draws a bar like a plan's quota, "89% left · $22.55 of $200.00 used · resets Dec 1", counting what the cost
  report says was spent since the last refill.
- `passbook balances monthly ACCOUNT max|ultra|AMOUNT [DAY]` does the same from a terminal; `... clear` takes it off.
- An organization whose spend no key can read (an individual organization) still needs the Console sign-in for a
  figure; setting its monthly credits makes that figure's bar measure against them.

## [1.10.26] — 2026-11-25

### Updates: the app's Update button finds uv, and says what is missing when it cannot

Liam, 2026-11-25: "passbook error updating the command line". The Updates page answered "The command line could
not be updated." and then a Python traceback ending in `FileNotFoundError: [Errno 2] No such file or directory:
'uv'`. Reproduced by running `~/.local/bin/passbook update` with the PATH the app has.

- **`passbook update` finds the installer that put it there when PATH leaves it out.** The app runs the command
  line with the PATH an app opened from the Dock is given, `/usr/bin:/bin:/usr/sbin:/sbin`, which has no Homebrew
  and none of your own bin folders in it, and that Mac keeps uv in `/opt/homebrew/bin`. uv and pipx are now looked
  for on PATH and then in `~/.local/bin`, `~/.cargo/bin`, `/opt/homebrew/bin`, `/usr/local/bin` and
  `/home/linuxbrew/.linuxbrew/bin`, and run by their full path. That also covers a launchd agent, cron and `ssh
  host passbook update`, which start with a short PATH too.
- **An installer it cannot run is said in a sentence**, not a traceback: "Could not run uv, which installed this
  copy: No such file or directory." and where to run the update instead.
- A command line on 1.10.25 or older still has the old code, so on such a machine the button fails once more: run
  `passbook update` in a terminal there once, and the button works from then on.

## [1.10.25] — 2026-11-25

### Keys: a key can be found, opened and changed without hunting for how, and adding one does not wait on other machines

Liam, 2026-11-24: "our passbook ui feels incredibly unintuitive.. i search a key and there is no way to edit it. i
even press the right arrow on it and it does nothing when in search wtf. adding a key also has a delay sometimes."
Each of those was reproduced first, in the real page against a throwaway store and the real command line, in
Chrome and in WebKit.

- **Every key has a pencil that changes its value.** The only way had been to reveal the value and then click the
  picture of it, which nothing on the row said, and which a guarded key (never revealed) could not do at all: a
  guarded key's value can now be replaced from the window, and it stays guarded. The
  box it opens has **Save** and **Cancel**: Enter saves, Escape cancels. **It no longer saves when it loses
  focus.** That was deliberate once (it is how the HivemindOS card behaves), and it meant clicking away to check
  something overwrote a working credential with half a paste. The clock that hides a revealed value no longer
  closes a box somebody is typing into.
- **The chevron opens the row whatever is selected.** With a key's name still highlighted from a double-click,
  every chevron on the page did nothing, press after press: the handler gave way to any selection anywhere, for
  the sake of the name. Only a click on a name gives way now, and only to a selection of that name.
- **The list answers the keyboard.** The arrows, Enter and Escape did nothing on it. Now the up and down arrows
  move a cursor along the rows, Enter or the right arrow opens the key it is on, the left arrow or Escape closes
  it, Cmd+C copies its value and Cmd+E changes it. Typing anywhere on Keys goes to the search box, and a search
  puts the cursor on its best match, so "type, Enter" opens a key. The right arrow opens a key in Find anything.
- **Search takes words and groups, and says how many it found.** It was one substring of the name, so "stripe
  secret" found nothing, and a key filed under a vendor its name does not carry could not be found by the vendor.
  The count is beside the box ("6 of 568"). Nothing found offers what to do next: search past a filter that is
  still on, clear the search, or add a key by that name.
- **The search box keeps its caret.** Copy a value, then start typing a search: when the "Copied" tick reverted
  1.4 seconds later the page repainted, rebuilt the search box and left the caret out of it, so "openai_api"
  arrived as "openai" and the rest went nowhere (reproduced in WebKit and in Chrome). The helper that carries a
  field across a repaint gave up when the rebuilt field already had text, which the search box always has. The
  search box, the add form and the value box are now carried across every repaint, whatever caused it.
- **Adding a key no longer waits for the other machines.** `add --sync` writes the key here and then sends it to
  every other machine, and the window waited for both with its button grayed. That is the likeliest cause of the
  delay, and it is inferred: the write takes a tenth of a second, the sending was not timed against Liam's
  machines, and asking those machines for their status (`passbook sync --status`) took 23 to 48 seconds on his
  Mac that day. `passbook add` now says what it wrote before it sends anything (it was sitting in a pipe buffer
  until the command ended), the app answers the window on that, and reports how the sending went afterward
  (`passbook://sent`: names and machine names). Measured with the sending replaced by a three-second wait: the
  real command line said "added" after 3.1 seconds before and after 0.1 now, on a plain store and a sealed one.
  Still one command, still `--sync`. **It needs both halves:** an updated app with an older `passbook` waits as
  long as it always did.
- **An add that changed nothing is not called "Added".** `passbook add` leaves an existing key alone and exits 0,
  and the window answered that with a green tick while the store kept the old value. A name that is already here
  is said so as it is typed, the button becomes **Replace value**, and it is replaced.
- **The add form keeps what was typed until the store has it.** Pressing Add emptied both fields at once, so a
  refused add also cost the paste. A refusal is now shown under the fields, which are as they were. Enter adds
  from either field (it did nothing). A name the store cannot take ("my key") is said so, with the name it can
  take, instead of "Nothing on stdin looked like KEY=value". Adding one key no longer grays the rest of the page.
- **A key added or found is brought on screen.** The add form sat at the top while the new row appeared somewhere
  below it; the header (search, add, filters) now stays at the top of the window and the list scrolls to the row.
  Find anything, then Enter on a key in a folded or far-down group, landed on Keys with nothing opened: the row
  was counted in the wrong order, and a folded group builds no rows.
- **Two refusals on Settings → Security were shown nowhere.** "Seal reads" and "Open at restart" reported a
  failure through a function defined inside the lock screen's code, so reporting it threw instead, and the press
  read as dead. They are shown in the notice bar, and nothing in the window uses a native alert.
- **A press is not lost to a repaint.** A click is a mouse going down and coming up on the same element, and a
  repaint replaces every element: one that landed between the two swallowed the click, with nothing on screen to
  say so. Reproduced in WebKit and in Chrome (copy a value, press another row's chevron as the tick reverts: the
  row stays shut). The page repaints by itself every five seconds on a machine whose agents are reading keys, so
  this was the occasional press that did nothing, anywhere in the window. A repaint now waits for a press that is
  in progress. How often it happened was not measured.
- **Activity says when its check could not be run.** Pressing Verify when the check itself failed answered "This
  record has not been verified yet", which is what the page said before the press. Found by pressing every kind
  of control on all eleven pages against a backend that refuses everything and listing the presses that put
  nothing on screen: this was the only one that was not simply the option already selected.
- **A refused press gives back what was typed.** "A vault password must be at least 8 characters" came with both
  fields emptied, the name back to "Owner". The forms on Security, Sign-ins and the rest that go through the same
  three calls keep what was in them when the answer is no, and still clear when it is yes.
- **Checked:** 17 new tests in the Python suite, 16 of them failing on 1.10.24, four of them running the page's own
  functions in Node; the full suite passes (1647 passed, 3 skipped; 1630 and 3 before). 5 new tests in the crate
  (`cargo test adding::`), one timing the answer against a stand-in that takes two seconds to send; the crate's
  46 pass (45, and 1 ignored as before). A 41-step walk of the page with real key presses and clicks passes in
  WebKit and in Chrome, against the real command line and a throwaway store; the add, the pencil and a guarded
  key were also walked on a sealed copy of it. At 568 keys a keystroke in the search repaints in 5 to 6 ms.
  **Not checked:** the built app itself on any platform (it compiles; it was never launched), and the sending
  against real machines (the suite and the walk keep off the tailnet). The pictures of Keys in the README
  predate the pencil.

### Security, Sign-ins and Devices: asked on the page, added from a form, and progress you can see

Liam, 2026-11-25, of the pages left alone by the Keys work: "do all this too". The four were what a press on
every control of the other pages turned up.

- **Nothing asks through the webview's own dialog any more.** Allowing reads again, opening the vault at
  restart and disconnecting GitHub each stopped the whole page with a confirm() box from outside it. Each now
  asks on the page, under the button, with the same words, Cancel focused (so Enter is never the yes) and
  Escape to close. **Forget** on a sign-in, which deletes its tokens and which the command line refuses without
  `--yes`, asked nothing at all; it asks now too.
- **A sign-in is added from a form.** The Sign-ins page printed two terminal commands with "<your client id>" to
  fill in by hand. **Add a sign-in** asks for the provider, an optional name, the client ID and secret, and for
  another provider its two addresses, then describes it and opens the sign-in in one press. The secret goes to
  `passbook oauth add` on stdin, never as an argument; every option is written `--name=value` with the
  positionals after `--`, so a typed name that starts with a dash stays a name. A sign-in waiting on the
  browser can be stopped instead of hiding its row's buttons for three minutes.
- **The Devices check says which device it is waiting on.** It asked each other device in turn, so one that
  did not answer held up the rest for its whole timeout (20 s each), and the page said only "Checking the other
  devices…" for all of it. `passbook sync --status` now asks them all at once, and with `--progress` writes each
  step to stderr as it happens (host names and counts, never an address); the app passes each step to the page,
  which lists the devices being asked, marks each one as it answers, and counts the seconds on the ones still
  out. An older command line without `--progress` is asked again without it. On this Mac against its two real
  devices the check took 15 s, the slower device answering after 8.5 s; one after another, the same two had
  taken 9 s earlier in the day when both answered in about 2.5 s, so the gain is in the case where one is slow
  or down.
- **Security asks for a password only where one exists.** With no vault yet it showed three password boxes
  (open at restart, a recovery code, and the one that creates the vault, fourth on the page); those panels now
  wait until the device is secured, and what needs doing comes first. With the vault shut, signing in was
  offered twice and the banner above it offered a third way to the same form. "Turn off encryption" was a
  password box that was always out; it is a button that opens the box with what turning it off costs. The
  explanations moved into the fold-outs the page already used, and the three "On screen" rows are one line
  that names what is missing as missing. On a store with no vault the page went from about 1,890 px to 1,030.
- **Checked:** 6 new tests in the Python suite (5 in the app contract, 1 timing the status check against two
  0.6 s devices and reading its progress lines), and the stay-open test now pins the question on the page instead
  of confirm(); the full suite passes (1697 passed, 3 skipped, with another session's new tests in the same
  checkout). 4 new tests in the crate (streamed progress, a failed check's reason, and what the sign-in form may
  pass to the command line); the crate's 49 pass, 1 ignored. Walked in WebKit and Chrome against the real command
  line: the sign-in form on a throwaway store (add, Stop waiting, Forget asked and done), Security on a sealed
  throwaway store (sign in, turn off encryption opened and cancelled, Allow reads asked, cancelled with Escape and
  done, Open at restart asked and refused with the typed password kept), Devices with simulated slow and silent
  devices, and the earlier 41-step Keys walk again. No native dialog fired in any of them.
  **Not checked:** the built app on any platform, and the sign-in itself (a real provider's browser sign-in was
  not run; the form's add went through the real command line on a throwaway store, and the browser step was
  stubbed). The Devices progress was walked with simulated devices; the command line's progress was run
  against this Mac's two real devices.

### A replaced key leaves no stale copy in an env file

Liam, 2026-11-25: "when a key is updated in passbook it must propagate. period... users shouldn't have a stale
issue." The Ami keys rotated on 2026-11-24 were pushed to every target PassBook knew. A second checkout,
`~/ami-stream-build/.env.local`, was never attached, so all 26 values stayed stale there, and another machine's
agent hit 401 on the dead OpenRouter key.

- **Copies are found by value, never by name.** A name scan of one machine found 35 same-name mismatches, nearly
  all files that rightly hold a different key under the same name. PassBook now remembers a salted hash of every
  credential-shaped value a key held, never the value, in `retired.json` beside the store: owner-only, on this
  machine, never synced (SECURITY.md says what that file does and does not reveal). However a value is replaced (`rotate`, `add --replace`, a pull from another machine, an edit by hand),
  the next look notices that the hash changed. Short values ("true", a port) are never treated as stale, and
  neither is a value another key still holds.
- **`passbook stale`** lists every env-like file (`.env`, `.env.*`, `.dev.vars`, and anything added with
  `--watch PATH`) under the home folder and on every attached env-file target. It skips `node_modules`,
  `Library`, `.git`, the Trash, virtual environments and app bundles, and names each line that holds a replaced
  value, by file and variable, never the value. **`--fix`** puts the key's current value there. Only the value
  changes: quotes, `export`, comments and line endings stay, and the file keeps its permissions. The previous
  version is kept owner-only beside the store for 30 days, and the file becomes an env-file push target
  (`passbook sink env-file PATH VAR`), so the next rotation writes there directly. Backups and snapshots
  (`*.bak*`, `state-snapshots`, `*.tmp.*`) are reported and never rewritten. A folder that cannot be read is
  named, never counted as clean.
- **It runs by itself.** `rotate` sweeps right away, using the list of files from the last walk. `rollback`
  sweeps the other way. `add --replace` starts a sweep in the background; that is also how a push lands on
  another machine with a sealed store. The `sync` maintenance pass the collectors run every ten minutes starts
  one after a pull changes a value, and does a full walk of the home folder once a day. A walk took 34 s on a
  machine with 400,000 folders.
- **A process can't be fixed in a file.** `passbook stale` names each running process the broker handed a key to
  before that key was replaced, so it can be restarted.
- **What it cannot see, it says.** A key this machine will not open for the sweep (one limited to other apps) is
  named, and so is a folder it cannot read. It cannot find copies of values replaced before this version, and it
  cannot open a rotation's sealed previous value after the fact.
- **Fixed on the way:**
  - Push targets could be lost. On 2026-11-24 two LIVEKIT_API_KEY targets vanished an hour after they were
    attached, and rotated keys' targets read "not pushed yet" again after their pushes had landed. Two causes
    were found and both are fixed; which one hit that day is not confirmed.
    - **On one machine:** every writer read the record, changed it and wrote back the copy it read, so of eight
      `services attach` run together, five survived. A write now merges with what is stored, under a lock.
    - **Between machines:** the record travels as one store key, and the newer copy replaced the other whole,
      even when it was newer only because something else in it changed. A sync pull, and a push applied with
      `add --stdin --replace`, now merge the two copies one target at a time. A removed target stays removed
      unless it is attached again, and a push from before a target was attached again is not carried onto it.
      The places noted by hand merge the same way.
  - On a sealed store with open reads, `passbook run --only KEY` by an agent the key is limited away from said
    "The credential store is encrypted and locked … Sign in first". It now says the key was refused and by which
    rule, and that signing in changes nothing.

### Each key says which provider account it belongs to

Liam, 2026-11-24, during the Ami key rotation: signing in to the wrong account cost time twice. DeepInfra's key
belongs to an account that signs in with GitHub, so a Google sign-in with the same address made a new, empty
account; DashScope's key belongs to an Alibaba Cloud account that signs in with Google under another address. "Keep
track of email accounts, as automatically as possible, with fallback to optionally entering it on your own."

- **`passbook account`** keeps, for each key, the email its provider account signs in with, how it signs in
  (Google, GitHub, a password...), the account or team name, and a note. `passbook account lookup` asks the
  providers whose API says who owns a key: DeepInfra (email, sign-in method and team), Vultr, RunPod, Hugging Face,
  Stripe, Cloudflare (a token with User Details: Read), Vast.ai, Apify, Resemble, GitHub, Anthropic (the
  organization's name) and fal (the username, for a key with billing read). All but Vultr and Stripe were measured
  with live keys; those two follow their published API. Keys are opened the way `balances` opens them, and each
  read is recorded. For the rest (DashScope, Groq, DeepSeek...) `passbook account set KEY --email … --via google`.
- **Found and typed fields are kept apart.** A lookup fills what the provider said and leaves the rest, so a
  sign-in method typed by hand survives. When the provider names a different email, what was typed about the old
  account is dropped rather than shown beside the new one. A key is asked about once per value, whatever the
  answer (a provider that did not answer is tried again the next day), so `balances` adds no calls once it has
  asked. A rotation asks about the new key and says so when it is in a different account from the old one.
- **Shown wherever a key is:** under the key in `passbook check`, in `passbook rotate KEY --status` and before a
  rotation asks for the new value, in `passbook list --accounts`, under each `passbook balances` row (not in
  `--json`, which other apps read), and on the
  key's page in the window, where it can be added, changed or asked of the provider. On the window's Rotate
  steps it says which account to sign in to.
- **Agents:** the MCP server's `record_account` and `list_accounts`. An entry an agent makes says which agent made it.
- **Kept on this machine only.** The record is `accounts.json` beside the store, readable by its owner only. It is
  not a store key, so sync does not carry it to your other machines. The default `passbook list`, the readings
  cache and balance alerts never contain it.
- DeepInfra and Alibaba Cloud Model Studio (DashScope) are in the provider catalog, so their keys get a console
  link on the Rotate steps.

## [1.10.24] — 2026-11-17

### A second Runware account's balance is read

Liam, 2026-11-17, after adding `RUNWARE_API_KEY_LIAM_RIZZMA_IO` for a second Runware account ($250 of startup
credits) and moving his Workers onto it: the Balances page kept showing only the old account's $17. Runware's keys
were two fixed names in the catalog, so a third key named like them was never read.

- **Any key named like a Runware key is read** (`RUNWARE_…API_KEY…`), the way extra Anthropic and OpenAI keys
  already are. Each key whose figures differ is its own row; two keys of one account stay one row.
- **Checked:** one new test (fails on 1.10.23); the full suite passes (1630 passed, 3 skipped). Against the real
  store: `Runware: 17.12 USD` and `Runware · RUNWARE_API_KEY_LIAM_RIZZMA_IO: 252.00 USD`.

## [1.10.23] — 2026-11-16

### A key added on a Mac with Homebrew's Tailscale reaches your other machines

Liam, 2026-11-16, after a key added on his second Mac never arrived on the first while HiveDrop saw both machines
fine: "why the fuck didnt it sync? … does passbook not use similar logic??" It did not. HiveDrop goes through
HivemindOS's own Link node; PassBook finds the tailnet with the `tailscale` command, and on that Mac Tailscale came
from Homebrew, whose folder was not on the PATH PassBook was started with, and there is no app bundle to fall back
to. No `tailscale` meant no tailnet, so no peers, so the key went nowhere, and `add` said nothing.

- **Tailscale is found where it is installed.** After PATH, PassBook looks in the app bundle, Homebrew's folders
  (Apple silicon and Intel), the Linux system folders, snap and the Windows installer's folder.
  `PASSBOOK_TAILSCALE_CLI` still overrides all of it.
- **Sending and pulling wait for a slow peer.** `reachable()`, which every send and pull uses, now gives a peer
  4 seconds to answer instead of the window's 0.35. Probes run together, so this bounds the sweep, not each peer.
  Before, the timeout it was given never reached the probe, and a peer behind a DERP relay, or Liam's Helsinki
  server at 315 ms, was "not in the fleet". The Machines window keeps its quick probe.
- **A key that reaches no machine says so.** `add` now prints "not sent to any other machine" with the reason
  (Tailscale not found, or no collector answering) instead of returning in silence.
- **`add` no longer sends to the machine it runs on.** Its own Hivemind Link node answers like a peer; `add` now
  leaves it out the way `sync --status` already did, instead of queueing a retry to itself.
- **Checked:** five new tests (Homebrew found off PATH, the app bundle first, no Tailscale is no tailnet, sync waits
  seconds, the silent miss is spoken); the full suite passes (1629 passed, 3 skipped). On the Mac where it failed:
  `passbook sync --status` said "No other machine on this network is running a collector"; with Tailscale's
  Homebrew path it listed the first Mac and the key it lacked, and the key then reached that Mac.

## [1.10.22] — 2026-11-09

### An agent can ask you to sign in, and you approve it in PassBook's window

Liam, 2026-11-09, after an agent stopped at a locked vault and told him to go and type `passbook signin`: "can you
build a way for you to run passbook signin then it surfaces a prompt here i can approve". `passbook signin --ask
"why"` (and the MCP server's new `request_signin` tool) opens `passbook://signin?by=…&reason=…&workspace=…`. PassBook's
window comes forward on its sign-in card, saying who is asking and why, with Touch ID, the password and Not now; the
command waits (`--wait`, 300 s by default) and returns the moment the vault opens. The password is typed into
PassBook and never passes through the agent, whose output is a transcript. The link carries no value; the app's
parser (`signin.rs`) refuses anything but those three fields, a workspace that is not a name, and a label or reason
over its limit (60 / 200 characters), and the CLI's limits are tested against it. Who is asking is the request's own
word, and the card says so. Not now leaves the agent waiting out its own time. `vault_status` now points agents at
`request_signin` instead of telling them to send the owner to a terminal.

Found while building it, and not changed here: `passbook signin --device` opens the vault with no prompt for anything
already running as you, because the device key the CLI stores has no biometric guard (only the signed app asks for
Touch ID first; `vault_signin_device` in main.rs says as much). An agent that ran it would skip the person entirely.

### Balances reads Resemble's wallet

Liam, 2026-11-02: Resemble's wallet ran out for four days unnoticed, and it was missing from Balances. The row said
Resemble reports no balance to an API key. It does: `GET app.resemble.ai/billing/api/v1/wallet`, in cents, with the
ordinary key (checked live; $99.95 after a $100 top-up). Prepaid now, so low-balance alerts cover it.

### Install from the repository, not PyPI; vulnerability reports have somewhere to go

`pyproject.toml` told people to `uv tool install passbook` / `pipx install passbook`. On PyPI that name belongs to an
unrelated Apple Wallet pass generator, so both commands installed the wrong project. The comment now gives the git URL,
as the README already did. Separately, GitHub's private vulnerability reporting was switched on for the repository
(2026-10-19): SECURITY.md has always sent reporters there, and until now the link refused them.

## [1.10.21] — 2026-10-19

### Balances names its columns, and keeps the names in view

Liam, 2026-10-19: "we need a sticky table header.. i dont know what each column is". The live list has a header
row (Service, How full, Left, Spent over the chosen span) that stays at the top of the page while the rows scroll
under it. It is a row of the same grid, so its names sit over their columns; every row's button is one width and
the figure column a fixed one when narrow, so the columns no longer drift from row to row (measured equal at
1040, 900 and 760 wide). "from the Console" and "estimate" no longer leave a stray dot. Also seen in his data
that day: the Console sign-in read Ami's Individual Org ($158.93) and ThatGuyLiam's Individual Org ($200.00),
which confirms `prepaid/credits` answers `{"amount": cents}`.

## [1.10.20] — 2026-10-19

### The Console sign-in window finishes: it sees the sign-in, and Google sign-in works

Liam, 2026-10-19, on 1.10.19: "im trying to console login from the passbook row and its failing ... im doing
continue with google", with the Console showing "There was an error logging you in".

- **The window never saw a sign-in.** `cookies_for_url` answers no cookies on macOS while `cookies()` holds the
  signed-in one (measured in a real build), so 1.10.19's window waited forever whatever way he signed in. It now
  reads the window's cookies and keeps the console host's own.
- **Google's pop-up shares the window's private session**, so what it signs in to is what the window holds;
  before, it opened in a session of its own. The window and its pop-ups say they are Safari, since Google will not
  sign in to a window that does not. Pop-ups close with the window.
- Checked in a real build against a local stand-in console: a cookie set by the page, and one set by a pop-up,
  are both kept (limited to the balance readers) and both windows close. Not checked: Google's own pages, which
  need his account.

## [1.10.19] — 2026-10-19

### Anthropic credits from the Console, with a sign-in PassBook keeps for Balances only

Liam, 2026-10-19: "let me sign in to the Anthropic Console in PassBook so it reads the live credit balance the
Console shows, and say clearly that it uses Anthropic's undocumented web API". Anthropic's API, SDK, CLI and MCP
servers report spend, never the credit left (checked: 67 organization endpoints, 75 in the SDK, 404 to guesses).

- **Sign in to the Anthropic Console** from the Balances row or what to fix. A private window opens on the
  Console's sign-in page; it has no access to PassBook's commands and keeps nothing once closed. When the sign-in
  cookie appears, its cookies go to `passbook balances console-save` on stdin and the window closes.
- **The sign-in is kept as `ANTHROPIC_CONSOLE_SESSION_<login>`**: sealed, limited to the balance readers, and
  never sent to another machine (`passbook_sync.LOCAL_ONLY_PREFIXES`). The window says what it is: a whole
  Console login, used through Anthropic's undocumented web API, which can change without notice.
- **Each organization that sign-in can see is read** at `platform.claude.com/api/organizations/{id}/prepaid/credits`
  (`{"amount": cents}`, anthropics/anthropic-sdk-python#505). The figure is exact (`balanceKind: "console"`) and
  beats an entered one; spend still comes from the cost report. An ended sign-in asks for a new one; a page that
  is not JSON is "refused", never a figure.
- Checked: the host answers API JSON to a client outside a browser (no Cloudflare challenge), the credits path
  exists (403 "account_session_invalid" where a wrong path is 404), and the window opens and cancels cleanly in a
  real build. Not yet seen: a signed-in answer, which needs Liam's own sign-in.

### Anthropic's individual organizations name the button that fixes them

Liam, 2026-10-19: "THEY ARE ALL ORGANIZATIONS MAN", with the Console's Organization page for "Liam's Individual
Org" showing **Convert to team organization**. 1.10.18 said "set the account up as an organization", which reads
as wrong for an account the Console already calls an organization. Now: "<name> is an individual organization ...
In this organization's Console, open Settings → Organization and press Convert to team." Checked again first: the
cost and usage reports answer 403 to its Organization-scope keys with `x-api-key` and with `Bearer`, and 400 to
`anthropic-workspace-id` ("not supported on Admin API endpoints").
- After he pressed Convert to team, the existing key read the organization at once, but the window still showed
  the old row with only "Open Anthropic API". A not-offered row now has **Check again** and **Add the key**, and
  Balances reads again by itself when the window comes back after a minute away.
- A reading reused from the last two minutes kept its fix: 1.10.18 wiped it, so "Enter credits" vanished after
  every fresh read.

## [1.10.18] — 2026-10-18

### Credits for providers that report only spend, a save you can see, and a read four times faster

Liam, 2026-10-18, on 1.10.17: "after i press add stronger key and put it in, it went back to show add stronger key
and nothing changes for like 20 seconds ... it also isnt showing the meter and how many credits i have even
though newvisionary ... has 247.57 organization credits".

- **Enter a credit balance** where the provider reports spend and never the credit left (Anthropic, OpenAI; no
  endpoint answers it, checked live). PassBook takes off what the provider reports spent after the entry, so the
  row has a balance, a meter and days left, marked as an estimate (`balanceKind: "entered"`). More spent than
  was entered means a top-up was missed, and the row asks for the figure again. `passbook balances known ID
  AMOUNT|clear`; in the window, "Enter credits" on the row and in what to fix. Cost reports are read from the
  entry's day, page by page.
- **Daily spend from the cost reports** goes into the spend chart at once, as OpenRouter's does.
- **Saving a balance key shows what is happening**: the form stays, "Saved. Asking Anthropic for NewVisionary's
  figures…", until the answer is on the page. It reads as a plain refresh (the new key is new, everything else
  answers from the last two minutes), and a read asked for while another runs now waits for it instead of being
  dropped.
- **Providers are asked at once**: a fresh read went from 25 s to 6 s, a plain one from 4.6 s to 1.9 s.

## [1.10.17] — 2026-10-18

### Anthropic: say which accounts can be read, and ask for the key that can read them

Liam, on 1.10.16: "my claude liamnabut key has organization scope, most do, i believe, so most should be able
to retrieve the balances. u sure u did it right?". 1.10.16 asked for an Admin key for every Anthropic account.

- Anthropic's Usage and Cost API accepts a personal key with Organization scope as well as an Admin key, but
  "The Admin API is unavailable for individual accounts". His three Individual Orgs' Organization-scope keys
  are refused on every admin endpoint (usage, cost, workspaces, keys, users). Those accounts now read "Anthropic
  doesn't offer cost reading to <account>", with the step that would change it, instead of asking for a key.
- An account whose keys are workspace keys (401) asks for a key with Organization scope, made on the API keys
  page, rather than an Admin key.
- When an account's keys are refused differently, the Organization-scope key's refusal is the one reported.
- Anthropic reports spend to these keys, never the credit left; the page says so.

## [1.10.16] — 2026-10-18

### Several keys for one provider are several accounts, each named, each with its own balance key

Liam, 2026-10-18, on 1.10.15: "i have multiple antrhopic api keys, which one is this for? ... users might have
multiple of the same platform's keys". 1.10.15 read the first key it found for a provider and named none.

- **Every key held for a provider is found**, including ones named like the catalog's (`CLAUDE_API_KEY_*`,
  `OPENAI_*API_KEY*`, `OPENROUTER_*KEY`), and grouped by account. Anthropic names the organization to any
  key (`/v1/organizations/me`), OpenRouter the workspace (`/api/v1/key`); elsewhere keys that read the same
  figures are one account, and a key whose account cannot be told is its own row, never merged.
- **Each account is a row** named by its organization ("Anthropic API · NewVisionary"), listing the keys in
  it, with a balance-only key of its own (`ANTHROPIC_BALANCE_KEY` for the account of the catalog's first
  key; `<FIRST KEY>_BALANCE_KEY` for the others). Which account a key is in is kept by key fingerprint
  (`balances-identities.json`), so rows keep their ids offline.
- **Each fix names its account and keys**, on the page and in `passbook balances`.
- **A balance key pasted into the wrong account is caught:** `wrong-account` names the account it came from
  and is never read as this one.
- **Anthropic's cost report is tried with each key of the account**: an organization key given permission to
  read cost works without an Admin key. A refusal there says the key lacks the permission, not that it is dead.

## [1.10.15] — 2026-10-18

### Balances reads every balance your keys can reach, and says plainly what stops the rest

Liam, 2026-10-18: "passbook is missing LOTS of balances ... add a way in the balances view to add those
higher permission keys specifically for that, so the rest of the keys keep their current permissions", and
"this needs to be as USER FRIENDLY as possible ... super easy to know which keys need a stronger management
key". Every new reader was checked against his own keys through a probe that printed only status and shape.

- **New readers:** RunPod (GraphQL), Stripe (money held for you, shown as reported), Alpaca (account value
  and cash, shown as reported, never counted as spend), KIE, Tripo, Black Forest Labs, Fish Audio, Browser
  Use, an OpenRouter key's own spending limit, and month-to-date spend for OpenAI and Anthropic through an
  organization Admin key (neither reports the credit left to any key).
- **Fixed readers.** Venice asks `/api_keys/rate_limits`, which reports the balance to an inference key;
  `/billing/balance` answered 401 to one. Bankr reads with a management key, sent as `X-API-Key`.
- **Keys PassBook did not recognise are read:** `MESHY_AMI_API_KEY`, `TRIPO_AMI_API_KEY`,
  `KIE_API_KEY_HIVEMINDOS`, `BLACK_FOREST_LABS_API_KEY`, `BROWSER_USE_API_KEY_HIVEMIND_OS` and others.
- **A second account is its own row.** `fal/FAL_KEY_BACKUP`, `runpod/RUNPOD_SECOND_MANAGEMENT_API_KEY` and
  `openrouter/OPENROUTER_BENCH_API_KEY` are read and shown beside the first. Two keys that read the same
  figures are one account, shown once.
- **A balance-only key per provider** (`FAL_BALANCE_KEY`, `OPENAI_BALANCE_KEY`, …). It is tried first, it is
  never a key another app uses, and the window limits it to the balance readers (`passbook-balances`,
  `passbook-app`, `hivemindos`). A key that runs models keeps the permissions it has.
- **What to fix, first on the page.** Each problem is one line: what is wrong (rejected, can't see billing,
  needs an Admin key, locked), the one sentence that fixes it, and the button that does it: paste a key, make
  one on the provider's page (`passbook balances open ID --keys`), unlock, or try again. The command prints
  the same list first. The wording lives in `passbook_balances.issue_for`, so HivemindOS can say the same.
- **Guarded keys are read.** Balances runs itself under a broker grant when a guarded key (Stripe's) is
  involved, as `run` does; before, those rows said "locked".
- **"Set what full is" works on a second account's row**: the window's `balances_full` takes
  `provider/KEY_NAME` ids.
- **A balance-only key's app limit stays on the machine that set it.** Sync carries keys, not audiences:
  on the other machines it arrives open to every app until it is limited there too.
- Not read, and why: xAI (needs a management key and team), Alchemy (an admin key), Hetzner, Render, Groq,
  Gemini, Hugging Face, Modal and the subscriptions report no balance to an API key.

## [1.10.14] — 2026-10-14

### The access ledger is archived in segments, so it stops growing without bound

- **The problem.** Every credential read is a row, and the desktop app reads
  about ten times a minute: one Mac's `credential-access-proofs.jsonl` reached
  1.3GB in a month (2026-10-14).
- **Now.** Past 64MB the ledger moves into `credential-access-proofs/` beside
  it and a new one starts. The newest archived segment stays plain so reading
  recent rows stays cheap; older ones are gzipped; the newest 16 are kept.
- **The chain is unbroken.** The new file's first row chains onto the archived
  file's last, and `verify_chain` walks every segment in order as one chain
  (and reports `segments`). An edit inside an archived segment is still found.
  Dropping the oldest segment is the same as dropping the oldest rows, which the
  chain never detected: it proves what is written was not altered, not that
  nothing came before it.
- **Nothing a reader relied on goes missing.** `read_stamps` and
  `history_for_key` read on into the archives when the ledger is short, and
  `usage_by_key` keeps counting every read: what the archived rows contributed
  is saved as a base (`credential-access-usage-base.json`) when they leave.
- **No read waits on it.** Moving the ledger aside happens under the ledger
  lock, which every credential read takes; gzipping and pruning older segments
  happen after it is released, since packing a large segment takes seconds.
- Tests: `tests/test_passbook_ledger_archive.py` (6). Full suite: 1547 passed, 3 skipped.

## [1.10.13] — 2026-10-13

### Six things that make the window answer questions it could not

Asked for by Liam, 2026-10-13 ("build all 6"), after a list drawn from what had
gone wrong or been invisible that week.

- **Sync you can see (Devices).** A Sync panel heads the page: whether every key
  is on every device, and for each device how many keys it has, how many of
  this device's it lacks, how many it has that this one lacks, how many it holds
  but cannot hand over yet (and whether a restart of its collector would release
  them), and when keys last moved either way. **Which keys** opens the names.
  **Sync now** does at once what the devices do by themselves every ten minutes.
  Each key's settings say which devices it is on. Behind it:
  `passbook sync --status` (names and counts only; it opens no value and needs
  no grant), and a record of when keys were last sent to or received from each
  machine.
- **Attention.** One page, first in the sidebar with a count, listing what wants
  a decision, each with the one thing to press: requests waiting for an answer,
  a rotation left half done, keys their own service refused, services running
  low, a newer release, a background service still on an old version, values
  that are not encrypted, a device that is not answering, keys that are not on
  every device. It asks nothing new of anything; it collects what the other
  pages already know.
- **Keys: filters and order.** Under the search box, a chip for each question
  that has an answer in this store (new this week, not on every device, not
  encrypted, guarded, refused by its service, never used) with its count, and
  an order: by group, newest first, recently used, A to Z. A key its service
  refused carries a badge saying so. `passbook state` now says when each key was
  last written (`store.updated`).
- **The keyboard.** Cmd+K (Ctrl+K) opens a palette that finds any key, page or
  action by a few letters; Enter opens it, Cmd+Enter copies a key's name. "/"
  puts the cursor in the search box and Cmd+N opens Add key. Before this the
  window answered no key press at all.
- **Adding.** Paste `NAME=value` lines, or a whole `.env`, into either field and
  the window lists the names (never the values), says which are already here,
  and adds them in one go; one pasted line fills both fields. A value typed into
  an empty form says whose key it looks like (23 services, by how the value
  starts) and offers the name it usually goes by.
- **Rotating, step by step.** **Rotate…** in a key's settings is
  `passbook rotate` as four steps on the key itself: make a new key at the
  provider (one button opens its site), paste it, see which services took it
  and which places you must update yourself, ask the provider whether it works
  (where PassBook can), then **It works** or **Put the old one back**. The old
  value is kept until you choose. `passbook rotate` gained `--status` and
  `--json` for this, and an open rotation is in `passbook state`.

Also:

- A machine no longer counts itself among its own peers. Its Hivemind Link node
  is on the network as a peer of the machine it runs on, so every plan listed
  the machine as unreachable, owed keys, and offered its own keys back.
- `USEPOD_HOST_*` keys are per-machine and never offered to another machine,
  as HivemindOS already treated them; every plan had offered them and reported
  them "sent".
- `passbook sync --json` answers in JSON when there is nobody to sync with.
- Good news in the window's notice bar is green and goes by itself; a failure
  stays red until dismissed. The bar is no longer see-through over the page.

Checked: 37 cases in WebKit at the window's size, on this machine's real state
and sync answers; and every new command run from a real build of the app
against a throwaway store (two keys pasted in, one rotated and confirmed, one
rotated and rolled back, the store read back afterwards).

## [1.10.12] — 2026-10-13

### `passbook run --capture`: a command that never holds the key

- **The gap.** `passbook run --only A,B -- <command>` puts the real values in
  the command's environment. Every dependency the command loads can read them
  there, and so can any other process running as the same user. `proxy_request`
  already avoids that, but only for a caller that knows to write `{{KEY}}`.
- **Now, per launch and only when asked.** With `--capture`, each `--only` key's
  variable holds a random stand-in (`pbk-standin-` and 32 hex characters).
  PassBook runs a forward proxy on `127.0.0.1`, on a port the system picks, for
  the life of that one command, and points the command at it with `HTTPS_PROXY`
  and a credential made for the launch. A request to a host the key is allowed
  for has the stand-in replaced by the value (request line, headers, Basic auth,
  body) and goes on over verified TLS. A request to any other host is copied
  through unread, with no certificate made for it. A response from an allowed
  host has the value removed before the command sees it. Everything is gone
  when the command exits, and its exit code is PassBook's.
- **A key needs a host, or nothing starts.** The host comes from `passbook guard
  KEY --to HOST` or from the new `--capture-host KEY=HOST` (repeatable; an exact
  name or `.example.com`). The flag may narrow a guard and may not widen it. A
  key with neither is refused by name. No host is guessed from a key's name.
  `--capture` without `--only` is refused, and so is a captured key the store
  does not hold.
- **No change to the machine.** The command trusts the launch's certificate
  through `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` (the roots
  each would have used, plus ours) and `NODE_EXTRA_CA_CERTS`. Only public
  certificates are written, to a `0600` file in a `0700` temporary directory.
  The authority's private key is never written; TLS is handed it through a pipe.
- **Sealed reads, guarded keys and pins.** There the broker holds the values, so
  the broker runs the proxy. The grant it gives the command lists no key.
  `passbook run` asks the running broker whether it knows `--capture` first, and
  refuses with "restart it" if it does not: a broker from before this would
  ignore the request and start the command with real values. **After updating,
  restart the broker** (`passbook broker restart`) before
  using `--capture` on such a machine.
- **Limits.** Not a sandbox: the command can use the key against its own host
  while it runs, and a host that reworks what it is sent can return the value
  unrecognised. Only what goes through the proxy is replaced, so a program that
  ignores `HTTPS_PROXY`, pins certificates or uses only the system trust store
  fails to authenticate instead. Only a key sent as it is; one that signs
  requests is not helped. HTTP/1.1 and port 443 only, no HTTP/2, a WebSocket
  upgrade to a listed host is refused, and a request body over 8 MiB is sent on
  unsearched. A command that stores the key somewhere (`--used-in`, a recognised
  push) is refused, since it would store the stand-in. Not on Windows. The MCP
  `run_with_credentials` tool does not offer it yet.
- **Unchanged without the flag.** A run that does not pass `--capture` execs
  with the environment it always had, sends the broker the request it always
  sent, and never loads the new module. `passbook.py` and `passbook.mjs` are
  untouched: the store's format is not involved.
- New: `src/passbook_capture.py`, `tests/test_passbook_capture.py`,
  `tests/capture_harness.py`, and `scripts/measure-capture.py`, which prints
  where one made-up key can be seen under `run` and under `run --capture`.

### Key names you can select and copy, and the app's own tooltips

- **Asked for.** Liam, 2026-10-13: "i should be able to highlight a key name to
  copy it but when i do it deselects right away… there should be a copy icon
  button next to the key name with a hover over tooltip that says 'copy key
  name'. we also need proper custom tooltips for all the other tooltips, i dont
  like the system os tooltip."
- **Selecting a name.** The name sat inside the part of the row that opens its
  settings on a click. Opening repaints the row and a repaint drops the
  selection, so the click that ends a drag opened the row and the selection was
  gone; a double-click toggled it twice. Now a click that leaves text selected
  opens nothing, a click on the name waits a quarter of a second to see whether
  it is the first of two, and the background refresh does not repaint under a
  selection. The name takes the text cursor.
- **Copy key name.** A small copy button beside every name. It copies the name
  (never a value), shows a tick, and does not open the row.
- **Tooltips.** One tooltip for the whole window, in the window's own type and
  colours, in place of the operating system's. Markup still says `title`; each
  one is taken over the moment its element appears, so the system has nothing to
  show (303 of them on the Keys page before, none now, on every page). It
  appears after a short wait, at once when moving along a row of buttons, sits
  above the control or below when there is no room, stays inside the window,
  works for a disabled control and from the keyboard, and goes on a click, a
  key, a scroll, or when a repaint takes the control away.
- **Checked** in WebKit at the window's size: sixteen cases, including a
  double-click and a drag across a name on the released page (selection lost)
  and on this one (kept). Not yet seen in the app's own window.

## [1.10.11] — 2026-10-13

### A key added in the app reaches your other machines

- **Reported.** Liam, 2026-10-13: PassBook open on two paired Macs, a key added
  in the app on each, "neither machine is showing the other's key… they should
  auto-sync".
- **Cause.** `passbook add` sends a typed key to the other machines at once, but
  keeps a piped one local unless told `--sync` (a piped add is how a peer applies
  a push, and echoing it back would bounce every change round the fleet). The
  window adds through a pipe, so a key added there was never sent. The other
  machines could still pull it, but a collector serves from the grant it started
  with, and that was older than the key, so they were told the machine "holds
  it, cannot serve it" until the collector next restarted.
- **Fix.** Both adds the window makes (Add key, and Add to PassBook links) pass
  `--sync`. A push that cannot reach a machine is queued as before; it never
  fails the add.
- Two further causes were on the HivemindOS side and are fixed there: launchers
  left pointing at a path that no longer existed made one Mac's collector too
  slow to answer a pull at all, and a collector now restarts for a fresh grant
  when a key is added after it started.

## [1.10.10] — 2026-10-13

### Dark mode you can choose

- **Asked for.** Liam, 2026-10-13: "also add a dark mode please." The window
  has had a dark palette all along, but only the operating system could pick
  it: with the computer set to light there was no way to have this window dark.
- **Settings → Appearance:** System, Light or Dark. It takes effect at once, is
  remembered, and the window opens in it.
- **How.** Every dark colour in the page sits in a `prefers-color-scheme: dark`
  block. The choice rewrites the condition on those blocks (`applyAppearance`)
  instead of writing each rule twice, so a dark rule added later is covered.
  The app also gives the native window the theme (`set_appearance`), so the
  title bar, scrollbars and system controls match and the window does not open
  in the other colours first. The choice is one word in the app's own config
  folder, nothing in the credential store.
- **Checked.** In WebKit: forced dark on a light computer, forced light on a
  dark one, back to System, and reopened with a choice on record: ten cases,
  by the page's computed colours. In a real build on macOS (the check
  `docs/SIGNING.md` describes, with a timer walking the choices): opens light,
  the native theme alone turns the page dark, each choice lands, a saved Dark
  is there when the window opens, nothing panics. Windows and Linux were not
  run; there the page's own switch is what is relied on.

## [1.10.9] — 2026-10-13

### The Balances filters no longer sit on top of the list

- **Reported.** Liam, 2026-10-13, on 1.10.8: "the filters row is overlapping
  with the balance rows".
- **Cause.** The filters row had a bottom margin of -6px, written as if the
  list under it had a top margin. Blocks on that page are spaced by
  margin-bottom only, so the list was drawn six pixels up under the chips.
- **Fix.** Every block on the page now pushes the next one away with its own
  margin-bottom; nothing there has a negative margin. Measured in WebKit at the
  window's default size and three other widths, with and without the alerts
  panel open, on a sample and on real readings: at least 10px between every
  block. The same measurement run on 1.10.8's page reports the -6px.
- **Why it shipped.** The page was judged by eye, in a window wider than the
  app opens at. A contract test now refuses a negative margin in the Balances
  styles.
- A count-only account (AgentMail) no longer repeats its unit under the figure.

## [1.10.8] — 2026-10-13

1.10.7 was tagged and never released: its build was stopped when the fault
below was found. What it would have carried is here.

### The updater that could not update

- **What was wrong.** 1.10.6 shipped "The app updates itself", and it could
  not. The two updater commands waited on the async updater with `block_on`
  from a command, which runs on a thread of the async runtime; that panics
  ("Cannot start a runtime from within a runtime"). So in 1.10.6 the Updates
  page never answers and the check at launch dies quietly. Nothing else in the
  app is affected.
- **Why nothing caught it.** It compiled, CI was green on every platform, and
  the page passed every check against a stand-in backend. None of those runs
  the command inside a real app.
- **How it was found, and is now checked.** A locally built copy calling itself
  an older version, pointed at the real release address, with the button
  pressed by a timer. In 1.10.6's code it printed the panic. With the fix
  (version 1.10.5 against the live 1.10.6): it found 1.10.6, downloaded it,
  verified the signature, replaced itself (an unsigned local build became the
  notarized release) and reopened. `docs/SIGNING.md`, "Checking an update for
  real", is the procedure.
- **The fix.** `update_state` and `update_install` are `async fn` and await the
  updater; their calls to the command line go to the blocking pool.
- **1.10.6 cannot take this update by itself.** Install 1.10.8 by hand once;
  from there the button works.

### Balances at a glance: meters, spend, what runs out, your own logos

- **Asked for.** Liam, 2026-10-13, on the first Balances page: "this ui sucks.
  we need as simple as possible at a glance visibility so users can see
  immediately whats low. add meters… for quotas x / max quota, for others where
  user buys credits, x / last purchase quantity… actual company logos like an
  automatic icon resolver… up arrow or down arrow along with % change this
  month. a way to easily see daily, weekly, monthly spend. perhaps some
  filters… especially info to help users who may be running a business".
- **The page.** Four figures first: dollars on hand, dollars spent over the
  chosen span (today, 7 days, 30 days) with ▲▼ % against the span before, how
  many services are low, and which runs out first. A bar per day of dollars
  spent. Then each live service on one line, lowest first: its logo, a meter
  (green, amber under half, red under a fifth), what is left and about how many
  days that lasts, what it spent with its own ▲▼ %, and Top up. A row opens to
  its own days, every figure the provider gave, and which key read it. Filters:
  low, live, needs a look, no live figure, kind of service; order by lowest,
  biggest spend or name. Services with nothing live are folded away.
- **Meters.** A plan's quota is used / limit. Bought credits are measured
  against the balance just after the last top-up this computer saw; until one
  is seen the track is left bare rather than drawn full, and "Set what full is"
  (`passbook balances full PROVIDER AMOUNT`) gives it a mark.
- **Spend and trends** (`passbook_insights.py`). Each live reading is kept,
  numbers only, in `balances-history.jsonl`; spend per day is how the readings
  moved, with a usage counter preferred over a balance (it survives a top-up),
  a counter that fell read as a reset, and a rise read as a top-up, never as
  negative spend. OpenRouter's own daily figures (its activity endpoint, 31
  days, to the same management key) fill finished days, so its trends are real
  from the first minute and are kept past its window. A comparison is only made
  against a fully watched span; only dollars are summed. Runway is what is left
  over the recent daily rate; low is under a fifth or under a week.
- **Logos** (`passbook_logos.py`). From each provider's own site: its declared
  touch icon or largest icon, else `/favicon.ico`, the console's page and then
  the main domain. Checked to be an image by its bytes, capped in size, kept a
  month, handed to the window as a `data:` address. No third party is asked.
  24 of the 25 on Liam's machine resolved; a miss draws the letter.
- **The app** takes a reading at launch and each hour while open, so the
  history has points on days nobody looked.
- Turning Balances off forgets the readings, the history, the marks and the
  logos, and stops alerts.

### Telegram alerts for balances, through your own bot

- **Asked for.** Liam, 2026-10-13: "I also get telegram messages for balances,
  wire that into this too in a generic way so users can supply their own
  telegram bot access token and get the same kinds of alerts I get." His come
  from HivemindOS's hosted supplier monitor; these are the same kinds, worded
  the same way (`passbook_alerts.py`).
- **What is sent.** ⚠️ "X is running low" with a **Top up X** button; 🚨 "X's
  balance could not be read" once a reading has failed twice running; ✅ when
  either clears, once, and only if the alert went out. Repeated every six hours
  while it stays wrong. A message that did not go is tried again, never
  recorded as said.
- **Setting up.** The **Alerts** button on the Balances page: paste the bot
  token (saved as the key `PASSBOOK_TELEGRAM_BOT_TOKEN`) or pick a bot token
  already held, **Find my chat** lists the chats that have written to the bot,
  and turning on sends a test message first and stays off if it does not
  arrive. Or `passbook balances alerts on|off|test|chats|set`.
- **With no window open.** With Balances and alerts both on, the background
  service takes a reading each hour (`_keep_balances_watched`).
- **The token.** Read through the store like any key, recorded as
  `send balance alerts`, sent only in the address of a request to
  `api.telegram.org`. A refusal or a network error is reported in fixed words
  that never include it.

## [1.10.6] — 2026-10-13

### The app updates itself

- **Asked for.** Liam, 2026-10-13: "update our existing passbook please. and if
  passbook app doesnt have an in-app updater, add one". It had none: the app on
  his Mac was 1.7.1 from September beside a 1.10.5 command line, and the
  background service was still running 1.10.2 with nothing saying so.
- **Settings → Updates.** Three rows, because they are three installs: the app,
  the command line, the background service, each with its version and whether it
  is current. One button, **Update to X and restart**, runs `passbook update`
  for the command line and then replaces the app and reopens it. If the command
  line cannot be updated (a locked install wants `sudo passbook update`) that is
  said and the app is left alone, with **Update the app only** beside it. A
  stale background service gets **Restart**, which says it closes the vault;
  it is never restarted for you.
- **Knowing there is one.** The app asks at launch and twice a day and lights a
  dot on Settings. It never installs by itself.
- **How.** Tauri's updater (`app/src-tauri/src/update.rs`). A release now also
  carries each platform's update file, its signature, and `latest.json`
  (`scripts/update-manifest.py`), which the app reads from
  `releases/latest/download/`, an address only a published release has. The app
  installs a file only if its signature verifies against the public key compiled
  in. The private key signs in the release workflow
  (`PASSBOOK_UPDATER_PRIVATE_KEY`) and the manifest job re-checks every
  signature against its file before writing the manifest.
- **`passbook update --json`** also says which version the background service is
  running (`service`, `service_behind`).
- 1.10.5 and earlier have no updater, so this release is the last one installed
  by hand. **Not so: the updater in 1.10.6 does not work. See 1.10.8.**

## [1.10.5] — 2026-10-12

### Balances: what each service account has left

- **Asked for.** Liam, 2026-10-12: a Balances tab with an intro and an
  enable button, so it is opt-in, showing every service balance with top-up
  buttons, starting from HivemindOS's Service Accounts readers and sharing
  them so a fix reaches both.
- **The page.** A new **Balances** page in the app. Off by default; the intro
  says what it reads and how, and **Turn on Balances** opts in (**Turn off**
  stops it). On, it lists each service you hold a key for with its balance,
  plan allowance or usage, when it was read, and **Top up**, which opens the
  provider's own billing page. Refresh asks again.
- **The command.** `passbook balances` (`--all`, `--fresh`, `--json`), plus
  `balances open ID`, `enable`, `disable` and `status`. 57 services, 13 with
  live readers: the ones HivemindOS read, ported with their tests.
- **Safety.** Read-only GETs to each provider's documented endpoint; a key
  never follows a redirect and a 401/403 body is never read. Every read is
  recorded as `read service balances`. Unknown is never zero. Readings kept on
  disk for two minutes hold numbers only, and are reused only for the same
  key: each carries an HMAC fingerprint of its key under a secret kept on this
  machine (`balances-salt`), so a rotated key is read afresh.
- **Shared with HivemindOS.** Its Service Accounts page now reads through
  `passbook balances --all --json --app hivemindos` instead of its own copy.

## [1.10.4] — 2026-10-12

### Every use of a key says what it was for

- **The gap.** The record said which app used which key, and through the broker
  the command; never the purpose. An owner reading it later had a command line
  and had to guess why, and an agent had nowhere to put it.
- **Now.** `passbook run --reason "deploy the gateway Worker"` (also `--why`, or
  `PASSBOOK_REASON` set once for a whole process tree) is recorded beside the
  key and the command: `deploy the gateway Worker (run wrangler)`, and the
  broker's own row adds the full command. The reason is handed down to the
  child as `PASSBOOK_REASON`, so a script that asks for a key of its own says
  the same. `passbook access` shows it under each row (`for: …`), and
  `passbook history KEY` lists what a key has been used for.
- **Saying why is the default, never a requirement.** At a terminal `run` asks
  for one line (Enter skips). A script, a service, CI or an agent that gives
  none runs exactly as before, quietly, and is recorded with its command. The
  MCP tools `run_with_credentials` and `proxy_request` now list `reason` as a
  required field, and the brief tells agents to always pass `--reason`.
- **A plaintext key handed to `run` is recorded at all.** Only sealed values,
  opened by the broker, left a row; on a store that is not encrypted the record
  could not show a key was ever used. `run` now stamps a `read` for the keys it
  hands over that the broker did not open (names only).

## [1.10.3] — 2026-10-03

### A company host is sent no keys and asked for none

- **The leak.** HivemindOS can move a company to another computer, often a
  rented Linux box installed with `--company-host`, and that computer keeps
  only the keys its owner shares to it. HivemindOS fixed its own side on
  2026-10-03 (core `121b5b10a`): the host's collector says
  `envSync.companyHost: true` in `/health`, refuses `GET /env`, and
  acknowledges `POST /env` without writing it. PassBook still found peers by a
  TCP connect alone, so `passbook add` and `passbook rotate` sent every new
  value to the rented box. Thrown away there, but it had still crossed the wire.
- **Now.** Every peer PassBook would send to or pull from comes from
  `passbook_fleet.reachable()`, which now reads each collector's `/health` and
  leaves out any that says `companyHost: true` (nested under `envSync` or at the
  top level; every collector port on that machine is checked). Affected: `add`,
  `rotate`, `sync` (pull, `--push-missing`, `--retry-pending`, `--repair`,
  `--maintenance`), and the peer recovery in `signin`. A company host is not
  queued for retry and is not reported unreachable. `sync --json` lists it under
  a new `companyHosts` field, the plain output says it was skipped, and
  `sync --from HOST` naming one is refused. `passbook_sync.push` makes the same
  check on its own port before posting, so a caller that found a peer another
  way cannot send to one either.
- **A peer whose `/health` does not answer** (an older collector, or another
  app on that port) is treated exactly as before. Only a peer that says it is a
  company host is skipped.
- **Old debts are dropped.** A key queued for a machine before it became a
  company host is removed from `sync-pending.json` on the next `sync --apply`
  instead of being retried, which would send the value.
- **On a company host itself** (`HIVE_COMPANY_HOST=1` in the environment or in
  `company-host.env` under the hive root, the marker HivemindOS setup writes),
  `passbook sync` pulls and sends nothing and says why (`"companyHost": true` in
  `--json`), and `add`/`rotate` keep the write on that machine. This mirrors
  `hive-env-add`, which already does nothing there.
- Not changed: the Machines page (`passbook state`) still finds collectors by
  TCP connect alone, so it can still list a company host as receiving the store.
  It sends nothing; reading `/health` there is a follow-up.

### `sync --json --apply` pulls again, and a collector's port stays on its machine

- **Pulls never landed.** The JSON answer returned before the write, so
  `passbook sync --json --apply`, which is how every collector's `hive-env-add
  --sync-maintenance` runs it, reported keys as pulled and wrote nothing. The
  same keys came back on every pass from 2026-08-26 until now: the NYC Mac
  listed `PASSBOOK_SERVICE_BINDINGS` and `PASSBOOK_USED_IN` every ten minutes.
  The pull now runs before either answer, and the JSON carries `pulled` (what
  was written) beside `wouldPull`, plus `pullHeldBack` when a sealed store
  could not take the values.
- **`AGENT_TELEMETRY_PORT` is per-machine.** The NYC Mac's collector runs on
  8798 because its 8787 is another app, so a peer's 8787 must never arrive
  there. It joins the local-only list, which mirrors `hive-env-add`'s.

### 2026-09-27 12:32 +08:00 — Report blocked access accurately (Uncommitted)

- `vault`, `status`, `check`, and `run` distinguish a process that cannot contact PassBook from a vault that is actually locked. A sandbox permission failure no longer tells an already signed-in user to sign in again.
- Verification: reproduced the same open vault reporting locked inside the sandbox; 81 focused transport, grant, and vault-broker tests pass; the run-command regression group passes all30 tests. No credential access rules or running broker state change.
- Intended commit: `fix: distinguish blocked broker access from a locked vault`.

### `passbook run` records a key only where its value went

- **The false record.** `passbook run --only CLOUDFLARE_INFRA_ADMIN_API_KEY
  --only CLOUDFLARE_ACCOUNT_ID -- sh -c 'CLOUDFLARE_API_TOKEN="$CLOUDFLARE_INFRA_ADMIN_API_KEY"
  npx wrangler pages secret put HIVEVERSE_EARLY_ACCESS_CODES …'`, with an
  access code on stdin, printed "recorded CLOUDFLARE_INFRA_ADMIN_API_KEY on
  pages:lv-hivemindos/HIVEVERSE_EARLY_ACCESS_CODES". The admin key only logged
  wrangler in. It was recorded because it was the only key the command
  mentioned, and `passbook rotate` would have pushed the admin token into the
  access-code secret. A run handing over a single key made the same mistake
  without mentioning it at all.
- **Now.** A key is recorded against a secret only when it is the value
  written: piped in whole (`printf %s "$KEY" |`, `<<< "$KEY"`), given whole
  (`--body "$KEY"`, `--value "$KEY"`, `NAME="$KEY"`), or, when the value comes
  from stdin PassBook cannot see, the secret has the key's own name. This
  covers `wrangler secret put`, `wrangler pages secret put`, `wrangler secret
  bulk`, `gh secret set`, `vercel env add`, `fly secrets set` and `import`,
  and the MCP `run_with_credentials` tool.
- **A login is not a value.** A key the tool signs in with
  (`CLOUDFLARE_API_TOKEN`, `GH_TOKEN`, `VERCEL_TOKEN`, `FLY_API_TOKEN` and the
  like, by name, copied into one, or passed as `--token`) is not recorded on
  the strength of a secret's name. When the run cannot tell, it records nothing
  and prints one line naming the login and the `--used-in "WHERE"` that says it
  explicitly.
- A bulk upload or `fly secrets import` pairs each secret name with the key
  that fills it, instead of recording every key the script mentions under its
  own name.

## [1.10.2] — 2026-09-25

### A change reaches the other machines when it is made

- **The gap.** Replication was pull-only: a key added or rotated here waited for
  each peer to come and ask, and this machine can only answer with a sealed
  value while its vault is open. Three rotated Cloudflare keys stayed on the Mac
  they were set on while the others kept the revoked token.
- **Now.** `passbook add` (a typed key or `KEY=value`) and `passbook rotate`
  send the new value to every machine on the tailnet running a collector. A
  machine that does not take it — asleep, or holding the key back because its
  own vault is shut — is queued for `passbook sync --retry-pending`.
- Piped writes (`--stdin`, `--from-env`) stay local unless `--sync` is given:
  that is how a peer applies our push, and replicating it would bounce every
  change around the fleet. `--no-sync` keeps any write local.
- `PASSBOOK_FLEET=off` hides the tailnet from a process and its children. The
  test suite sets it; a run without it had written its test keys into three
  real stores.

## [1.10.1] — 2026-09-25

### `passbook run` no longer calls an open vault locked

- **The false alarm.** `run --only NAME` decided whether the vault was locked
  after `--only` had narrowed the environment. A name the store does not hold,
  such as a typo or `--only A,B` (read as one key called "A,B"), left nothing
  resolved. `run` then printed "The credential store is encrypted and locked …
  Sign in first: passbook signin" on a signed-in machine and ran the command
  with neither key. The command failed against its service, and agents that
  saw both messages told the owner to sign in again, about ten times across
  sessions. The lock is now judged on the whole store before `--only` applies.
- **`--only A,B` is two keys**, the same as `--only A --only B`.
- **Names are named.** A requested key the store lacks gets "Not in the store:
  NAME. Nothing is locked". A requested key that is present but encrypted and
  unreadable gets its own line with the sign-in hint. A store that really is
  shut still says locked.
- **The brief has a fifth state**, "rejected by its service": set and
  delivered, but the service answers 401 or "invalid token". The fix is a new
  key, not a sign-in. It also says to ask for `passbook signin` only when
  `passbook vault` says locked. The brief's size cap went from 2750 to 3000 for
  it.

## [1.10.0] — 2026-09-25

### Connect GitHub and send keys to it as secrets

- **`passbook github connect`** (or `passbook connect github`) connects an
  account three ways, none of them silent. You can copy your `gh` login after a
  yes, paste a token (hidden prompt, or `--token-stdin`), or use a device-flow
  code with your own OAuth app's client id. The token is checked against GitHub
  before anything is saved. It is stored as `PASSBOOK_GITHUB_TOKEN` (encrypted
  on a sealed store) and the connection is listed beside the other sign-ins.
  `status`, `disconnect`. On a machine that seals reads, connecting binds the
  token to api.github.com, so lookups go through the broker's proxy.
- **`passbook github push`** asks for what it isn't told: keys, repository or
  organisation, environment, and each secret's name (defaults to the key's
  name). It checks GitHub's naming rules and shows which names already exist
  and when they were updated. Replacing one needs a yes or `--overwrite`. Then
  it shows a review and sends. `--repo/--env/--org/--visibility/--name KEY=NAME`
  do the same by flags; `--plan-stdin` is the window's form.
- **`passbook push KEY --to gh:owner/repo[:NAME] [--env E]`** and
  `gh-org:ORG[:NAME] --visibility …` go through the connection when there is one
  (and through `gh` as before when there isn't). Each value is sealed on this
  machine to the target's public key, a libsodium sealed box built from
  `cryptography`'s X25519 and Poly1305 plus XSalsa20. It matches libsodium byte
  for byte. The push is recorded under the chosen name, so `rotate` sends there
  again.
- **The window**: a GitHub group on Sign-ins (connect, disconnect), and **Send to
  GitHub** on selected keys. It goes connect, place, names (with replace
  ticks), review, and shows a result per key. Values never enter the page, and
  a pasted token goes straight to the CLI's stdin.

### Fixed

- Error text in the window's sheets (a request, an import, the sign-in gate)
  used colour variables that were never defined, so errors showed in plain
  ink. They are red now.

## [1.9.0] — 2026-09-25

### PassBook remembers where each key went, and rotates it everywhere

`passbook services` could already push a replaced key to every service holding
it, but the list was empty on the machine it was built for. The only way to
fill it was `passbook services attach`, typed by hand after the fact. Keys were
reaching Workers and GitHub through `passbook run` the whole time, and PassBook
threw that information away.

- **`passbook run` records pushes it recognises.** With `--only KEY`,
  `wrangler secret put` / `versions secret put` / `secret bulk` /
  `pages secret put` / `secrets-store secret create`, `gh secret set`,
  `gh variable set` (flagged as not secret), `vercel env add` and
  `fly secrets set` are recorded after the command exits 0, directly or inside
  `sh -c`. When it can't tell which key went where, nothing is recorded and the
  run says so. The recorded command pushes on stdin or in `$KEY`, never on
  argv. The worker comes from `wrangler.toml`, the repo from the git remote.
- **`passbook run --used-in WHERE [--push-command CMD --push-stdin]`** records
  a place or a push for a script PassBook can't read.
- **`passbook push KEY --to SINK`** pushes and records in one step
  (`wrangler:`, `wrangler-pages:`, `gh:`, `gh-env:`, `gh-org:`, `gh-var:`,
  `vercel:`, `fly:`, `cf-secrets-store:`). Without `--to` it pushes to
  everywhere already recorded. Cloudflare Secrets Store goes through the new
  `passbook sink cf-secrets-store`, which finds the secret by name over the API.
- **`passbook used-in KEY add|remove|list`** notes places nothing can push to.
  They show in `services list`, `history KEY` and `rotate`.
- **`passbook rotate KEY`** takes the new value (hidden, asked twice, or
  `--stdin`), replaces it, pushes to every recorded service, prints a result per
  service and lists the places to update by hand. The previous value is kept,
  as the store held it (ciphertext on a sealed store), until `--confirm`.
  `--rollback` restores it and pushes it back to every service that got the new
  one.
- Every push is a `use` row in the access record, named after the service.
- MCP: `list_services` (names and commands, no values) and `record_used_in` (a
  place, never a command: a command recorded by an agent would run during the
  owner's next rotation holding the new value). A successful
  `run_with_credentials` is recorded the same way `run` is.

### Fixed in the existing push path

- **A stale environment was pushed over the new value.** `services update` and
  `retry` read the value with the process environment winning. An agent started
  by `passbook run` holds the launch-time value, and pushed that. They now read
  the store.
- **On a machine that seals reads, pushes said the key "is not set here".** It
  was set and encrypted: the wrong one of the four states, and the wrong fix. A
  push now re-runs under a grant for that one key, the way sync does.
- **The record could be wiped.** It was read through the environment (a
  `passbook run` child carries a launch-time copy), and a sealed copy read as
  empty. Either way, the next attach wrote a one-entry record over the whole
  thing. It is now read from the store files, and a record this process cannot
  open refuses the change and names the fix. `seal` and the broker's
  seal-on-write leave both records readable. They hold names and commands, not
  values, and no longer count as readable secrets in `status`.
- **Changes to the record never replicated.** It was written without the age
  sync compares, and sync never overwrites a copy of unknown age. So the first
  version reached other machines and nothing after it did. Writes are dated now.
- **`add --replace --update-services all` exited 0 when a push failed.** A
  script read that as "rotated everywhere". It now exits 1.
- **Correcting a failed service's command made `retry` forget it.** The service
  still held the old value. A failed status now survives the correction.
- **Pushes that ran for minutes wrote back an old copy of the record,** undoing
  anything recorded meanwhile. The record is re-read before the results go in.
- **Re-running under a grant from a checkout failed** with "Exec format error":
  `passbook_cli.py` is executable but has no interpreter line. It now runs
  through Python.

Service labels may now contain `:` `/` `@` `+` (`github:owner/repo@production`).
Leading slashes, `..` and shell characters are still refused.

### The brief tells agents not to list process environments

`passbook run` hands secrets to child processes through their environment, and
other processes of the same user can read it. The text written into agents'
instructions now says never to use `ps e`, `ps -E`, `ps eww` or
`/proc/*/environ`, and to use `pgrep -f` for pids. Agents pick up the new text
the next time any `passbook` command runs.

## [1.8.5] — 2026-09-24

### The key list refreshes while you search

The window stopped refreshing whenever a text field had the caret, so it would
not wipe half-typed text, and the search box counted as one. A key added while
the caret sat in "Search keys" was searched for against a list from before it
existed, and the search said there was nothing. The list now keeps refreshing
while you search (your text, caret and focus stay put), and while you type in
any other field the data still refreshes; only the repaint waits.

## [1.8.4] — 2026-09-24

### A lone key from a well-known vendor gets its own heading

A single `ANTHROPIC_API_KEY` was filed under "Ungrouped", a pile of 72 keys at
the bottom of the list, because a family only became a group once two keys
shared it. It looked as if the key had not been saved. Well-known vendors
(Anthropic, OpenAI, OpenRouter, Stripe and others) now keep their own heading
with one key; an unknown one-off prefix still collects under "Ungrouped".
OpenRouter and DeepSeek headings are spelled the way those vendors write them.

## [1.8.3] — 2026-09-24

### Every password prompt shows bullets, or says why it cannot

- `passbook link web` asked for the workspace password with the stdlib prompt,
  which echoes nothing. It now shows a bullet per character, like `passbook add`
  and `passbook signin` (bullets since 1.8.0).
- Where bullets cannot be drawn (input is not a terminal, or the terminal will
  not leave line mode), the prompt now says `(input hidden)` instead of showing
  nothing and looking hung.

## [1.8.2] — 2026-09-24

### A workspace without a password is not offered for a web link

Linking a browser is confirmed with the workspace's password. A workspace that
has none was still listed, and choosing it could only fail as "The password was
not accepted". It now shows as "(no password)" and cannot be picked, the window
says so when no workspace can be linked, `passbook link web` leaves it out, and
a request for one is refused as `workspace-unprotected` before anything is sent.

### A broker left over from before an update is named, not "could not be linked"

`passbook update` replaces the files, not the broker already running from them.
A broker started under 1.7.1 answers app connections but has no web links, so it
refused a link from HivemindOS on the web as "not connected", and the app could
only say "This browser could not be linked".

- A web link now checks the broker offers web links before sending the request,
  and says to run `passbook broker restart` when it does not.
- The broker reports its version, and `passbook update` says when the one still
  running is older than what it just installed.

## [1.8.1] — 2026-09-24

### The app no longer piles up `passbook state` processes

`passbook state` read the whole access record several times to show its last
rows and each key's usage. The record only grows (one machine's reached 1.2GB in
four weeks), so a call took 83 seconds, and the app starts one every five
seconds. About a dozen ran at once, each slowing the others down, and a link
from HivemindOS on the web waited behind them.

- `read_stamps` reads backwards from the end, so it costs the rows asked for,
  not the size of the record.
- Usage per key is checkpointed next to the record
  (`credential-access-usage.json`, owner-only): later calls fold in only the rows
  appended since. A record that no longer matches the checkpoint is counted
  again from the start. Counts now cover the whole record, not the newest
  100,000 rows.
- The app polls once at a time: a tick is skipped while the last one is still
  running.

On that machine `passbook state` went from 83 seconds to about 1.2.

## [1.8.0] — 2026-09-24

### Connected apps can list every workspace, by name

`credential-names` now also answers `workspaceStores`: each workspace's id, its
label, the names of the keys it holds, and whether it is the one the app is
connected to. Values never leave. HivemindOS uses this to show every PassBook
workspace next to its own. The fields that were already there are unchanged,
so older apps see the same answer as before.

### HivemindOS on the web links to a workspace

A browser on hivemindos.app can now hold a workspace's keys. It links the way a
second machine does, with the same protocol (`passbook_link`), so nothing about
what a link is or promises changed:

- The browser makes its own device identity (WebCrypto, non-extractable keys)
  and a pairing token, registers it with the HivemindOS relay, and opens
  `passbook://link?request=<id>&relay=<origin>`.
- PassBook shows who is asking and the browser's code. Linking needs the
  workspace password and a tick that the codes match: the fingerprint check, as
  its own step. The browser shows PassBook's code back when it is done.
- The browser receives every key in the chosen workspace, sealed to it. While
  the workspace is open here, the broker re-seals it every 15 minutes, so a key
  added or changed reaches the browser on its next visit. A locked workspace is
  skipped, never forced open.
- The relay carries a public token one way and an envelope it cannot open the
  other. PassBook contacts only relays on an allowlist (`PASSBOOK_WEB_RELAYS`
  adds more). A browser accepts envelopes only from the PassBook it linked with.
- Unlinking in HivemindOS or with `passbook link web-unlink` stops the next
  envelope, not the last one: keys already sent stay with that browser.

Terminal: `passbook link web <link>`, `web-list`, `web-sync`, `web-unlink`.
Window: the `passbook://link` sheet (`app/ui/weblink.js`, `weblink.rs`).
Tests: `tests/test_passbook_web_link.py` (password and code both required
before anything is sent; the real `accept` opens every envelope; sync on open,
skip on locked, stop on unlink; foreign relays refused). The browser half is
proven against this implementation from the HivemindOS side
(`scripts/test-passbook-web-link-interop.mts`).

### A service can keep one key while the vault is locked

On 2026-09-23 the vault was locked after the broker restarted. Every overnight
service on the machine lost its X credential at once: three study arms stopped
polling for ten hours and a watcher got 401s. The only way to prevent that was
`passbook vault --stay-open on`, which lets anything running as you open the
whole vault with nobody present. Most services need one key, not all of them.

`passbook standing add KEY --app NAME` grants exactly that, and asks for the
vault password because it widens access. The key's current value is sealed a
second time, under an escrow key in the OS keystore (or `PASSBOOK_STANDING_KEY`
where there is none), and written to `standing.json`. When a request for a
sealed key arrives while the vault is locked, and the asking app is on that
key's list, the broker opens the escrow copy. It does this after the same
policy, guard and pin checks every read goes through. `passbook standing` lists
what is kept and whether it still matches the store, and `passbook standing
remove` takes access away.

The escrow records a digest of the store's own sealed value. A key that has
changed since it was kept is refused rather than served stale, and it heals
itself: any read with the vault open re-seals the new value, and a sign-in
refreshes every kept key at once. A key removed from the store stops being
served. Names that any unnamed caller gets (`passbook-run`, `unknown`, `*`) are
refused. The ledger gains `standing` for a use while locked, and `keep` and
`release` for grants and removals, each recorded against the app. The window
has words for all three.

`passbook run --only KEY` now asks the broker for only the keys it names. It
used to request every sealed key in the store and discard the rest before the
child saw them. That still opened, and recorded, keys no command had asked for.

The cost is stated in the command and the README. Anything running as you can
fetch the escrow key, so the kept keys are exposed the way the device factor
exposes the vault, but only those keys.

### A grant says when it was issued

A process started by `passbook run` holds the store as it was at that moment,
and `passbook get` inside it answers from that environment rather than from the
store. That is right for a service using its own credential. It was wrong for
anything passing those values on: the HivemindOS collector runs under
`passbook run`, and on 2026-09-23 it served a pre-rotation credit token under
the store's current timestamp, so every peer took the dead token as the newest
copy. The rotation undid itself three times in one morning.

Every grant now carries `PASSBOOK_GRANT_ISSUED_AT`, the Unix time its
environment was built, at full precision. A caller that replicates can serve a
value only when the store has not changed that key since then, and withhold it
otherwise. An inherited or caller-supplied stamp is replaced, so a nested grant
is dated by its own issue.

### Replacing a key can push it to the services already holding it

Replacing a credential in the store was only ever half a rotation. The copies
already sitting on a Worker, a VPS, a CI secret store or a hosting provider went
on serving the old value until somebody pushed the new one to each of them by
hand, and the list of where those copies were lived in somebody's head. A
rotation got remembered as finished while several services were still holding a
dead key, and the way that surfaced was an outage somewhere else.

PassBook now keeps that list beside the key, with the exact command that put it
there:

    passbook services attach API_KEY cloudflare-worker \
      --command 'wrangler secret put API_KEY --name my-worker' --stdin
    passbook services                       # everything, and how each one last went
    passbook services update API_KEY        # push the current value again
    passbook services update API_KEY --only 1,3
    passbook services retry                 # only the ones that did not land

Replacing a key that has services recorded against it now asks whether they
should follow, and takes `all`, a selection like `1,3` or a service name, or
`no`. The push is sequential, prints each service as it goes, and one failure
never stops the rest: the point is to get as many onto the new value as possible
and leave a list of the ones that did not. That list survives the run, so
`passbook services retry` tomorrow picks up exactly what failed today.

Three things this deliberately does NOT do. It never asks when nobody is there
to answer: a script piping a new value in is told what it could run and pushes
nothing, because writing to a dozen live services is not something to do to
somebody who did not request it. It never puts the value on a command line,
where `ps` would show it to every process on the box — the command receives it
in its environment as `$KEY`, and on stdin when the binding asks for it, and a
command that tries to interpolate the value itself is refused. And it holds no
secret of its own: a binding is a service name and a command.

The record is itself a store key, `PASSBOOK_SERVICE_BINDINGS`, so it replicates
between machines on the sync that already exists rather than needing a new wire
and a matching change in every collector before machines could agree.


### Typing a secret shows bullets instead of nothing

`getpass` echoes nothing at all. On a typed password that is merely austere; on
a PASTED one — which is what a credential store asks for almost every time — the
screen is dead, and the honest reading of a dead screen is "did that work?".
People answer that by pasting again, or by pasting somewhere visible first to
check, which is the one place a secret must never go.

Every prompt that takes a secret now draws one `•` per character: `passbook add
KEY`, the vault password and its confirmation, and `passbook connect`'s
create/unlock pair. The characters themselves are still never echoed, the
bullets are written to the terminal rather than stdout so a redirected stdout
stays clean, and nothing reaches argv or the shell history.

Backspace, Ctrl-U and Ctrl-W erase bullets as they erase characters; a pasted
value arrives in one read rather than crawling in; an arrow key is swallowed
instead of leaving `[C` inside the key; and a multi-byte character draws one
bullet rather than one per byte. Ctrl-C and Ctrl-D behave as before, because the
terminal keeps ISIG rather than being put into raw mode.

Anything that is not a terminal — a pipe, CI, a test — falls straight through to
`getpass.getpass` unchanged, and so does a terminal that will not enter cbreak
mode. A nicer prompt is not worth failing to read a password.

New module `passbook_prompt` (and `py-modules`, without which the installed CLI
would not have it). Driven in tests through a real pseudo-terminal, because a
test that stubs the terminal away would pass just as happily on the version that
showed nothing.

## [1.7.1] — 2026-09-08

### 2026-09-08 — Cross-platform release verification

- Preserve exact service-definition bytes during installation and rollback on
  Windows. Newline translation previously defeated repeated-install detection
  and could change the original file when rolling back. Ordinary credential
  writes keep their existing newline behavior.
- Apply the same exact-byte preservation to original vault metadata during
  failed installation and interrupted recovery, including existing CRLF files.
- Give managed operations a bounded 35-second response deadline instead of the
  two-second broker availability probe. Password-based recovery and HTTPS calls
  could otherwise finish after their caller had already reported a false
  disconnection. The native authorization transport retains its 40-second bound.
- The 1.7.0 build remained a draft after Windows CI found these issues; 1.7.1
  supersedes it without changing the existing source tag.
- Validation: the local candidate passes 1,127 tests with two Windows-only
  skips in 112.27 seconds. Real CLI recovery and a delayed broker pass 17
  focused tests; Windows newline emulation also verifies the rollback paths.

### 2026-09-08 — Preserve credential boundaries during inheritance and import

- Refuse legacy reads, process injection, and proxy requests for credentials
  inherited from a managed workspace. Classify the owning store after local
  overrides, and recognize alternate workspace IDs pointing at the same file.
  Disconnecting a host does not reopen legacy access; unrelated local keys and
  genuine local overrides continue to work.
- Route `link accept` through the same encrypted writer as app and CLI saves.
  Keep an encrypted receiver encrypted, preserve its selected workspace and
  replacement policy, and record changes for synchronization. A locked receiver
  refuses a replacement without consuming the envelope, allowing a later retry.
  A saved value whose metadata update fails is reported as a partial save.
- Initial local release gate: 1,122 Python 3.12 tests pass, with two Windows-only
  skips, in 111.86 seconds. Apple Python 3.9 link and onboarding tests pass all
  64 cases; the inheritance fix passes 396 affected tests on Python 3.12.

### 2026-09-08 — App key replacements participate in fleet sync

- Record a fresh per-key sync timestamp after successful app/CLI additions,
  replacements, and owner imports, including writes sealed by the broker.
  Previously the value changed while its old timestamp stayed in place, so
  newest-wins reconciliation could ignore an edited key indefinitely.
- Stamp the actual destination workspace and only keys that were written.
  Locked, invalid, and kept entries do not acquire a newer timestamp. Serialize
  metadata updates with the existing sidecar lock so concurrent writers retain
  each other's entries.
- Report a partial save if the value was stored but its sync timestamp could
  not be recorded, without exposing values or exception details. This uses the
  existing sync schedule and permissions; it does not force an immediate push
  or resolve pre-existing conflicts by guessing which device is authoritative.
- Validation: the app's `add --stdin --replace` entry path reproduced the
  missing timestamp before the fix. Regression coverage includes a real locked
  then unlocked broker, encrypted addition/replacement, receiver selection of
  the new value, workspace isolation, kept/invalid writes, metadata-write
  failure reporting, and concurrent timestamps. The complete Python 3.12 suite
  passes 1,109 tests with two Windows-only skips in 93.59 seconds; the affected
  Apple Python 3.9 suites pass 211 tests. Included in the 1.7.1 release.

### 2026-09-08 — Apple Python password compatibility

- Fix password vault initialization and encrypted backups on Apple's Python
  3.9 builds that omit `hashlib.scrypt`. Use the existing cryptography dependency
  only when that function is absent, with identical scrypt parameters, 32-byte
  keys, ciphertext formats, and the existing memory ceilings.
- Verify the RFC 7914 test vector, opening vaults and backups across providers,
  wrong-password refusal, and invalid or excessive costs before allocation.
- Honor the host's standard `SSL_CERT_FILE` and `SSL_CERT_DIR` settings for
  managed HTTPS on Apple LibreSSL, which ignores them while loading default
  trust. Keep certificate and hostname verification enabled; untrusted or
  mismatched certificates and invalid trust configuration remain refused.

### 2026-09-08 — Managed application connections

- Connect a verified host to an encrypted workspace with one owner setup flow;
  preserve the desktop's selected workspace and reuse the first existing store.
- Add durable operation requests, authenticated owner decisions, scoped agent
  grants, encrypted key entry, pause/disconnect, and retry-safe HTTPS use.
- Resume approved background access through its own device factor; install
  login startup without interrupting the current broker. Report missing startup
  or locked access accurately and repair removed factors during owner reconnect.
- Provide safe managed MCP tools and owner-approved encrypted peer snapshots.
  Refuse plaintext and arbitrary-process tools on managed workspaces.
- Recover a selected workspace whose encrypted entries arrived without a local
  vault profile. Stage bounded encrypted peer batches, require both owners'
  authorization, verify the replacement, and retain original bytes in a private
  password-encrypted archive before committing the local vault.
- Support 30-day owner-approved peer update permissions. Pin receiving host and
  device identities, check fresh signed refresh proofs, and recheck scope and
  policy on each transfer. Default to exact keys; future keys require separate
  consent. Keep local changes and source removals, and never automatically
  overwrite entries an initial snapshot preserved.
- Preserve committed import receipts across retries and broker restarts. Serialize
  cooperating credential writers and check ciphertext versions before an incoming
  update. Document the remaining cross-file crash/reconciliation limit.
- Preserve explicit workspace context through reads, writes, OAuth refresh,
  grants, and access receipts. Redact provider echoes in header names and short
  values as well as ordinary response data.
- Authorize HivemindOS in the PassBook window with a matching installation
  code, a chosen workspace, and one password confirmation. Signed, expiring
  requests keep the password out of the host's result; the native transport
  bounds output and time, and an expired request can be closed.
- Replace older receiving permissions when owners renew a device connection.
  Repeated updates remain conflict-free, local edits stay intact, and retrying
  a stopped permission cannot reactivate it.

Validation: 1,103 Python tests passed in 91.37 seconds with isolated home, store,
and GPG directories; two Windows-only tests were skipped on macOS. This adds
193 passing tests over the 910-test baseline. The additional Apple Python 3.9
run passed 1,094 tests, skipped ten, and retained one debugger-control failure
that also reproduces in the unchanged checkout: its ordinary Python process
cannot be attached by the debugger, so that interpreter cannot demonstrate the
hardening difference. The vault, backup, and managed HTTPS tests pass on both
interpreters; the three TLS refusal cases send no credentials to the provider.
Installed-wheel setup and the real HivemindOS/WebKit → CLI → broker → HTTPS path
were exercised with synthetic credentials. This evidence was collected from the 1.7.0 development builds.
An installed development wheel also passed isolated setup, broker startup,
authorization, encrypted key creation, reconnect, and disconnect on a physical
Apple M2 Max. An approved HTTPS request ran through its real broker with provider
authentication, response redaction, and idempotent replay. Untrusted certificates
and wrong hostnames were refused before credentials were sent. Both temporary
brokers and their directory were removed; no real store, keychain, login service,
or global certificate settings were used.
Real CLI tests also cover two isolated brokers, 70-key multipart recovery, and a
subsequent password-free encrypted key rotation. Host fleet transport and OS
isolation from unrestricted same-user agents remain separate delivery gates.
Both authorization UI surfaces passed through real owner routes and the broker;
native IPC and operating-system app activation were simulated. Rust checks
compiled the native bridge and its tests; a packaged app, real push delivery,
and keystore access across login or reboot were not verified.
Deletion propagation, bidirectional conflict resolution, automatic lease renewal,
and forced replacement of a running older broker are not implemented; see
`docs/MANAGED_PROTOCOL.md`.

### `policy --reads` no longer pretends to take a scope

`passbook policy --app hivemindos --key PLAID_CLIENT_ID --reads open` exited 0,
printed "Reads are open", and recorded nothing for the app it named. The scope
flags were parsed and then dropped: the reads branch ran first and returned, so
a command that read as touching one key on one app flipped the store-wide switch
for every key on the machine — and left no policy row behind, so `passbook
policy` afterwards showed nothing and the person went looking for a rule that
had never been written. `--mode` was discarded the same way whenever `--reads`
was present.

The combination is refused now rather than made to work, because there is no
scoped `--reads` to implement. A per-app exemption to sealed reads is the list
1.3.0 deliberately removed: an app name is a claim, and anything can call itself
the exempted app. The refusal says that, says nothing was changed, and names the
two flags the person was probably reaching for — `--mode` to govern who may have
a key, `passbook run` to use one without printing it. `--reads` alone still sets
the store's posture in both directions, and `--learn --mode … --reads sealed`
still works, since `--learn` consumes the mode before the seal is applied.

### A revealed credential is drawn, and the window it is drawn in cannot be captured

1.3.0 stopped values reaching callers the broker did not start. It did not stop
them reaching the one caller that is supposed to have them and then leaks anyway:
the window. A revealed key sat in an `<input>`, which meant two things nobody
could undo afterwards.

**It was text, so it was published to the accessibility tree.** `AXUIElement` on
macOS and UI Automation on Windows read it with no screenshot involved — the same
path a screen reader uses, and the path an agent with computer use takes first,
because it is cheaper and more reliable than OCR. Hiding the window from capture
would have protected nothing here.

**It was a JavaScript string, so it could not be erased.** `delete` drops a
reference; the bytes go back to the allocator un-overwritten. And one reveal was
never one copy — escaping, the row template, the page concatenation and
`innerHTML` each made another, so a value left on screen while somebody typed one
letter in the search box minted a fresh set every repaint, none of them erasable.

Neither has a fix on the window's side of the boundary, so the value stopped
crossing it.

- **`reveal_key` returns a token, not a value.** The credential is held in the
  app, rasterised there, and the window fetches a PNG of it from the loopback
  server it already runs. No command in the app hands a credential to the webview
  any more, which is checkable by reading the signatures — and is, by a test.
- **The window is excluded from screen capture.** `NSWindowSharingType::None` on
  macOS, `WDA_EXCLUDEFROMCAPTURE` on Windows, both through tao. Linux has no
  equivalent and gets none; the app's Security page reports which protections
  this platform actually gave it rather than claiming all of them.
- **Copying happens in the app.** `navigator.clipboard.writeText` takes a string,
  so copy was the one path that re-materialised in the window everything else
  avoids — on the row's most-used button.
- **A revealed value hides itself after 30 seconds**, and the app overwrites its
  own copy then rather than at the end of the 45-second hold. The two clocks are
  deliberately unequal and a test pins which one wins.
- **Editing a value became replacing one.** The box opens empty. Pre-filling it
  would have put the old value back into the exact element this change exists to
  empty, and nobody amends the fourteenth character of an API key.
- **`Zeroizing` on the app side.** The three unerased copies `Command::output`
  used to leave behind are overwritten now. That was invisible while the value
  was on its way to a webview that could not erase anything either.

**`reads: sealed` did not cover `reveal`.** It checked the guard list and never
`reads_mode`, so `passbook reveal KEY --confirm KEY` printed values on a machine
whose own refusal message said it does not print them — and `--confirm` skipped
the terminal check that was the only other thing in the way. That is the exact
command an agent reaches for. It is refused now, and the refusal names both ways
through: `passbook run` for a program, and the window for the person whose
credential it is.

**Under a seal the app draws through the broker.** The window is not a process
the broker started, so it no longer reads the value: it asks the broker to spawn
this same binary in a `--draw` mode with no window, which is handed the value the
way every brokered child is, draws it, and writes a PNG the app reads back and
unlinks. The picture comes back through a file rather than the child's stdout
because `passbook run` decodes a child's output as UTF-8 with replacement, which
would destroy every non-UTF-8 byte of a PNG. Copy is refused outright on a sealed
machine: the clipboard is readable by every process on it.

The font is the system's, found by path — nothing is bundled, for the same reason
the icon set is drawn by hand. A machine with no monospace font PassBook can draw
with refuses to reveal rather than falling back to text, which would have quietly
undone all of this on exactly the machines least able to notice.

**What it does not buy** is in the README under *What it does not claim*: the
plaintext is in the app while the hold lasts, capture exclusion is the compositor
cooperating rather than hardware, and none of it touches code running as you that
asks the store directly without opening the window.

## [1.3.0] — 2026-08-30

### A credential can be used without ever being shown

Every surface here answered one question: may this caller HAVE this value. For
an agent that is the wrong question. An agent writes what it observes into a
transcript that is stored, replayed and sent to a model — so a value it reads
has left the machine whatever it intended, and putting a policy in front of the
read does not change that. It makes the copy authorised.

Three holes were found by testing rather than reasoning, and each is closed:

- `passbook get` printed the value. `passbook reveal` printed it and was, by
  design, not policy-gated at all — the same key that `get --app x` blocked
  under an `ask` rule came back instantly from `reveal`.
- `passbook run` handed the child **every** key in the store, not the ones it
  needed, and its output was never filtered.
- the MCP `get_credential` tool put values directly into an agent's context.

**The rule is now provenance, not identity.** Values go only into processes the
broker starts itself. Identity could never carry this: a script, a CLI and an
agent all run through the same interpreter and present the same signature, as
`passbook_peer` has always said. "Did this process descend from a spawn I
performed, holding a key set I chose?" has an exact answer.

- **`passbook run`** now streams through the broker when a guarded key is
  involved or reads are sealed. The child gets the real value; the output comes
  back with it removed. `--only NAME` hands over named keys instead of all 301.
- **`run_with_credentials`** and **`proxy_request`** replace reading, for agents.
  The first runs a command holding the keys; the second fills `{{KEY_NAME}}`
  into one HTTPS request. Both return results, never values.
- **`passbook guard NAME --to host --into 'cmd *'`** binds a key to where it may
  go. A guarded key is never printed — not by `get`, not by `reveal`, not to an
  agent — and is refused for any command or host outside its binding.
- **`passbook policy --reads sealed`** applies that to every key at once.
- **`passbook grants`** shows what holds credentials right now.
- A new `use` row in the record, distinct from `read`, because a row saying
  `read` would assert the one thing that did not happen.

Redaction covers the raw value, all three base64 alignments, hex, URL and JSON
escaping — and holds across chunk boundaries, so a secret split by a pipe does
not pass through as two clean halves. Two real bugs were caught proving it: the
first version missed `echo $S | base64` entirely (the newline shifts the tail),
and the second emitted a form straddling its own buffer cut before redacting it.

### The debugger hole, which turned out not to need custom code

The caveat above was written as "a caller willing to write custom code could
read a value out of process memory". Measured, it cost one command:

    $ lldb -p <broker pid>
    Process 51698 stopped

`lldb` ships with macOS and carries the debugger entitlement, so it attaches to
an unsigned same-uid process without ceremony — the broker holding the data key,
and every child holding a credential in its environment.

- **`ptrace(PT_DENY_ATTACH)`** in the broker before it opens its socket, and in
  every spawned child between fork and exec. `lldb` now gets `attach failed` and
  the target survives. Verified against `lldb` in the test suite, with a control
  case, because a denied attach on a machine where nothing attaches proves
  nothing. Linux gets `prctl(PR_SET_DUMPABLE, 0)`; Windows says it cannot.
- The flag **survives exec**, which is why a child works at all — `wrangler` and
  `npm` are protected without knowing PassBook exists.
- **`passbook harden`** reports what is actually protected. **`--install`**
  locks PassBook's installed tree **in place** — `chown -R root:wheel` — and
  starts the broker from a root-owned LaunchAgent, closing the last user-space
  gap: PassBook's own code being writable by anything running as you. Updating
  it needs root afterwards, which for the code holding a machine's credentials
  is the right way round rather than a cost; `passbook update` says so instead
  of surfacing a bare permission error from `uv`.

  This first copied PassBook to a root-owned `/usr/local/libexec` and ran the
  daemon from the copy. That was wrong, and worth recording: `passbook update`
  runs `uv tool install --force` into the *user's* tree, so the daemon would
  have gone on running whatever it was installed with — indefinitely, silently,
  and invisibly to a version check reading the copy the user updated. A
  credential broker quietly executing last month's redactor is a worse failure
  than the writable directory it was meant to fix. One tree, locked where it is.

A LaunchAgent rather than the service account first sketched here. A daemon
under its own uid has no login keychain, no GUI session for Touch ID, and no
read access to a store in the user's home — and a store it owned could strand
the machine, which this project's spec explicitly forbids a policy from doing.
The Agent runs as you and keeps all three, while the code and the thing that
starts it stop being yours to edit.

### Approved agents, so `always` does not have to mean everyone

`always` for everything is the setting people actually run, because `ask` for
everything asks forty times a day and gets switched off within a week. The
useful middle is a default of `ask` with a named set that does not have to.

- **`passbook approved`** lists every agent this machine can name and what each
  one gets. Three sources: runtimes installed on the disk (`passbook brief`
  already knows fifteen), names that have actually asked (from the ledger, the
  only source reflecting what happens rather than what is installed), and fleet
  peers over Tailscale. Every source is optional — a machine with none of them
  shows an empty list and the command still works.
- **`--add` / `--remove`**, and **`--only`** to make unapproved agents ask.
  An automation that runs at 3am keeps running; a coding agent that has never
  asked for anything has to check in.

Two things this is careful to say rather than imply. An agent's name is a claim
— the same claim `caller()` has always documented — so the list contains an
accident and makes an unfamiliar caller visible; it does not stop something that
decides to call itself one of these. And a policy is enforced *by* the broker,
so on a plaintext store with reads open the list is written down and not in the
path: `passbook run` resolves from the file and asks nobody. That was found by
running it, not by reading it — an unapproved agent ran unattended against a
perfectly correct policy — and the command now says **NOT ENFORCED** with the
two ways to fix it.

### Sealing reads without migrating the whole machine in one evening

`--reads sealed` refused every caller the broker did not start, which is the
guarantee — and on a real machine it meant moving twenty callers at once,
fleet env replication among them. So an **approved** app may still read
directly while it is being converted, and the list shrinks as each one moves
to `passbook run`.

This is a migration path and not a second boundary, which is worth saying
plainly: the app name is a claim, so anything can call itself an approved one
and read what that app reads. **No exemption reaches a guarded key** — a guard
refuses every caller, approved or not, which is why the money-movers are
guarded rather than left to this.

- **A toggle in the window**, under Security, beside the state it reports.
  Sealing does not ask twice; un-sealing does, because that hands values back
  to every program running as you.

### A broker no longer outlives the store it was serving

Ported from a worktree that never landed. A throwaway `HIVE_HOME` — a test tree,
a `mktemp -d`, a container layer — is deleted far more often than it is shut
down, and the broker went on running: listening on a socket in a directory that
no longer existed, so unreachable by anything, and still holding the data key of
a store that was gone. Four were found on one machine, the oldest hours old.

- The serve loop checks, on every accept and every couple of seconds besides,
  that the socket at its path is still the one it bound — **by inode, not by
  name**, so a broker that has been replaced leaves without deleting its
  replacement's socket. Verified: a store deleted under a running broker stands
  it down in about half a second.
- **`passbook broker stop`** sends SIGTERM, which used to end the process where
  it stood: no shutdown, so the data key was never zeroed and the socket was
  left for `stop` to sweep up. Handled now, so every shutdown leaves through the
  same door and zeroes the key on the way out.
- **`passbook broker strays`** finds the older population through the process
  table, since a stray's store is exactly what went missing. `--clear` stops the
  ones it can place and leaves the ones it cannot, naming the command that will
  identify them.
- `broker start` records its store on the command line, which is what makes a
  stray placeable at all — and fixes `start(root=X)` watching X while the child
  bound whatever the environment said.

The Windows pipe has no equivalent failure: its namespace is not a directory and
cannot go missing this way, so the listener reports that it cannot tell and the
check is skipped rather than guessed at.

### Manual sign-in after a reboot, by default, with a switch

Two things had been conflated, and the conflation is why nobody could say what
the machine did. A **device factor** makes `passbook signin --device` work with
no password. **Auto-opening** is something running that sign-in at boot. The
first without the second is what this machine had — and nothing ran it at boot:
no LaunchAgent started the broker, and `serve()` never opened anything. So every
reboot already left the store shut until a person signed in. The exposure was
real; the convenience it was traded for was not being collected.

- **`passbook vault --stay-open`** reports both halves separately, because they
  fail separately and one-without-the-other is the confusing case.
- **`--stay-open on`** enrols the factor and installs a per-user LaunchAgent
  running `broker run --open-with-device`. It states the cost — the opening key
  sits in the OS keystore where any program running as you can fetch it — and
  refuses without `--yes`.
- **`--stay-open off`** removes both and forgets the keystore item.
- **`passbook broker run --open-with-device`** is the flag that does it. A flag
  rather than a behaviour: a broker that opens the vault with nobody present is
  a decision, not a default. If the factor is gone it warns and starts shut,
  because a broker that refuses to start over a missing factor is an outage.

Off is the default and is not a new restriction — it is what the machine was
already doing.

### A capability that could be granted and not taken back

`passbook profile trust-device` stores a wrapping key in the OS keystore so a
job can open the vault at boot with nobody there. Its own warning is blunt about
the cost — "A device factor lets ANY program running as you open the vault
without asking" — and it demands the vault password plus `--yes` before it will.

There was no way to undo it. `remove_factor` had been in `passbook_vault` all
along, exported, correct, and wired to nothing; the only route back was
`passbook profile remove`, which destroys the profile and everything it sealed.
So the one factor whose whole purpose is to remove a human from the loop was
also the one that could not be revoked.

- **`passbook profile untrust-device`** removes it, forgets the keystore item,
  and states the three things that stop working before it will act.

Found by restarting the broker on a machine that had one: the vault locked, and
reopening it took `passbook signin --device` and no password at all. Nothing was
broken — that is precisely what the factor does — but it is not a property
anybody should rediscover by accident.

### The shortest way in was neither of those

Refusing a debugger and owning the code both assume an attacker has to subvert
something. On the machine this was written, nothing needed subverting:

    $ security find-generic-password -s hive-env-vault -w
    <44 bytes of vault key material>

That is the **device factor** — an opt-in that exists so a headless job can open
the vault with nobody there to type a password. `passbook_keystore` has always
said what it costs, in its own docstring: "anything running as you can open the
vault." It was on, and it was the whole attack.

- **`passbook harden`** now checks for it and reports it first, above the
  debugger and the code, because it is the cheapest of the three to exploit.
- **`--keychain-prompt`** rewrites the item with an empty trusted-application
  list, so every read asks a person. An agent cannot answer that prompt.

It is offered, never applied. The prompt breaks the exact thing the device
factor is for, and only the owner knows whether anything here runs unattended —
a watchdog that silently stops surviving reboots is a worse outcome than the
exposure it was traded for.

### Known

- **Root defeats all of it.** That is the ceiling of any user-space mechanism.
- **`--install` was not verified end to end.** It needs root, which the author
  could not exercise from the session that wrote it; the unprivileged paths,
  the plan output and the refusal are tested, the privileged run is not.
- **A command can still send what it was given anywhere**, unless the key is
  guarded. Redaction scrubs our output, not the network.
- **Values under six characters cannot be redacted** from output without
  wrecking it. This is reported per key rather than assumed.
- `reads` defaults to `open`, so upgrading changes nothing until you seal it.

## [1.2.0] — 2026-08-29

### The agents on this machine are told PassBook is here

PassBook installed 46 commands and an MCP server and told nobody. An agent on a
PassBook machine knew only whatever some other installer had taught it, which on
a HivemindOS box meant `hive-env-check` and `hive-env-run` — both of which work,
and neither of which knows the word "sealed".

That gap looked like a PassBook bug from the outside. On a sealed store
`hive-env-run` correctly DROPS the values it cannot open, so an agent asking
after a key saw it as missing, said so, and sometimes offered to add it again —
over a credential that was there the whole time behind a locked vault.

- **`passbook brief`** writes a short block into the context file each coding
  agent already reads: what the store is, how to ask, never print a value, and
  the three states that matter — absent (`passbook add`), sealed with the vault
  locked (`passbook signin`), and refused by policy (`passbook umbrella`).
  Reporting a sealed or refused key as missing is the mistake it exists to stop.
- **Fifteen runtimes**: Claude Code, Codex, Gemini CLI, Amp, opencode, Cursor,
  Windsurf, Cline, Qwen, Continue, Goose, Crush, Hermes, OpenClaw and AEON.
  Written only where a runtime has left a footprint under `$HOME`.
- **The MCP server is registered** with the nine that keep an editable server
  list, so an agent gets `list_credentials`, `check_credentials`,
  `get_credential`, `vault_status` and the OAuth pair as tools rather than
  commands to shell out to.
- **However PassBook arrived.** `passbook install` and `install.sh` do it, the
  desktop app does it in its setup hook, and — because `uv tool install` puts 46
  commands on PATH and executes none of them — the first command anybody types
  does it too. That notice goes to stderr, never stdout: `passbook get` prints
  `KEY=value` and people pipe it into `eval`.
- `brief remove` takes it back out. `PASSBOOK_NO_BRIEF=1` is the escape hatch.
  The broker and the MCP server never brief, because a daemon editing
  `~/.claude/CLAUDE.md` after the terminal closed is not a thing to ship.

Every one of these files belongs to another tool and several already carry a
HivemindOS block, so the text lives between markers, only that span is
rewritten, a backup is left beside the original, and the write is atomic.

There is no `~/AGENTS.md`, which is worth saying because it is the obvious
guess. AGENTS.md is a real standard and it is PROJECT scoped — repo root,
nested files for subprojects, nearest wins. Global context is per-runtime
convention; the nearest thing to a universal one is Amp's `~/.config/AGENTS.md`.

### Known

Six of the fifteen runtimes were verified on a machine that has them. The other
nine come from documentation: their context paths are low risk, but if one keeps
its MCP servers in a shape other than a root `mcpServers` object, registration
writes a key that runtime ignores. Nothing breaks — the write is additive and
backed up — it simply would not take effect.

## [1.1.1] — 2026-08-28

### `passbook update`, and knowing what you are running

PassBook installs from a git URL, which resolves once and then never moves.
HivemindOS's setup script made that permanent: it returned the moment a
`passbook` was on PATH, so a machine kept the version it was set up with and
every later update confirmed it was "already installed".

That is how a dead end fixed before 1.0.0 was still being hit weeks after the
fix shipped — `add` on a sealed store sending you to `signin`, which refused
because no broker was running. Nothing on the machine could say what it was
running, and nothing could move it.

- **`passbook update`** moves this copy to the newest release, pinned to the
  tag rather than the branch: an update that lands on an untested commit is
  worse than no update. `--check` reports without installing; `--json` for
  scripts.
- **`passbook --version`**, which costs nothing — no network, no store, no
  policy. A copy that cannot name itself cannot be diagnosed.
- The upgrade asks the interpreter whether it has pip rather than assuming.
  `uv venv` creates environments without it, so the obvious
  `python -m pip install --upgrade` failed on exactly the machines most likely
  to have uv; it falls back to `uv pip` there.
- Versions compare as numbers, so `1.10.0` is newer than `1.9.0` rather than
  older.

A copy older than this release has no `update` command to run, so it cannot
lift itself. The fix for those is a reinstall, or a HivemindOS setup run:
`install_passbook` refreshes every time now, and keeps the working copy when
the refresh cannot reach the network.

## [1.1.0] — 2026-08-28

### Umbrellas

An umbrella covers projects and holds keys, so one credential serves several
checkouts without going machine-wide.

```
ai apps (umbrella, tags: llm, media)
  ├── ami          (project)
  ├── hivemindos   (project)
  └── ansem        (project)
```

- **`passbook umbrella`** — `new`, `add`/`remove` keys, `cover`/`uncover`
  projects, `reach`, `show-agents`, `open`, `close`, `tag`, `delete`.
- **Closed from the moment it exists**, not from the moment somebody finishes
  filling it in — that window is exactly when a person is interrupted. An
  umbrella covering nothing grants nothing and says so, rather than presenting
  as a key that has gone missing.
- **Reach and visibility are two switches.** An umbrella an agent can see but
  may not use teaches it "there is a media umbrella and it is not mine", which
  one boolean could not express.
- **Deliberately not called a group.** Groups are inferred from key names so a
  large store can be read, and every key falls into one — gating on that would
  put a whole store behind rules nobody wrote. A key's group arranges a listing;
  a key's umbrella bounds a read. `passbook group` is unchanged and still
  decides nothing.
- **A contradiction is reported when the rule is written.** An umbrella covering
  a project whose key is scoped to another workspace, or fenced by a per-key
  rule, reads as a grant and behaves as a refusal. It now says so at the
  keyboard instead of surfacing later as an outage.
- Resolved at `decide_key`, the one place scope, projects and audience already
  meet, so the broker, the MCP server and `passbook matrix` inherit it.

### Add to PassBook

- A platform's API page can hand the key it just minted straight to the app.
  The value travels in a loopback request body — never in a URL or an argv — and
  the window shows which keys, which workspace, and asks for approval before
  anything is written.
- The embed, and a block to paste into an agent that sets it up for you, are in
  the README.

### Importing a `.env`

- `passbook import` gained `--dry-run --json`, `--only` and `--as`, and the
  window gained a drop target. Names are listed without values; a clash offers
  replace or keep-both, and the suggested name climbs (`KEY_2`, `KEY_3`) rather
  than nesting.

### Also

- A documentation site at `docs/`.
- Refusals say which of three things happened — refused, encrypted, or absent —
  because "sign in" over a key that was refused by policy sends you to a repair
  that fixes nothing.
- The modules moved to `src/`, so a test can no longer import the working copy
  in place of a broken install.

## [1.0.0] — 2026-08-28

First public release.

### Windows

Windows was a build target rather than a platform. A signed installer was
produced for it and nothing that came out of that installer worked.

- **The app carries the CLI it depends on.** The window holds no logic of its
  own and asks the command line everything, and the command line was never
  shipped with it. On Windows, which has no system Python, a fresh install
  opened onto "Could not run PassBook: program not found" and the only
  documented setup was `install.sh`, a shell script Windows cannot run. The
  installer now brings a private Python, the modules, and every `passbook`
  command, and puts them on PATH.
- **The broker exists on Windows.** It was a Unix socket or nothing, so
  `passbook signin` raised `AttributeError` on `socket.AF_UNIX` before it began.
  With no broker there is nowhere to hold a data key, which meant a sealed
  store could not be opened on Windows by any route. There is a named pipe
  there now, restricted by a DACL to the account that created it, and it names
  the calling process the way the socket did.
- **The broker outlives the command that started it.** `start_new_session` is
  POSIX, and Windows accepts it and does nothing, so a sign-in lasted exactly
  as long as the terminal that asked for one.
- **`passbook install` installs something Windows can run.** It wrote
  `#!/bin/sh` files with no extension into `~/.local/bin`, which is on nobody's
  PATH there. Now it writes `.cmd` shims into `%LOCALAPPDATA%\PassBook\bin`.
- **The application binary is signed, not only the installer.** Signing ran on
  the bundler's output, by which point the binary was already sealed inside the
  installer. It is signed before it is wrapped, and the release now checks both.
- The publisher reads `Rizzma, Inc.` rather than `hivemindos`, which Windows had
  been deriving from the bundle identifier while the signature said otherwise.
- The app looks for `USERPROFILE` as well as `HOME`, which Windows does not set.
- Broker tests no longer skip themselves on Windows. That skip is why all of
  the above shipped green.

### Sign-ins
- **OAuth grants are a thing PassBook understands** (`passbook oauth`). A grant
  knows which keys hold it, when it expires and how to renew — so a store stops
  seeing three unrelated strings where an account is.
- **The broker renews on read.** Anything asking for a grant's access token gets
  a live one; the broker refreshes, writes back and hands it over. The broker
  runs whenever a credential can be read at all, so a grant no longer dies
  because the app that created it is closed.
- `get_oauth_token` over MCP, so an agent never implements refresh.
- Several accounts per provider — `google:personal` and `google:work` coexist,
  each with its own store keys.
- Tokens live in the store under ordinary key names: sealed with everything
  else, held to the same audiences, in the same record. Only the grant's
  description sits beside it, readable on purpose.
- No vendor client id ships in the provider table, and a test enforces it.

### Agents
- **An MCP server** (`passbook mcp`). Any MCP client — and, through ACP's MCP
  passthrough, any ACP editor — learns on connect what this machine holds, what
  it may read, and how to ask. `list_credentials` returns names and groups and
  never values; `get_credential` returns exactly one, checked and recorded.
- The agent's name arrives as a claim in the handshake and is used for policy
  and the ledger, never as authentication. Documented as such.
- A copy-and-paste block in the README that sets a machine up end to end through
  whatever agent you already use.

### Organising a large store
- **Groups**, inferred from the names you already use, because tagging three
  hundred keys by hand never finishes. A family becomes a group once two keys
  share it; anything set by hand wins.
- **Audiences** — `all` (the default), `include`, or `exclude` — answering "who
  is this key for" rather than "how is this app handled". An audience is a bound
  that outranks every mode, unlock and approval.
- **`passbook matrix`**, every key against every agent that has actually asked,
  read out of the ledger rather than only the ones you configured.

### Fixed
- `write_policy` listed its sections literally and so dropped anything new: an
  audience was printed, written without, and gone on the next read. Both the
  read and write paths now carry sections they do not recognise, so an older
  PassBook sharing a store cannot delete a newer one's data.
- The MCP server enforces audiences itself. `passbook.request()` falls back to
  reading the file when no broker is running — right for a plaintext store on a
  machine with no daemon, and wrong at that door, where it would have handed an
  agent a key the owner had excluded.

### The store
- One credential store per machine at `$HIVE_HOME`, else `~/.hivemindos/.env`,
  resolved the same way by every app that opts in (`docs/SPEC.md`).
- `ensure()` provisions or links in one idempotent call; `request()` is the
  narrow door that names what it needs and leaves a receipt.

### Encryption and sign-in
- **Vault (v2)** — values are sealed under a per-profile data key that is never
  written down. The key is wrapped by one or more factors: a password
  (`hashlib.scrypt`), a passkey (WebAuthn PRF), or optionally the machine's own
  keystore. Changing a password rewraps 32 bytes rather than re-encrypting every
  value.
- The data key lives only inside a signed-in broker process. Callers receive
  values, never the key, so a compromised client cannot decrypt the store on its
  own or pass the key on.
- `passbook secure` does profile, seal, broker and sign-in in one prompt.
- `passbook unseal` puts everything back. An encryption you cannot reverse is
  one nobody turns on.
- Values behind a framework's public prefix (`NEXT_PUBLIC_`, `VITE_`,
  `REACT_APP_`, `PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`, `NUXT_PUBLIC_`) are left
  readable by default: a build inlines them into a browser bundle long before
  anybody could sign in, so sealing one protects nothing and breaks the build.

### Access control and audit
- Per-app, per-key modes: `always`, `ask`, `window`, `never`, with time-boxed
  unlocks.
- A broker that serves every request over a `0600` socket and stamps it.
- Hash-chained access receipts, wire-compatible with GitLawb proof chains.
- On macOS, a caller that is a signed bundle can be identified by asking the
  kernel. The verdict is three-valued — `verified`, `unsigned`, `unknown` — and
  an `unknown` is never treated as a `verified`.

### Portability
- The vault is `hashlib` and AES-GCM only, so it opens the same way on macOS,
  Windows and Linux. OS keystores are an optional convenience, never the floor.
