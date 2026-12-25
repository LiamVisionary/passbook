<h1 align="center">
  <img src="docs/logo.png" alt="PassBook" width="420">
</h1>

<p align="center">
  <a href="https://github.com/LiamVisionary/passbook/actions/workflows/ci.yml"><img src="https://github.com/LiamVisionary/passbook/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/LiamVisionary/passbook/releases/latest"><img src="https://img.shields.io/github/v/release/LiamVisionary/passbook?label=download" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
</p>

**Stop pasting API keys into .env files.**

Ship three apps and you get three credential stores. The same OpenAI key sits
in three `.env` files, so rotating it means finding all three, and the one you
miss is the one that breaks in production. Delete it from one project and two
copies are still sitting on your disk.

PassBook fixes that by agreeing on a path instead of building a sync protocol.

Every app resolves the same file by the same rule. So provisioning and linking
are the same operation. The first app that needs credentials creates the store,
and every app installed after it finds that file and adopts it. Nothing forks,
so nothing has to be merged.

Your other machines can borrow from it. Named keys, for a period you set, after
you confirm a code out of band. Not the whole store.

![Keys grouped by vendor, each value hidden until you reveal it](docs/app-keys.png)

There is a desktop app and it holds no logic of its own. Every question it
answers goes through the same command line an agent or a script would use. What
you see here, you can do from a terminal.

---

## Contents

- [Install](#install)
- [Use it](#use-it)
- [Workspaces](#workspaces)
- [Signing in](#signing-in)
- [Encryption](#encryption)
- [Who can read what](#who-can-read-what)
- [Where a key lives, and rotating it](#where-a-key-lives-and-rotating-it)
- [Activity](#activity)
- [Balances](#balances)
- [Fleet replication](#fleet-replication)
- [Devices](#devices)
- [The relay, and plans](#the-relay-and-plans)
- [Sign-ins that stay alive](#sign-ins-that-stay-alive)
- [Add to PassBook](#add-to-passbook)
- [Agents](#agents)
- [The broker](#the-broker)
- [Backup](#backup)
- [On screen](#on-screen)
- [Updating](#updating)
- [What it does not claim](#what-it-does-not-claim)
- [Reference](#reference)

PassBook 1.7.1 adds a managed host protocol for durable
workspace connections, agent approvals, and credential-use tools. See the
[implemented protocol and its security limits](docs/MANAGED_PROTOCOL.md) and
[remaining acceptance criteria](docs/MANAGED_INTEGRATIONS.md). Host applications
must integrate this protocol to provide their setup and approval experience.

A local MCP agent in a managed workspace can use `credential_use` without a separate host connection. PassBook shows the request on the normal approval card. An agent connected through a host keeps that host’s approval path. Explicit restrictions still apply. Neither path hands a key to the agent.

For requests with images, `passbook use` and MCP `credential_use` accept up to 16 MiB of UTF-8 JSON per HTTP operation, including base64 and metadata. MCP `proxy_request` accepts a JSON body up to 16 MiB. Hosts and providers may set lower limits. If the running service is too old, open the updated desktop app. It finishes the switch when idle. Reconnect any MCP client still running the previous adapter.

A paired agent can propose a transaction on Base with `transaction_send`. PassBook tries it on the network, shows what it would do, and signs it on your computer when you allow it. The agent gets the result, never the key or a signed copy. You can give one call on one contract a daily limit of $1, $5 or $20. What it shows is the result of trying it: a contract can still act differently once it is sent.

For local Evidence Lab signatures, choose the `bee-self-test-commit` signing operation with the exact staged commit text. Check the file names and SHA-256 fingerprint before approving. Each approval signs one payload locally. No network request is made for signing.

---

## Install

Grab the app from [releases](https://github.com/LiamVisionary/passbook/releases/latest).

The app is complete on its own, on every platform: it carries its own Python and
its own copy of the command line, and the window runs those and nothing else. It
types your vault's password into that program, so it does not use a `passbook`
or a `python3` it finds in your home folder or on PATH, which any program
running as you could have replaced. Nothing needs to be on the machine first.

On Windows the installer also puts every `passbook` command on your PATH, and
takes them back off when you uninstall. On macOS and Linux, the commands in a
terminal (which is what coding agents use) are a separate install:

```bash
./install.sh
```

On Windows:

```powershell
.\install.ps1
```

That is the whole setup. It finds a Python, installs the commands, provisions
the store, and prints what it decided.

Encryption and linking need `cryptography`, which is not in the standard
library. On Homebrew, Debian and Ubuntu you cannot install it into the system
Python, because all three mark theirs externally managed and refuse (PEP 668).
So setup does not ask you to. It provisions its own interpreter under
`~/.hivemindos/passbook-runtime` and points the commands at that. It touches
nothing the machine already relies on and needs no root.

If that step cannot run, because there is no network or no build tools, setup
still finishes. Everything except encryption and linking works, it says so
plainly, and `passbook install` picks up where it left off later.

Already have `uv`? Same job. The name `passbook` on PyPI belongs to an
unrelated project, so install from here:

```bash
uv tool install git+https://github.com/LiamVisionary/passbook
```

Or copy `passbook.py` straight into a project. One file, no dependencies, no
install step. That copy gets the store, the precedence rule and the scoping.
Encryption and linking are the parts that need the runtime.

### Set it up with an agent

Paste this into Claude Code, Codex, Cursor, Copilot, anything that can run
commands on your machine. It installs PassBook, wires the agent into it, and
leaves the machine working.

````text
Set up PassBook on this machine for me, end to end.

PassBook is one credential store per machine, shared by every app that opts in,
so an API key gets pasted once instead of once per project. Repo:
https://github.com/LiamVisionary/passbook

Do all of this, and tell me what you find at each step:

1. Install it. Prefer a tool installer so it gets its own environment:
   uv tool install git+https://github.com/LiamVisionary/passbook
   (or ./install.sh)
2. Run `passbook status` and tell me where the store is and how many keys it holds.
3. Encrypt it with `passbook secure` if it is not encrypted already. Tell me
   which keys it leaves readable and why.
4. Add yourself over MCP: `claude mcp add passbook -- passbook mcp`
5. Show me `passbook apps` so I can see what has asked for a credential.
````

---

## Use it

```python
import passbook

passbook.ensure(app="my-app", name="My App")   # idempotent: creates or adopts
passbook.apply()                               # fill in what the process lacks
```

```js
import { ensure, apply } from './passbook.mjs';
ensure({ app: 'my-app', name: 'My App' });
apply();
```

Then read credentials from the environment as you already do. The store is a
fleet wide **default**, never an override. A value exported into the process, or
set in the project's own `.env`, always wins.

For an app that should ask for what it needs rather than inherit everything:

```python
key = passbook.request(["OPENAI_API_KEY"], app="my-app", reason="image render")
```

Both read the same file today, so `request` grants no less than `apply` does.
The difference is that an app written against `request` can be moved behind a
broker that says no to a key it was never granted. An app written against
`apply` cannot.

### On the command line

```bash
passbook-check OPENAI_API_KEY          # set or missing, never the value
passbook-add OPENAI_API_KEY            # prompts without echo
passbook-run -- npm run dev            # run with the store loaded as a base
```

Use the bare `passbook-add KEY` prompt. A value typed as `KEY=value` lands in
shell history and is briefly visible to `ps`.

---

## Workspaces

A machine can hold several stores, and each one has its own key.

That second half is the part that matters. A workspace is not a folder. It is a
set of credentials plus the thing that opens them, so picking a workspace and
picking whose key you are holding is one decision, not two. Sign in to Personal
and the Acme keys stay encrypted, on the same disk, in the same second.

![The workspace picker: Personal, Acme and Lab, each with its own key](docs/app-workspaces.png)

Values sealed by one workspace cannot be read by another. A new workspace starts
able to open nothing, which is the correct starting point for anything holding
somebody else's credentials.

```bash
passbook workspace                       # what is here, and which is active
passbook workspace use acme              # switch
passbook signin --workspace acme         # open that one, leave the rest shut
passbook signout --workspace acme        # shut it, leave the rest open
```

Reads layer the machine store, then the workspace store, so a workspace inherits
the machine's keys and a more specific value wins. **Writes go to the
workspace.** That is the half people get bitten by. A key added while you are
scoped to a client's workspace must not appear machine wide, or `"inherit":
false` would be decoration.

```json
{"activeWorkspaceId": "acme", "workspaces": [
  {"id": "main"},
  {"id": "acme", "inherit": false}
]}
```

`"inherit": false` cuts the machine store out entirely. Use it for anything
holding someone else's credentials. Siblings never see each other either way.

`HIVE_WORKSPACE` wins for a process that sets it. Otherwise the active workspace
comes from HivemindOS's own `workspaces.json`, and PassBook writes that same
file rather than keeping a copy. Two records of which workspace is active would
disagree the moment either app changed one, and each would go on showing the
truth as it knew it.

Both reference implementations resolve this identically and a test asserts it
across runtimes. That is not tidiness. If they diverged, a Node process and a
Python process on one machine would see different keys, and the same provider
would work in one and fail in the other with nothing to point at.

---

## Signing in

The store is encrypted. Something has to open it, and there are three ways.

![Signing in to a workspace with Touch ID or a password](docs/app-signin.png)

| | Where it works | What it is |
|---|---|---|
| **Password** | everywhere | `hashlib.scrypt` over the password you chose |
| **Touch ID** | the desktop app, on a Mac with biometrics | LocalAuthentication, in front of a key only the app may read |
| **Passkey** | a browser | a WebAuthn PRF secret |

Be exact about the last two, because the difference is not obvious and it cost
us an afternoon.

**Passkeys need a browser.** A passkey is bound to a domain and the ceremony
runs in a browser. A desktop window is neither. Measured from inside PassBook's
own webview, WebAuthn's `isUserVerifyingPlatformAuthenticatorAvailable()`
answers false, and it keeps answering false when the window is served over
`http://localhost` and when the app is signed with a Developer ID. So the
desktop app does not offer passkey enrolment. A passkey made in a browser opens
the same vault.

**Touch ID is what the desktop app offers instead.** It is LocalAuthentication,
the native API, in front of a device key the app makes and keeps. It needs no
domain, no browser and no entitlement.

The key sits in a login-keychain item the signed app created, so macOS hands it
to that app and asks for your Mac password before handing it to anything else.
`security find-generic-password` does not print it and `passbook signin --device`
from another program opens nothing. It used to be in the keystore, put there by
the command line, where any program running as you could fetch it; a Mac set up
that way is moved over when the app next starts. Two limits: the key is not bound
to your fingerprint (that needs a keychain a Developer ID app cannot reach
without a provisioning profile), so the prompt is the app's own, and another
program can delete the item, which costs you one typed password.

"Open at restart" in the app works the same way on a Mac. A login agent starts
PassBook, which opens the vault with that key and leaves. The cost is an open
vault with nobody asked; no key goes where another program can read it.

```bash
passbook signin              # opens the vault, starts the broker if none is running
passbook signin --for 8h     # or put a clock on it
passbook signout             # shut it
```

**A sign-in does not expire on its own.** It used to close after eight hours,
which is a rule about a person at a desk and the wrong rule for a machine
running agents overnight. A vault that locks itself at four in the morning stops
the work rather than protecting it, and what people do about that is stop
encrypting the store. Ask for `--for 8h`, `--for 1d`, anything up to a week if
you want a clock.

Leave `--for` off and the workspace keeps whatever length it is already on. That
matters more than it sounds: signing in a second time, to switch profile or
right after adding Touch ID, used to quietly turn a session somebody had boxed
to an hour into one that never ends.

### Locking the window is not locking the vault

They are two different decisions and the app keeps them apart.

**Lock** closes the window. It asks for a factor to get back in, and it survives
quitting the app. It does not touch the broker, so agents keep working. That is
the point. Closing your laptop lid should not stop the overnight run.

**Agent access** is the other lock, and it lives on the lock screen where
somebody is already thinking about what they leave open. Closing it drops the
data key and nothing on the machine can read a credential until you sign in.

The window lock stops a person at your keyboard. It does not stop code running
as you, and nothing here could. That code can read the store directly.

### Keys a service keeps while the vault is locked

A reboot, an update or a crash drops the data key, and every service that reads
a credential overnight fails until somebody signs in again. `passbook vault
--stay-open on` fixes that by letting anything running as you open the whole
vault. Most services need one key, not the vault, so you can grant that one key
instead:

```bash
passbook standing add X_API_BEARER_TOKEN --app kol-arms      # asks for the vault password
passbook run --app kol-arms --only X_API_BEARER_TOKEN -- node arm-runner.mjs
passbook standing                                            # what is kept, for whom
passbook standing remove X_API_BEARER_TOKEN --app kol-arms   # take it back
```

While the vault is locked, the broker gives that key to that app and to nothing
else. Policy, guards and pins are still checked first, so standing access only
gets a key past the lock. Every use is recorded, and so are grants and removals.

A rotated key is not served from the old copy. If the key has changed since you
granted access, the app is refused until you next sign in. At that point
PassBook seals the new value on its own. A key deleted from the store stops
being served straight away.

**What it costs.** The copy is sealed under a key held in the OS keystore, and
anything running as you can fetch that key. So the kept keys are exposed the
way the device factor exposes the whole vault, but only those keys. The app
name is a claim until you pin it with `passbook pin`. Names that any unnamed
caller gets, such as `passbook-run`, are refused. The copy stays on this
machine and never syncs.

---

## Encryption

By default the store is a plaintext file that anything running as you can read.
One command changes that:

```bash
passbook secure
```

It creates a profile, encrypts every value, starts the broker and signs you in.
From then on the file holds ciphertext, and the key that opens it exists only
inside a signed-in broker process. Never on disk, never handed back to a caller.

The password you choose is the one thing between a copy of that file and what is
in it, so it has to be at least twelve characters and not one of the handful
anybody tries first. Three or four unrelated words is enough; nothing is asked
about capitals or symbols. Change it later with `passbook password`, which takes
the one it has now and re-encrypts nothing.

![Security settings: encryption, profiles, recovery and backup](docs/app-security.png)

```bash
passbook unseal        # put everything back in the clear, permanently
```

The way out is as visible as the way in. An encryption you cannot reverse is one
nobody turns on.

### How it holds the key

A value is encrypted under a per-profile **data key** that is never written
down. The data key is wrapped by one or more factors, and opening the vault
means satisfying one of them. Changing a password rewraps 32 bytes. It does not
re-encrypt your values.

Everything in the critical path is `hashlib` and AES-GCM. No Keychain, no DPAPI,
no libsecret. So the vault opens the same way on macOS, Windows and Linux.

The OS keystore is the exception, and it is opt-in: `passbook profile
trust-device` and `passbook vault --stay-open on`, for a machine with nobody at
it. It hands the opening key to anything running as your account, which is the
exact property the rest of this removes. The desktop app on a Mac does not use
it: Touch ID and "open at restart" there rest on a key only the app may read
(above).

### What it leaves readable

Values behind a framework's public prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`,
`PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`, `NUXT_PUBLIC_`) are left in the clear. A
build may need those settings before sign-in. A prefix does not guarantee that a
value is safe to expose. Keep secrets out of public settings. `secure` prints every key
it is leaving readable, and why, before it does anything.

Add your own with `--skip`, for a feature flag some boot hook reads.

Click the vault status in the sidebar to review unencrypted entries and the
rules that keep specific settings readable. The **Keys** filters separate
**Needs encryption** from **Readable by rule**. Both lists remain visible
in the full plaintext count returned by `passbook vault --json`.

To repair unexpected plaintext in an open, encrypted vault, run
`passbook seal --repair NAME OTHER_NAME`. PassBook checks the existing
encrypted entries against the current profile and verifies the new encryption
before writing. It refuses entries covered by an exception and preserves sync
timestamps.

PassBook's own record of where keys were sent (`PASSBOOK_SERVICE_BINDINGS`,
`PASSBOOK_USED_IN`) is never sealed either. It holds service names and commands,
never a value, and the commands that maintain it run without signing in.

### If you forget the password

A vault wrapped by one password is one forgotten password away from gone.

```bash
passbook recovery          # shows a code, once
passbook signin --recovery
```

The code is about 150 bits in six groups, and PassBook keeps only enough to
check it, so it cannot show it to you twice. It reads back however you type it:
lower case, hyphens dropped, `O` for `0`, `I` or `L` for `1`. Refusing that
would be refusing someone the only copy of their vault over typography.

---

## Who can read what

A store with a few hundred keys is a flat list nobody reads and a policy nobody
reviews. Four bounds exist for that, and each one answers a different question.

Open a key in the app and all four are on the row.

![One key open: when to ask, who it is shared with, which apps, which projects](docs/app-key-detail.png)

### Groups arrange the store

Inferred from the names you already use, because any scheme that needs you to
tag three hundred keys by hand never gets finished.

```bash
passbook group            # what is in here, arranged
passbook group set "Payments" STRIPE_SECRET_KEY STRIPE_WEBHOOK_SECRET
```

`OPENAI_API_KEY` and `OPENAI_BASE_URL` are already telling you they belong
together. A family becomes a group once two keys share it. A group of one is a
flat list wearing a costume. Anything you set by hand wins.

### Umbrellas cover several projects with one set of keys

The groups above arrange a store; they decide nothing. An **umbrella** is the
one that governs: it covers projects, holds keys, and bounds a read. Two nouns
because they answer different questions — a command whose meaning depends on
invisible state is one you stop trusting.

```bash
passbook umbrella new "ai apps" --tag llm --tag media --note "keys the AI products share"
passbook umbrella add ai-apps OPENAI_API_KEY SHARED_MEDIA_KEY
passbook umbrella cover ai-apps ami hivemindos ansem
```

```
ai apps  (its own projects, not shown to agents)
    tags:     llm, media
    projects: ami, ansem, hivemindos
    keys:     2  (OPENAI_API_KEY, SHARED_MEDIA_KEY)
```

Those keys now read from those three checkouts and nowhere else.

**Closed from the moment it exists**, not from the moment you finish filling it
in — that window is exactly when you get interrupted. An umbrella covering
nothing grants nothing, and says so rather than presenting as a missing key:

```
Refused: OPENAI_API_KEY — the ai apps umbrella is closed and covers no projects yet
```

#### Reach and visibility are separate

Who may **use** it and whether agents can **see** it are two switches, so the
useful middle is reachable: an umbrella an agent can see and may not use, which
teaches it "there is a media umbrella and it is not mine" instead of teaching it
nothing.

```bash
passbook umbrella reach ai-apps everyone     # or: members
passbook umbrella show-agents ai-apps        # --hide to stop
passbook umbrella open ai-apps               # both, the common corner
passbook umbrella close ai-apps              # neither
```

#### How it sits beside workspaces

They look alike and they are different axes, so they compose rather than
compete:

| | decides | granularity |
| --- | --- | --- |
| **workspace** | which store a key lives in | one per process, `HIVE_WORKSPACE` |
| **umbrella** | which projects may read it, inside that store | a project can be under several |

A project name is the basename of its git root, so an umbrella needs no
per-checkout configuration — that is the thing a workspace cannot do.

Both bounds must say yes. The hazard is not either being wrong but the two
disagreeing, where a rule reads like a grant and behaves like a refusal, so a
contradiction is reported when you write it rather than found in an outage:

```
These will not do what this umbrella says:
  CLIENT_SECRET is scoped to the acme workspace, so this umbrella cannot reach it from main
```

Two boundaries worth knowing:

- **Inferred groups never bound anything.** Every key belongs to a family
  derived from its name, so if that gated reads, one umbrella would put the
  whole store behind rules nobody wrote. A key is governed only by being put
  under an umbrella by hand.
- **A rule on the key itself wins.** `passbook projects set` on one key outranks
  its umbrella, the same way an explicit group beats an inferred one.

Like every bound here, an umbrella is enforced by the broker. A machine with no
broker running is never locked out by one.

### Scopes say how far a key reaches

```bash
passbook scope set CLIENT_SECRET --workspace    # this workspace only
passbook scope set OPENAI_API_KEY --machine     # every workspace here
passbook scope set DEPLOY_KEY --tailnet         # and lendable to linked devices
```

**Only the workspace a key came from can change its reach.** A workspace you
share a key with can read it and can see the scope. It cannot pass the key on.
Otherwise sharing would hand over the power to share onward, which is not
sharing, it is giving it away.

`tailnet` is a permission, not a sync. Widening a scope makes a key eligible to
be lent and does not move it anywhere by itself.

### Audiences say who a key is for

```bash
passbook apps                                     # every restricted key
passbook apps set ADMIN_TOKEN --only passbook-app
passbook apps set TRADING_KEY --block claude-code cursor
passbook apps set ANALYTICS_KEY --everyone        # back to the default
```

A caller says who it is with `--app`, or by setting `PASSBOOK_APP` once. Every
PassBook call in that process tree carries it, including whatever `passbook run`
starts, so an agent harness names itself once instead of threading a flag
through code it does not own.

An **app** here is whatever declared a name when it asked. A background daemon,
a command line, a project's build, an agent over MCP. They all land in the same
field, so the surfaces call the whole set apps rather than claiming every one of
them is an agent.

Every key is readable by every app until you say otherwise. An audience is a
**bound**, not a preference: a key that excludes an app is refused for that app
whatever the mode, unlock or approval says. That is what makes it safe to hand
someone the shape of their whole store and let them fence off the three keys
that matter.

![Apps that have asked, and the grid of every key against every app](docs/app-apps.png)

### Projects limit a key to a checkout

An agent is one process that moves between checkouts, and its name does not
change when it does. So an agent trusted with the deploy key carries that trust
into every repository you point it at, including one whose README contains an
instruction somebody else wrote.

```bash
passbook projects set DEPLOY_KEY --only acme
passbook projects set SCRATCH_KEY --without prod
passbook projects set DEPLOY_KEY --every
```

A project is `PASSBOOK_PROJECT`, else the basename of the nearest git root. It
is a claim its caller makes, exactly like an app name. It stops a confused agent
reaching across checkouts. It does not stop someone who already runs code as
you.

One asymmetry worth knowing. A caller that names **no** project is not on an
`--only` list, because otherwise running outside any checkout would be the way
around every project rule. A `--without` list still lets it through, since no
project named is not the named one.

### Before a key changes

Everything above is about reads. These are about changes.

```bash
passbook confirm delete          # removing a key now waits for you
passbook confirm modify
passbook confirm add --off
```

All three are off by default, because a machine where every `passbook add` waits
on a dialog is one where people stop using `passbook add`. Turned on, they give
the store a property its encryption does not: **its contents cannot change
quietly.** Encryption stops a stolen laptop reading your keys. This is what
catches an agent helpfully fixing one.

They are separate toggles because they are different questions. Wanting to be
told before a credential is *replaced*, the change that breaks things silently
because nothing errors and it just starts talking to the wrong account, is not
the same as wanting a dialog for every new key.

A change that asks waits in the window and raises a system notification. Nothing
is written until you answer, and two things count as no. **No broker running**
refuses the change rather than letting it through, because a toggle whose
enforcement disappears with a daemon is not a toggle. **Nobody answering** times
out and the key is left alone.

---

## Where a key lives, and rotating it

Replacing a key in the store is half a rotation. The copies on a Worker, in a
GitHub secret, on Vercel or Fly keep the old value until someone pushes the new
one to each of them. PassBook keeps the list of those copies next to the key,
with the command that put each one there.

**Pushes record themselves.** Put a key somewhere through PassBook and it is
written down:

```bash
passbook push OPENAI_API_KEY --to wrangler:site-api --to gh:acme/app
passbook run --only OPENAI_API_KEY -- sh -c 'printf %s "$OPENAI_API_KEY" | npx wrangler secret put OPENAI_API_KEY'
```

`run` recognises `wrangler secret put` (and `versions secret put`, `secret
bulk`, `pages secret put`, `secrets-store secret create`), `gh secret set`,
`gh variable set` (flagged: not secret), `vercel env add` and `fly secrets set`,
directly or inside `sh -c`. It records only after the command exits 0, and only
when an `--only` key is the value written: piped in whole (`printf %s "$KEY" |`),
given whole (`--body "$KEY"`), or, when the value comes from stdin PassBook
cannot see, the secret has the key's own name. A key that only signs the tool
in (`CLOUDFLARE_API_TOKEN="$ADMIN_KEY" wrangler …`) is not the value. When it
can't tell, it records nothing and says so; say it yourself with `--used-in`.
What it records is a command that pushes the value on stdin
or in `$KEY`, never on the command line, even if yours used `--body "$KEY"`.
The worker comes from `--name` or `wrangler.toml`, the repo from `--repo` or the
git remote.

For a script PassBook can't read, say it yourself:

```bash
passbook run --only KEY --used-in "deploy box" --push-command 'ssh box "cat > /etc/app/key"' --push-stdin -- ./deploy.sh
```

`passbook push --help` lists every `--to` form: `wrangler:WORKER[:NAME]`,
`wrangler-pages:PROJECT`, `gh:OWNER/REPO`, `gh-env:OWNER/REPO:ENV`, `gh-org:ORG`,
`gh-var:OWNER/REPO`, `vercel:ENVIRONMENT`, `fly:APP`,
`cf-secrets-store:STORE_ID[:NAME]`. Cloudflare Secrets Store has no put-by-name
command, so that one goes through `passbook sink cf-secrets-store`, which finds
the secret by name over the API with `CLOUDFLARE_API_TOKEN` and
`CLOUDFLARE_ACCOUNT_ID` from the store.

**Places nothing can push to** are noted by hand, and show up in the same list:

```bash
passbook used-in OPENAI_API_KEY add "NYC Mac launchd plist" --note "restart the agent"
passbook used-in OPENAI_API_KEY          # everything recorded for it
passbook services list                   # every key, every service, every place
passbook history OPENAI_API_KEY          # the same footprint, then who read it
```

**Rotating** uses all of it:

```bash
passbook rotate OPENAI_API_KEY           # asks for the new value twice, hidden
passbook rotate OPENAI_API_KEY --confirm # the new one works; drop the old one
passbook rotate OPENAI_API_KEY --rollback
```

`rotate` replaces the key, pushes it to every recorded service, prints a result
per service, and lists the places you have to update by hand. The previous value
stays recoverable until `--confirm`: it is kept in `rotations.json` beside the
store, exactly as the store held it, so on an encrypted store it is ciphertext.
`--rollback` puts it back and pushes it to every service that got the new one,
including any you fixed with `passbook services retry` in between. A push that
fails is kept as failed and `rotate` exits non-zero. `passbook services retry`
works through the failed ones. Every push is a `use` row in the
record, named after the service.

### Sending keys to GitHub

![Name each secret, see which already exist, then review](docs/app-github-review.png)

Connect GitHub once, then send keys to a repository, one of its environments, or
an organisation as Actions secrets:

```bash
passbook github connect                  # your gh login (after a yes), a pasted token, or a device code
passbook github push                     # pick keys, a repo, an environment, names; review; send
passbook push DEPLOY_TOKEN --to gh:acme/app:CI_DEPLOY --env production
passbook push DEPLOY_TOKEN --to gh-org:acme --visibility all
```

In the window: select keys, then **Send to GitHub**. Each key's secret name
starts as the key's own name and can be changed. GitHub's rules are checked
first (letters, digits, `_`; not starting with a digit or `GITHUB_`). A name
that already exists shows when it was last updated, and is replaced only if you
tick Replace (or pass `--overwrite`). The review screen shows names and targets,
never values.

The token is stored as `PASSBOOK_GITHUB_TOKEN`, encrypted like any other key,
and the connection is listed beside your sign-ins. Device sign-in needs your own
OAuth app's client id (`--client-id` or `PASSBOOK_GITHUB_CLIENT_ID`). None ships
with PassBook, for the reason under Sign-ins. Each value is encrypted on this
machine to the repository's, environment's or organisation's public key (a
libsodium sealed box) and sent over GitHub's API. Every secret sent is recorded,
under the name you gave it, so `passbook rotate` sends the new value to the same
place. On a machine that seals reads, connecting binds the token to
`api.github.com`, so the window can list repositories through the broker without
holding the token.

On a machine that seals reads, a push can't read the value itself. It re-runs
under a grant for that one key, the way replication does. The record is two
store keys, `PASSBOOK_SERVICE_BINDINGS` and `PASSBOOK_USED_IN`. They hold names
and commands, never values, so they replicate like any other key and stay
readable when the store is sealed. Agents see the same record over MCP with
`list_services`, and `record_used_in` lets them note a place, but never a
command.

---

## Activity

Every read, hash chained. Key names and times, never a value.

![What has been read on this machine, and by what](docs/app-activity.png)

The rows are in GitLawb's proof format, so GitLawb's own verifier reads them.
Verify from the app or the command line:

```bash
passbook history                 # what has been read
passbook history --verify        # re-hash the chain and say whether it holds
```

Tamper evident, not tamper proof. It does not prevent an access. It makes one
impossible to hide.

---

## Balances

What each service account has left, what it is costing, and what runs out next,
read with the keys you already hold. Off until you turn it on: the **Balances**
page explains what it does and has a **Turn on Balances** button.

At the top, four things before any row: dollars on hand, dollars spent over the
span you pick (today, 7 days, 30 days) with how that compares to the span
before, how many services are running low, and which runs out first. Under
that, dollars spent per day. Then each service, lowest first:

- **Its own logo**, fetched from the provider's own site and kept for a month.
  No logo service is asked, so nobody is told which providers you use.
- **A meter**: what is left against what full is. For a plan, used of its
  quota. For bought credits, the balance against what it was just after the last
  top-up this computer saw; until it has seen one, open the row and set what
  full is.
- **What is left**, and about how many days that lasts at the recent rate.
- **What it spent** over the span, with ▲ or ▼ and a percentage against the span
  before. Open a row for its own days, every figure the provider reported, and
  which key read it.
- **Top up**, which opens the provider's own billing page. Nothing is bought
  from PassBook.

Filter by low, live, needs a look, or kind of service; order by lowest, biggest
spend, or name.

```bash
passbook balances                    # the services you hold a key for
passbook balances --all              # every service it knows
passbook balances open openrouter    # that service's billing page
passbook balances full openrouter 200   # what a full account is, for its meter
```

How the numbers are made, so you know what to trust:

- **Read-only.** Each reading is one GET to the provider's documented billing
  endpoint with the key you saved for it. A key never follows a redirect and a
  denial's body is never read. Every read is in Activity as
  `read service balances`.
- **A history, numbers only.** Each reading is kept on this computer
  (`balances-history.jsonl`: a time, the provider, the numbers, and an opaque
  fingerprint of the key so a rotated key starts again). Spend per day is how
  the readings moved; OpenRouter also reports its own daily figures, which are
  used for finished days. The app takes a reading each hour while open.
- **Honest about what it does not know.** History starts the day you turn this
  on. A comparison is only shown against a span that was fully watched, an
  unknown is never a zero, and a meter with nothing to measure against is left
  bare. With only a balance to go on, spend that happened across a top-up is
  undercounted, never invented.
- **Only dollars are added together.** Credits, characters and emails stay on
  their own rows.
- **Low** means under a fifth left, or under a week at the recent rate.
- 13 services have live readers (OpenRouter, fal, Meshy, Vast.ai, Apify,
  DeepSeek, Venice, Bankr, ElevenLabs, AgentMail, Resend, Vultr, QuiverAI); the
  rest link to their billing page. HivemindOS's Service Accounts page reads
  through the same command.

### Alerts

A Telegram message when a service runs low, when a balance cannot be read twice
running, and when either recovers; repeated every six hours while it stays
wrong. Through **your own bot**: PassBook has none, and nothing passes through
anyone's server but Telegram's.

On the Balances page press **Alerts**: paste the token `@BotFather` gave you (it
is saved as a key, `PASSBOOK_TELEGRAM_BOT_TOKEN`, or pick a bot token you
already hold), press **Find my chat** after messaging your bot, and turn it on.
Turning on sends a test message first and stays off if it does not arrive.

```bash
passbook add PASSBOOK_TELEGRAM_BOT_TOKEN
passbook balances alerts chats               # who has written to the bot
passbook balances alerts on --chat 123456789
passbook balances alerts test
passbook balances alerts off
```

With alerts on, the background service takes a reading each hour, so a message
arrives with no window open. The token is read like any other key (recorded as
`send balance alerts`) and travels only in the address of a request to
`api.telegram.org`; it is never in a message, an error or a file.

---

## Fleet replication

Your machines keep one store between them, and a key leaves a machine only **sealed to a machine you paired**.
Pair two machines once, on the Devices page (one press on each, and the same four words on both screens) or with
`passbook pair`. From then on every key whose reach lets it leave travels between them, inside an envelope
encrypted to the other machine's key and signed by this one's. A guarded key arrives guarded.

```bash
passbook sync                    # what would arrive from your paired machines
passbook sync --apply            # take it, and seal this machine's keys for them
passbook sync --status           # which machine has which keys (names and counts)
```

A machine that is not paired receives nothing and nothing is taken from it. Being on the same tailnet, or
answering on the same port, is not pairing.

**What carries the envelopes is not trusted.** Each machine's collector serves the envelopes sealed for its
paired machines, and the names of the keys it holds. Anything on the network may read that and learns which
machines talk and what the keys are called.

**The rules a key is taken by.** The newer value wins, by the sender's own stamp. An identical value is never
rewritten. A value here with no recorded age is left alone, not assumed old; a pass dates it so it takes part in
the next one (`--backfill-meta`, part of `--maintenance`). A key removed here is not brought back. A stamp from
the future is refused. An old envelope offered again is refused.

**It needs the vault.** The keys that open an envelope are sealed under the vault, so a machine exchanges keys
while it is signed in. Locked, it keeps serving the last envelopes it sealed and takes nothing.

**Live sync** runs in the background service on both devices starting with 1.10.80. Open both
main vaults and connect to Tailscale. In **Devices**, confirm the same four words on both screens
if pairing is incomplete. Each broker watches the main store, timestamps and policy, then publishes
a signed, encrypted snapshot when they change. A connected peer waits for that change on TCP 48763
at the device’s Tailscale IPv4 address. This endpoint serves the public pairing card and encrypted
envelopes only. It does not accept broker commands. Tailscale access rules must allow that connection.

After sleep or a network outage, the subscription reconnects and requests the latest snapshot.
In 1.10.81, **Keys** shows **Syncing keys…** during an exchange. Select the status
to see which versions match, differ, or appear on just one device. The comparison
uses the latest verified snapshots, excluding PassBook’s mergeable service metadata.
Only names and counts reach the window. **Sync now** (`passbook sync --live --apply`)
checks connected devices directly. Older devices can still use the scheduled collector
or **Network diagnostics**.
Device-only keys and separate workspaces stay out of this exchange. Removing a key does not delete
another device’s copy. Revoking a pairing stops future updates.

Until 1.10.37 every key without a guard travelled another way: in plaintext, over http, to any machine on the
tailnet that accepted a connection on a collector port, and back from any of them, with the offered timestamp
believed. One device on the tailnet could read every such key and plant its own. That path is gone, with the
flags that steered it (`--conflict`, `--push-missing`, `--retry-pending`, `--repair`), which are still accepted
and do nothing. On a machine that runs HivemindOS, its collector stops serving and accepting plaintext once
PassBook 1.10.37 has run there. **Every machine has to be updated for the old path to be closed on it.**

---

## Devices

A second device borrows **named keys** from the first, for a stated period,
after a human has confirmed a pairing code. Not the store. Named keys.

### Adding a computer: one line

On the Devices page press **Add a device**, choose what it gets (everything that
may leave, groups, projects, umbrellas or single keys, with duration and limits
under Advanced), and run the line it shows on the new machine:

```bash
passbook join pbj1.…
```

From a terminal on the machine with the keys, the same invite:

```bash
passbook link invite --group AI --host api.openai.com
```

The invite works once, for 15 minutes, and whoever has it can join, so paste it
only into that machine. In exchange nobody compares codes: the joining machine
proves it holds the invite's secret, which the relay never sees. Keys stay
current from then on. The machine with the keys re-sends them when they change
(`passbook link refresh`, run by the window every ten minutes), and the joined
machine collects them every ten minutes (`passbook link pull`, scheduled by
`join`). Unlinking, or a grant running out, removes the keys from a machine that
is still checking in, except any it changed itself.

Only keys whose reach is `tailnet` leave; the rest are listed as staying. A
spending limit is not something PassBook enforces on a key: set that at the
provider.

### By hand, with no relay

![Every device that holds this store](docs/app-devices.png)

```bash
passbook-link request
passbook-link approve <token> --keys OPENAI_API_KEY --confirm <code>
passbook-link accept <envelope> --confirm <code>
```

Both ends confirm a code, for different reasons. Approving decides who may
*read* your keys. Accepting decides whose keys you will *run with*. Anyone who
saw a pairing token knows the public key and could seal a valid envelope
carrying their own value for a real key, pointing at a proxy that logs
everything. So a device you have not accepted from before is confirmed once, and
after that its identity is bound.

Four properties it is built for:

- **Membership is not authorization.** Same tailnet, same LAN, same account,
  none of it grants anything. There is no listening service here on purpose, so
  reachability decides nothing.
- **The pairing code is the second factor.** A token could be intercepted and
  swapped, and that attack is invisible if the only check is whether it arrived.
- **Values are sealed to the device.** The envelope is encrypted to the far
  device's key with an ephemeral exchange, so it is safe on any transport.
  Whoever carries it learns nothing.
- **A grant is narrow and it expires.** Named keys, one workspace, an expiry,
  and a nonce that cannot be replayed. It is a UCAN shaped capability, signed,
  and the signed half decides what lands.

```bash
passbook-link revoke <did>
```

Revoking stops the next envelope. It cannot unsend what was already delivered,
so `revoke` prints the keys that must still be **rotated at the provider**.
Nothing can do better than that. Anything claiming to is lying about what a
credential is.

Accepted keys land in the receiving device's *active* workspace, so a borrowed
key arrives already scoped rather than machine wide.

---

## The relay, and plans

Plans, the backup on the relay, answering from a phone and sharing with people need PassBook
1.10.29 or later.

Everything above this line runs on your machine and is free. It stays that way: the store,
encryption, sign-in, the broker, scoping, guards, the record. None of it can be charged for and
none of it calls home.

One part of PassBook runs on somebody else's computer. When two things cannot reach each other (a
new machine and the one with the keys, a phone and your desk), a small relay carries what they send.
Its source is in [`relay/`](relay/), about a thousand lines, and you can run your own:

```bash
export PASSBOOK_WEB_RELAYS=https://passbook-relay.<you>.workers.dev
export PASSBOOK_MACHINE_RELAY=https://passbook-relay.<you>.workers.dev
```

A relay you run has no plans and no billing. Everything it can do is on for everyone it serves.

The relay PassBook uses by default costs money to run, so it has plans. The limit is on what the
relay carries, never on what PassBook does on your machine:

| | Free | PassBook Sync | PassBook Teams |
|---|---|---|---|
| | $0 | $5 a month, or $48 a year | $8 a person a month, you included |
| Computers linked through the relay | 3 | 50 | 50 each |
| Linking by hand, or through your own relay | no limit | no limit | no limit |
| An encrypted backup kept on the relay | | yes | yes |
| Answer a request from your phone | | yes | yes |
| Share keys with other people | | | yes |
| Account needed | none | none | none |

```bash
passbook plan                       # what you have, and how much of it is used
passbook plan subscribe sync        # opens Stripe's checkout in your browser
passbook plan subscribe sync --yearly
passbook plan subscribe teams --seats 3
passbook plan seats 5
passbook plan cancel                # stops the renewal; what you paid for runs to its end
passbook plan billing               # your card and invoices, on Stripe's page
```

Four things worth knowing before you pay for anything.

- **A plan belongs to this machine's key, not to an account.** PassBook never had an account and
  buying something is not a reason to make one. The relay starts a checkout for this machine's key,
  you pay Stripe, and the relay asks Stripe whether it was paid.
- **A machine you link is covered by your plan.** Your second laptop does not need its own.
- **Nothing is taken away when a plan ends.** A limit is checked when something is added. A machine
  already linked keeps getting its keys and a backup already stored can always be read back. A
  card that fails gets three days before anything changes, and what changes is only that you
  cannot add more.
- **If you use HivemindOS,** a paid HivemindOS plan includes Sync for the PassBook its browser is
  linked to. There is nothing to do.

### A backup kept on the relay

`passbook export` writes an encrypted file and then the file is your problem. This keeps the same
text on the relay instead.

```bash
passbook backup store               # press Return and PassBook makes the passphrase
passbook backup list
passbook backup restore pbb1.…      # on any machine, with the recovery code
passbook backup restore pbb1.… --dry-run
passbook backup remove <id>
```

What leaves your machine is exactly what `passbook export` makes: scrypt over your passphrase,
AES-256-GCM over the body. The passphrase never leaves, so the relay holds something it cannot
open.

The passphrase is the whole of the protection. Whoever gets a copy of the backup can guess at it
for as long as they like, and a short one can be guessed. So **PassBook makes the passphrase**:
125 random bits, shown once, for your password manager. It waits until you say it is saved before
anything is uploaded. You can type your own instead, at 16 characters or more. An agent cannot be
shown a made passphrase at all: it goes to a terminal or to the app, never into a pipe.

Then `store` prints a **recovery code**, once, and does not save it here, because a recovery code
kept on the machine it recovers is not one. Keep it somewhere other than the passphrase. The code
fetches the backup and the passphrase opens it: a machine that has nothing needs both. The relay
has only the SHA-256 of the code's secret. Lose the passphrase and the backup is gone: nobody can
reset it, the relay least of all.

### Answering from your phone

A request PassBook has to ask you about used to wait at the machine that was asked. A job that
needed a key at night got "no answer in time". Link a phone and the question goes there too.

```bash
passbook phone add                  # prints an address; open it on the phone
passbook phone list
passbook phone remove <id>
```

The address is a secret until it is used, so after a phone opens it PassBook shows you which phone
it was and waits for you to say yes. Then the phone's page shows what is waiting: which app, which
keys by name, why, on which machine. Allow once, allow for an hour, or deny.

- The relay cannot read the question. It is encrypted to a key that exists only in the phone's
  browser.
- The relay cannot make the answer. The phone signs it, together with a digest of the exact
  question it was shown, and PassBook checks that signature against the key it accepted when you
  linked the phone.
- A phone can only answer a request to *use* a key. Adding, changing or deleting one is answered in
  front of the store.
- Every answer from a phone is in Activity as `answered from phone: <its name>`.

There is no push notification. The phone sees a request while its page is open, so put the page on
your home screen. If balance alerts already go to a Telegram bot of yours, that bot also tells you
when something is waiting, with a button that opens the page. With a phone linked, a request waits
three minutes instead of a minute and a half (`PASSBOOK_APPROVAL_TIMEOUT` still overrides).

### Sharing with other people

A member is another person's PassBook that you lend named keys to. It is the same link a second
computer uses, with a name and a role in the signed grant, so everything Devices says about a link
is true of a member: named keys, an expiry, kept current, removed when you unlink.

```bash
passbook team invite --name "Ada" --group AI --role use
passbook team list
passbook team activity
passbook team remove <did>          # prints the keys to rotate
```

They run the `passbook join pbj1.…` line it prints, on their own machine.

- **`--role use`** (the default): the keys arrive guarded. Their apps and agents can use them
  through their broker, and PassBook never prints or reveals them there.
- **`--role read`**: the keys are theirs to see, like one of their own.

Each member's PassBook reports uses of the keys you lent, every ten minutes, sealed to your key
before it leaves. `passbook team activity` reads them: who, which key, which app, when, allowed or
refused. The relay stores who reported and when, and cannot read the rest. A member's own keys
never appear in it.

---

## Sign-ins that stay alive

Some things are not an API key but a **sign-in**, and the difference that
matters is that a sign-in has a clock on it. A store holding

    OPENAI_OAUTH_ACCESS_TOKEN
    OPENAI_OAUTH_REFRESH_TOKEN
    OPENAI_OAUTH_EXPIRES_AT

sees three unrelated strings. It cannot tell you the grant expired and cannot do
anything about it, so the access token an app reads is dead an hour after
somebody last opened whatever refreshes it. It surfaces as a puzzling 401
somewhere else entirely.

![Accounts this device holds, and whether each is still live](docs/app-signins.png)

In the app, **Add a sign-in** on the Sign-ins page asks for the provider, the
client ID and secret you registered, and opens the sign-in in your browser. The
secret goes to the command line on stdin and is kept in the store like any other
key. From a terminal:

```bash
passbook oauth add google work --client-id <the client you registered>
passbook oauth connect google:work      # opens the browser, catches the callback
passbook oauth                          # what is connected, and for how long
```

**The broker renews it on the way past.** When anything reads the access token,
the broker checks the clock, refreshes if it is close, writes the new tokens
back, and hands over one that works. That is why this lives here rather than in
an app. The broker runs whenever anything on the machine can read a credential
at all, so a grant does not die just because the app that created it is closed.

The tokens live in the store under ordinary key names, so they are encrypted
with everything else, held to the same audiences, and in the same record. There
is no second vault and no second set of rules.

Two things worth knowing. **No vendor's client id ships with PassBook**, because
a grant that borrows one is a matter between you and that vendor's terms.
And **a refresh token is worth more than most API keys**, because it mints new
access tokens on demand and usually outlives them by months. If you were
undecided about `passbook secure`, holding sign-ins is the argument for it.

---

## Add to PassBook

Every API page ends the same way. Here is your key, now go and put it somewhere.
So you paste it into a `.env`, and that is how keys end up in repositories.

A platform can hand it over instead. One button on the page that just minted the
key, and it lands in your vault, sealed, without touching your clipboard.

![The window asking whether to add two keys, showing who is asking and where they would go](docs/app-add-to-passbook.png)

You see who is asking, which keys, and which workspace. Nothing is stored until
you say so and open the vault.

### The button

Drop this next to the key you just showed someone. Replace the two values and
the label.

```html
<button id="add-to-passbook">Add to PassBook</button>

<script>
document.getElementById("add-to-passbook").addEventListener("click", async () => {
  const request = {
    app: "OpenAI",                       // your product, shown to the person
    note: "Read from the environment by the SDK",
    keys: [
      { name: "OPENAI_API_KEY", value: theKeyYouJustMinted },
      { name: "OPENAI_ORG_ID",  value: theOrgId },
    ],
  };

  // The app listens on loopback. It prefers 17817 and walks upward if that
  // port is taken, so try the range rather than assuming.
  async function hand(over) {
    for (let port = 17817; port < 17826; port++) {
      try {
        const answer = await fetch(`http://127.0.0.1:${port}/ask`, {
          method: "POST",
          // text/plain keeps this a simple request, so there is no preflight.
          headers: { "Content-Type": "text/plain" },
          body: JSON.stringify(over),
        });
        if (answer.ok) return true;
      } catch { /* nothing listening on that port */ }
    }
    return false;
  }

  if (await hand(request)) return;

  // Not running. The link starts it; then hand the keys over for real.
  // The link carries names only, never a value: see below.
  location.href = "passbook://add?app=OpenAI&key=OPENAI_API_KEY&key=OPENAI_ORG_ID";
  setTimeout(() => hand(request), 2500);
});
</script>
```

That is the whole integration. No SDK, no account, no key of your own.

### Why the value does not travel in the link

The link exists to start the app, and it carries key names only. It is not a
smaller version of the same thing.

A URL handed to an operating system's URL handler is not private. Windows passes
it to the app as a command line, which any process on the machine can read, and
the others log it. This project's own CLI says the same of
`passbook add KEY=value`: a value passed that way is visible in shell history
and, briefly, to `ps`.

So values go over loopback in a request body instead. They never appear in a
URL, an argument list or a log. As a bonus the browser sets `Origin`, so PassBook
learns who is asking from the browser rather than from the page's own claim,
which is the one part of a request a page cannot forge.

The value does not reach the window either. It stays in the app and the window
is sent a preview — `sk-pr…4f21` — because a window is a thing people
screen-share.

### Hand this to an assistant

Paste this and the page will wire itself up.

```text
Add a PassBook button to this page.

PassBook is a local credential manager. It runs a small HTTP server on
127.0.0.1, preferring port 17817 and walking upward to 17825 if taken. Posting
a key to it opens a window where the person approves storing it.

Add a button labelled "Add to PassBook" next to where we display the API key.
On click, POST JSON to http://127.0.0.1:<port>/ask with Content-Type text/plain
(this keeps it a simple request and avoids a CORS preflight). The body is:

  { "app": "<our product name>",
    "note": "<one short line about what the keys are for>",
    "keys": [ { "name": "<ENV_VAR_NAME>", "value": "<the key value>" } ] }

Try each port until one answers ok. If none do, the app is not running: set
location.href to
  passbook://add?app=<our product name>&key=<ENV_VAR_NAME>
which starts it, wait about 2.5 seconds, then POST again.

Rules that matter:
- Never put a key value in the passbook:// URL. Names only. A URL becomes a
  command line on Windows and any process can read it.
- Key names must be plain environment variables: a letter or underscore, then
  letters, digits and underscores. Anything else is refused.
- A value must fit on one line. Multi-line values such as PEM blocks are
  refused rather than half stored.
- At most 25 keys per request.
- Do not add retries, polling, or analytics around it. One click, one request.
```

## Agents

PassBook speaks MCP over stdio, so an agent can list what exists and ask for one
credential at a time, checked and recorded, instead of you pasting keys into a
chat.

```bash
claude mcp add passbook -- passbook mcp
```

```json
{
  "mcpServers": {
    "passbook": { "command": "passbook", "args": ["mcp"] }
  }
}
```

The Agent Client Protocol passes MCP servers through to the agent, so this one
server reaches ACP editors too without a second thing to configure.

| Tool | Returns |
| --- | --- |
| `list_credentials` | Names, groups, whether *this* agent may read each, and your note on a key that has one. Never values. |
| `get_credential` | One value, by name, checked against policy and recorded. |
| `check_credentials` | Whether named keys exist, without reading them, and the owner's note on any that has one. |
| `list_sign_ins` | OAuth accounts and whether each is still live. Never a token. |
| `get_oauth_token` | A live access token, renewed first, so refresh is never the agent's problem. |
| `vault_status` | Whether the store is encrypted and currently unlocked. |
| `record_account` | Saves a key's account and note, when you tell an agent something the next one should know. |

**The agent's name is a claim.** It arrives in the MCP handshake and nothing
proves it. It is used for policy and for the record, never as authentication.
What it buys is the common case rather than the adversarial one. An agent asks
for three keys instead of helping itself to your environment, you can see which
agent asked for what, and a key that is none of an agent's business can be
marked so.

### Connect an app once, for every chat

PassBook is a plugin for Claude, ChatGPT, Codex and any other app that can use a remote MCP server. Connecting it is the
same handshake as before, done once for the account instead of once for each agent:

1. In PassBook press Add agent, choose Claude or ChatGPT, and choose which keys it may ask for.
2. The app opens in your browser. Claude has the name and address filled in: add it, then press Connect. For ChatGPT,
   PassBook copies the address for you to paste.
3. Press Open PassBook, tap the number the page shows, and use Touch ID or your password.

You can also start in the app. Add a custom connector with the address
`https://hivemindos-passbook-relay.hivemindos.workers.dev/mcp` and press Connect.

Every chat on that account can now see the names of those keys and ask to use one. Each request comes up on the same card
as always. No chat pairs again, and none is ever given a key.

| App | Where to add it |
|---|---|
| Claude (web, desktop, phone, and Claude Code signed in with the same account) | On claude.ai: Settings, Connectors, Add custom connector |
| ChatGPT | On chatgpt.com: Plugins, +, Add custom MCP server. Which plans allow it is OpenAI's choice |
| Claude Code on one computer | `/plugin marketplace add LiamVisionary/passbook`, then `/plugin install passbook@passbook` |
| Codex on one computer | `codex plugin marketplace add LiamVisionary/passbook`, then `codex plugin add passbook@passbook` |
| Cursor, VS Code and others | Add a remote (HTTP) MCP server with the address |

An app added on one computer is connected on that computer only. If PassBook is on another computer, or older than this,
the page also takes the message from Add agent.

**What the relay sees.** The app speaks to PassBook's relay, so the relay can read these requests and their answers. It
never has a key: your PassBook puts the key in and makes the call. When that matters, have an agent that can run commands
pair with the message from Add agent instead, which is sealed end to end.

**Ending it.** End access in Settings, under Apps, disconnects every chat at once, and the app asks to be connected again.
So does an account that has not used PassBook for 90 days.

### Tell agents what a key is for

A key's name says which service it opens. It doesn't say how you want it used.
`OPENAI_API_KEY` doesn't say "this bills per call, so use my ChatGPT
subscription where that can do the job", or "this one is the client's, keep it to
their repo", or "test mode only". So each key can carry one line from you, and
agents are shown it at the point where they decide whether to use the key, not
only if they go looking.

```bash
passbook account set OPENAI_API_KEY \
  --note "Bills per call. Use the ChatGPT subscription where it can do the job."
```

In the window, it's the note field under **Account** on the key's page. An agent
can write one too, through `record_account`, when you tell it something about a
key that the next agent should know.

The note comes back on:

- `list_credentials` and `check_credentials` over MCP, beside the key's name.
  That's the note only, never the account's email, and the server tells every
  agent on connect to read and follow it.
- `passbook check KEY`, on the `account:` line under a key that is set.
- `list_accounts`, `passbook account show` and `passbook list --accounts`.

**A note is advice, not a rule.** It tells a well-behaved agent what you want,
and it costs one line instead of a paragraph in every prompt. It doesn't stop
anything. To actually keep a key from an agent or a project, use the rules under
[Who can read what](#who-can-read-what), which the broker enforces. A key under a
closed umbrella doesn't show its note to a caller outside that umbrella, because
the note might name the projects that share it.

The note lives in the key's account record: on this machine only, kept by key
name so it outlives a rotation, and not carried by sync. If `passbook account
lookup` finds the key now belongs to a different account, the note is dropped
with everything else said about the old one, and the command says so.

### Agents ask first

By default an open vault answers everything. Turn on **Settings → Permissions →
Coding agents → Ask me first**, or:

```bash
passbook policy --app @agents --mode ask      # back to normal: --mode always
```

From then on a coding agent that wants a key has to ask, and your own programs
and scheduled jobs do not. An agent is Claude Code, Codex, Cursor or Gemini CLI
running a command (each sets a variable PassBook recognises), anything that
calls over MCP, and anything started with `PASSBOOK_AGENT=<name>`.

The request says which agent, which keys by name, and what for, and you choose
how long the answer stands:

| Answer | What it means |
| --- | --- |
| Just once | This use. |
| 1 hour, 1 week, 1 month | The same agent may use the same keys until then without asking. |
| Until I end it | The same, with no end date. |
| Don't allow | The agent is told it was declined. |

Whatever you allowed is listed under **Allowed without asking**, with an End
button on each row. `passbook policy` prints the same list and
`passbook lock <id>` ends one.

**How long it waits.** The agent's command waits a minute and a half for you
(three minutes with a phone linked). A paired agent holds no command open, so
its request stays up for almost nine minutes. The request does not go away when it stops
waiting: it stays in PassBook, marked as stopped, for half an hour. Allow it then
and the agent's next try with the same keys goes through without asking, once.
A longer span you pick then is a standing grant as usual. If the agent tries
again while its request is still open, it joins that request instead of asking
a second time. Agents are told this: `no answer in time` means "not yet", and
they run the same command again once you say you allowed it. Requests to add,
change or remove a key are answered while their command waits, or not at all.

**One answer settles the rest.** An agent often leaves more than one request for
the same keys: one from each project, or one from its shell and one from its MCP
server. A span you give (an hour, a week, a month, until you end it) covers that
agent whatever its commands call themselves, so its other open requests for
those keys are granted on the spot, and one that asked for more than you allowed
asks only for the rest. Another agent's request for the same keys is cleared
if it already stopped waiting; it was given nothing and asks again if it still
needs them. One that a command is waiting on right now stays for you to answer.
Codex counts as one agent whether it asks over MCP (`codex-mcp-client`) or from
its shell (`codex`).

**Where you answer.** PassBook's window, where every Allow asks for Touch ID, or
for the vault's password where there is no Touch ID (a closed lid counts), your phone if one is linked (once, or an hour), a host
app such as HivemindOS, or a terminal of your own:

```bash
passbook approve                         # what is waiting
passbook approve <id> --for 30d          # 1h, 7d, 30d, forever; --deny to decline
```

**From another app on this Mac.** HivemindOS shows waiting requests in its notch
and under Alerts. Allow there opens `passbook://answer?id=<id>&for=<span>`, and
PassBook asks for Touch ID at once, naming the agent, the keys and how long, then
answers it itself. It is the same rule as the window's, whatever is asked and for
however long, Just once included. A request for more than 10 keys
is answered there too once you tick HivemindOS's red warning: the link says so
(`wide=1`), and the Touch ID sentence says how many keys, "at once". Unticked, or
on a Mac with no Touch ID, it opens in PassBook's window instead.

**In the agent's own chat.** The chat that asked can show the question itself,
so you answer where you are working:

- **An agent in a workspace connected to an app** asks with `passbook use`, and PassBook makes the request
  itself, so the key never reaches the agent. You are asked on the same request card as for any other use
  of a key: who is asking, the key, what it is for and the site it goes to, and how long your yes stands.
  A yes for a week covers that agent's next requests for the key, so five things done with one key are one
  question. A locked vault asks you to sign in first, in PassBook.
- **Claude Code** asks with its own question card: "🔑 Let Claude Code use
  KEY? For: …", with **Allow once**, **1 hour**, **1 week** and **Don't
  allow** (and Other, where you can type "a day"). PassBook's hook (added by
  `passbook brief install`, in `~/.claude/settings.json`) stops an agent's
  first `passbook run --only KEY -- <command>` on a key that would wait for you,
  has the agent ask, and lets the same command through once you have answered.
  If the agent does not ask, Claude Code's plain permission card asks instead:
  Allow once or Deny. In `bypassPermissions` mode the question card is still
  used, but that mode does not show the plain card, so an agent that does not
  ask waits in PassBook instead. In `dontAsk` mode nothing is shown in the chat
  and the request waits in PassBook.
- **A chat that supports MCP elicitation** shows the question as a form beside
  the conversation: `passbook mcp` asks it to. Claude Code's desktop app says it
  can, then declines each form in under a second without drawing it; PassBook
  takes an answer that fast as nobody's, and the request waits in PassBook.
  The form offers Allow once and Allow for 1 hour, which it grants itself, and
  Allow for 1 week, 1 month or until I end it, marked "(Touch ID)": those grant
  nothing in the chat. PassBook asks for Touch ID at once for that span, and the
  agent's call carries on when you give it.
- **PassBook's own MCP tools in Claude Code** (`run_with_credentials`,
  `proxy_request`) are asked about with the same question card as `passbook
  run`, because Claude Code's app never draws that form: PassBook's hook stops
  the call, the agent asks, and calls again. Once or an hour is spent only by
  an MCP call from that same chat, for the same keys and command; a week or
  longer brings up Touch ID.

**More than 10 keys at once.** An agent that knows what it needs names one to
three keys. A request for more than ten (`WIDE_REQUEST` in
`src/passbook_access.py`) is answered only in PassBook's window, or in
HivemindOS's notch and Alerts, which draw the same red warning and tick, never
in the chat, whatever the chat setting. The window draws it in red, Allow stays off
until you tick that this is not ordinary, and the yes is then proved like any
other. Seeing one is a reason to find out what asked, not only to
decline it: `passbook approve --json` shows the folder and app it came from.

**A key's first trip to a website.** A key sent through PassBook (MCP's
`proxy_request`) goes only to the hosts it has been allowed to go to. The
first time an agent sends one somewhere new, PassBook's window asks "send this
key to this site?", with the site written out in full. Allow keeps that host
for that key from now on, exactly as `passbook guard KEY --to HOST` would: it
shows on the key's page and comes off there. Each later use still needs the
key's own permission; only the host question is settled. When no word in the
key's name is in the site's name (`OPENAI_API_KEY` going to
`collect.example`), the card says so in red: a key sent somewhere it does not
belong is how it gets stolen. Nothing is asked for a request that would fail
anyway (plain http, or another key in it refused). The question is answered in
PassBook's window and `passbook approve`, never in a chat or on a phone.
Until 1.10.61 this was a refusal that named the command to type.

**One endpoint, not the whole site.** `passbook guard KEY --to` takes a host
(`api.example.com`), a domain and everything under it (`.example.com`), a host
and a path (`api.example.com/v1/chat/completions`, which covers that path and
anything under it, never `/v1/chatter`; a `*` stands for one whole segment, as
in `/v1/files/*/content`), and an optional method in front
(`'POST api.example.com/v1/chat/completions'`). A leading `https://` is
dropped; plain http, a query, a port other than 443, a user name or an IP
address is refused with what is wrong. The host is lowercased and the path
keeps its case. Once a key has a path entry for a site, a yes on the card for
another endpoint there keeps that endpoint (`POST api.example.com/v1/files/*`,
its IDs written as `*`), not the whole site. Separately, a request that changes
something at a path that usually means API keys, money, members, webhooks or
secrets (`POST …/api_keys`, `…/transfers`, `…/hooks`) is asked about every
time, even to a site the key is allowed, with the reason on the card; Allow
lets that one request through and keeps nothing. Capture (`--capture`) only
matches whole hosts, so it skips path entries and never widens them.

**A guarded key in a command its guard does not name.** A guarded key goes
only into the commands its guard names. When `passbook run` asks for one in
any other command, PassBook asks on the same card as any key, with the command
written out in full: Allow once, for an hour or a day, or for a week, a month
or until you end it with Touch ID or a passkey. For an agent (Claude Code,
Codex), the span you pick covers that key for that agent in any command until
it ends, and its other cards for the key close with the same answer: "1 week"
is a week of not being asked about that key. For a program that only names
itself, it covers that key in that exact command, and a different command asks
again.
The guard itself is not changed (`passbook guard KEY --into CMD` still adds a
command for good). Decline runs the command without the key. Nothing is asked
when another key in the same run was refused, and, as with every guarded key,
never in a chat. Until this change the key was withheld with a note and nobody
was asked.

A chat may give a short yes without Touch ID: once, an hour or
a day. A week or longer is answered in PassBook, with Touch ID, which comes up
by itself the moment you pick it in the chat (the question card's "1 week", or
the form's "(Touch ID)" choices). That is because
the chat, its hooks and the agent's commands all run as you: the model cannot
press a button, but an agent that set out to cheat could produce an answer for
itself; the window's Touch ID it cannot. Every chat answer is recorded, and so
is an Allow that a hook gave rather than you (Claude Code lets any
PermissionRequest hook answer its card; PassBook finds that in the chat's
transcript after the command has run). Turn chat answers off, and answer
everything in PassBook, with:

```bash
passbook policy --chat off       # back on: passbook policy --chat once
```

A guarded key is never asked about in chat. A chat that cannot show the
question changes nothing: the request waits in PassBook as before.

**The agent cannot answer for you.** An approval that comes from inside the
session that asked is refused and recorded: the agent's own
`passbook approve <id>`, or a `passbook unlock` after it was made to ask.
PassBook tells them apart by ancestry, which process started which. If you
really are at a terminal inside that session, `passbook approve` asks for the
vault password instead. `PASSBOOK_OWNER_CHECK=off` in the broker's environment
turns the check off.

An answer is also refused when the command giving it is running inside any
coding agent, whichever session asked: a command an agent starts in the
background has no ancestry left to compare. For the same reason an agent cannot
loosen the setting: `passbook policy --mode always`, a looser `--chat`,
`--reads open` and `passbook approved --add` are refused inside one.

Two limits, said plainly. Whether a command is an agent's is its own word, so
one that hides what it is (`env -u CLAUDECODE passbook run …`) is not asked, and
one that hides it and also leaves its ancestry (a job handed to `launchd` or
`cron`) can still answer. And a key that is not encrypted can be read from the
file without asking anyone: `passbook secure` closes that.

**Make sure the question reaches you.** On a Mac a waiting request comes out of the
notch, or down from the top of a screen without one, over whatever you are doing and
without taking the keyboard. It says which agent is asking, whether PassBook checked
who made it, the app and folder it runs in and why, and is answered there with Touch
ID or your password. Settings, "PassBook in the notch", turns it off. While
[HivemindOS](https://hivemindos.app) is running, its own notch shows these requests
and PassBook's stays away, so there is only ever one. With the notch on, closing
the window leaves PassBook running in it; Command-Q quits.

An open PassBook window puts a waiting
request on its own card, or under a bar at the top while you are typing a value.
A request also makes the Dock icon bounce and
show the number waiting, and one still unseen after twelve seconds puts the PassBook
window in front of your other apps without taking the keyboard, unless the notch is
showing it already. That does not depend
on macOS, which shows no banner while the display is shared, mirrored or recorded
(System Settings, Notifications, "Allow notifications when mirroring or sharing the
display" changes that). A request also arrives as a notification, and
a Focus mode that does not let PassBook through hides it in Notification Center.
PassBook reads your Focus settings and says which modes would: right after you
sign in, when one would, and always under Settings, Permissions. Its buttons open
the right page of System Settings; macOS does not let an app add itself to a Focus,
so the last press is yours.

```bash
passbook focus                    # which Focus modes let PassBook through
passbook focus --open focus       # open Focus in System Settings
```

### The rules are yours to change, and only yours

Which keys are guarded, whether agents ask, whether values are handed out at
all: these are `passbook-policy.json`, a file any program running as you can
write. So while the vault is open, that file is not what PassBook enforces.

The service keeps its own copy of the rules, sealed under a key made from the
vault's key, and holds it in memory from the moment you sign in. A command still
writes the policy file, and what it wrote is a **change waiting for you**:

- **In the window** you are asked once, "Approve this change?", with what would
  change. Approve asks for Touch ID where the Mac has it, and the vault's password
  otherwise (or when you pick "Use your password instead"). For the next fifteen
  minutes the changes you make in the window go straight into force.
- **In a terminal** the command that made the change asks for the password and
  puts it in force.
- **An agent, a script, a hand edit** leave it waiting. The command says so, and
  the window shows it for you to put in force or discard.

```bash
passbook policy --accept      # put the waiting change in force (asks for the password)
passbook policy --accept --passkey CREDENTIAL_ID   # or with a passkey: its PRF secret on stdin
passbook policy --discard     # throw it away; the rules in force stay as they are
```

A password, a passkey or the recovery code is what counts, and Touch ID in
PassBook's own window: the service takes that only from a command the signed app
started itself. What a command says about itself does not. Standing approvals are kept the same way: a line added to
`passbook-sessions.json` by anything but the service is not an approval.

What this does not do. With the vault locked there is no key, and nothing is
enforced from the sealed copy; a sealed value cannot be read then either. If the
sealed copy is removed, the next sign-in takes the policy file as the rules and
writes into Activity that it did: it cannot tell a first run from a removed
copy. A machine that opens its own vault ("stay open") gives the same key to
anything running as you. And `PASSBOOK_RULES_CHECK=off` in the service's
environment turns all of it off.

---

## The broker

Without a broker, every app records its own reads, so the record is missing
exactly the apps least likely to bother. The broker closes that and holds each
app to the keys its policy names.

```bash
passbook broker start
passbook broker policy --learn --mode deny
```

It starts in **audit** mode. Nothing is refused, everything is recorded. Once
your apps have run for a while, let the record write the policy rather than
guessing at one. Read it before trusting it, because anything an app has not
needed yet is not in there.

### What it does not do

It does not stop a determined attacker. Three reasons, all deliberate:

- anything running as you can connect to the socket and claim to be any app,
  and any secret that could prove otherwise would sit on the same disk the
  attacker can already read
- the store file is still there to be read directly
- stopping the broker restores full access, and every app keeps working

That last one is a choice. A broker that could take the machine down by stopping
would not survive a real week.

So read `denied` in the record as *an app asked for something it is not set up
to need*. A dependency doing more than you expected, or a policy to widen. Never
as *an intruder was turned away*.

What it genuinely buys is a **complete record** instead of a voluntary one, and
**least privilege for honest code**. The common accident is not malware. It is a
tool that reads the whole environment because that was the easy call, and then
logs it or ships it in a crash report.

---

### It ends with the store it serves

A broker serving a store that has been deleted is a broker nothing can reach —
its socket is in a directory that no longer exists — and it goes on holding
whatever data key was last signed in. So it stops on its own when its socket is
no longer there. Nothing to remember in a script that makes a throwaway
`HIVE_HOME`.

Brokers left behind by an older PassBook are found through the process table:

```bash
passbook broker strays          # ones running for stores that are gone
passbook broker strays --clear  # stop them
```

`--clear` only stops brokers it can place. One that never recorded which store
it serves is listed with the command that will tell you, and left alone.

### What it does not do

**It does not stop a determined attacker.** Three reasons, all deliberate:

- anything running as you can connect to the socket and claim to be any app —
  nothing in a request proves otherwise, and any secret that could prove it
  would sit on the same disk the attacker can already read
- the store file is still there to be read directly
- stopping the broker restores full access, and every app keeps working

That last one is a choice: a broker that could take the machine down by stopping
would not survive a real week. So read `denied` in the record as *"an app asked
for something it is not set up to need"* — a dependency doing more than you
expected, or a policy to widen — never as *"an intruder was turned away"*.

What it genuinely buys you is a **complete record** instead of a voluntary one,
and **least privilege for honest code**: the common accident is not malware but
a tool that reads the whole environment because that was the easy call, and then
logs it or ships it in a crash report.

Making refusals real needs the operating system to vouch for the caller — a
code-signed binary and a keychain ACL on macOS, something different again
elsewhere. That is a signing-and-distribution project, not a file in here.

### Pinning what may hold a key

A guard binds a key to the commands it may enter, matched as text. So
`deploy-tool *` goes on matching after `deploy-tool` has quietly become
different code — a dependency that took a compromised update and kept the
access it was granted. A pin compares what the program **is**.

```bash
passbook pin --what -- node server.js   # what would this be pinned as?
passbook pin studio -- node server.js   # pin it
passbook pin studio                     # what is trusted
passbook pin studio --off               # stop enforcing, keep the list
```

Once an app is pinned, anything else it tries to run is refused until you pin
that too.

**Why this is not "block unsigned programs".** That was measured before it was
built, and it fails in both directions at once. Loosely, `/bin/sh`,
`/usr/bin/python3` and every `node` are signed, so the three programs anything
hostile reaches for first all pass. Strictly — one Developer ID team — the
survivors are that vendor's own binaries, which on this machine includes a
bundled `node` that will run `node -e '<anything>'`; meanwhile `/bin/sh` is
refused, and so is PassBook's own uv-managed interpreter, which is ad-hoc
signed and carries no team. The strict setting locks out the tool doing the
enforcing and admits the universal bypass.

A signature says *who compiled this*. For an interpreter that is vacuous: it
covers `node`, never the script. So a pin uses the strongest thing available —
a signing authority where there is one, the file's contents where there is not
— and for `node server.js` it pins **both**, which is the pair a signature
could never express. Inline code (`node -e`, `sh -c`, a script on stdin) has no
file to compare and is refused outright rather than being let through on the
interpreter's reputation.

**What it does not do.** It does not close the gap between the check and the
`exec` — the file can be replaced in between. A pin is for code that changed
between one run and the next, not for an attacker racing it, and one who could
win that race could have written the program beforehand anyway. It also says
nothing about what an approved program does with what it is handed: the same
binary, given a different argument, still does what the argument says.

And a machine with no broker running is not locked out by one. There is nothing
there to check the pin, and refusing would protect nothing on a store the
process can already read — so it runs the command and says on stderr that it
could not check.

### A command that never holds the key

`passbook run` puts real values in the command's environment. Every library the
command loads can read them there, and so can any other process running as you.
`--capture` gives the command a stand-in instead and has PassBook put the value
on the wire itself:

```bash
passbook run --only OPENAI_API_KEY --capture \
  --capture-host OPENAI_API_KEY=api.openai.com -- node agent.mjs
```

`node agent.mjs` finds `OPENAI_API_KEY=pbk-standin-…` and uses it as it would
the real one. Its HTTPS goes through a proxy PassBook runs on `127.0.0.1` for
that one launch. A request to `api.openai.com` has the stand-in replaced by the
key and is sent on. A request to any other host is passed through unread, and a
stand-in sent there arrives as a stand-in. If the API repeats the key in its
answer, it comes back as `[redacted:OPENAI_API_KEY]`.

A key has to have a host or nothing starts. Either name it on the launch, as
above (`api.example.com`, or `.example.com` for a domain and everything under
it), or bind it once and leave the flag off:

```bash
passbook guard OPENAI_API_KEY --to api.openai.com
passbook run --only OPENAI_API_KEY --capture -- node agent.mjs
```

A guarded key is the broker's to hand out, so that form needs the broker
running. There, and on a machine that seals reads, the broker runs the proxy.
`--capture-host` may narrow a binding and may not widen it. PassBook does not
guess a host from a key's name.

Nothing on the machine is changed to make this work. The command is pointed at
the proxy and at a certificate made for that launch through environment
variables (`HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`), and all of it is gone when the command
exits. `python scripts/measure-capture.py` runs one made-up key both ways
against two local servers and prints where the value could be seen:

```
where                                                    passbook run          passbook run --capture
-------------------------------------------------------  --------------------  ----------------------
in the program's environment                             REAL VALUE            stand-in
in the program's arguments                               absent                absent
received by the key's own host (api.allowed.test)        REAL VALUE            REAL VALUE
received by another host (other.example.test)            REAL VALUE            stand-in
in the reply the program read (the host echoes the key)  REAL VALUE            redacted
```

**What it does not do.**

- It is not a sandbox. The command can use the key against its own host for as
  long as it runs, and a host that will rework what it is sent and return it (a
  model asked to spell a string backwards) gives the value back in a form
  nothing can recognise.
- It only works on what goes through the proxy. A program that ignores
  `HTTPS_PROXY`, pins certificates, or trusts the system's certificate store and
  not these variables (Go programs on macOS, Java) will fail to authenticate. It
  will not leak. curl, Python and Node were tried; nothing else was.
- It only works for a key sent as it is: a bearer token, a query parameter, a
  JSON or form field, Basic auth. A key that *signs* requests (AWS, a JWT) never
  travels, so there is nothing to replace.
- HTTP/1.1 and port 443 only. No HTTP/2 or gRPC, and a WebSocket upgrade to a
  listed host is refused. A request body over 8 MiB is sent on unsearched.
- A command that stores the key somewhere (anything with `--used-in`, or a push
  PassBook recognises) is refused, because it would store the stand-in.
- Where the command can read the store file, it still can. `passbook policy
  --reads sealed` is what stops that.
- Not on Windows yet.

The full list is in `docs/SPEC.md`, under *Standing in for a credential*.

## Backup

```bash
passbook export ~/Desktop/store.pbx              # encrypted, the default
passbook export ~/store.asc --gpg                # armoured GPG
passbook export ~/store.env --plain --i-understand
passbook import ~/Desktop/store.pbx --dry-run    # say what would change
passbook import ~/Desktop/store.pbx
```

Three shapes because the reasons differ. **Encrypted** is scrypt over a
passphrase you choose and AES-GCM over the body, and the other end needs nothing
but PassBook. **GPG** is for machines already keeping secrets that way.
**Plain** is readable `KEY=value`, sometimes exactly what you need moving to a
machine that has no PassBook yet, and never safe to leave lying around.

Import works out which shape a file is by looking at it, because the person
importing it did not choose its shape and should not have to describe it.

Three refusals:

- A plaintext export needs `--plain` **and** `--i-understand`. Export reads like
  back up, and a plaintext backup is a copy of every credential you own.
- Nothing writes an encrypted value out still encrypted. An export is a
  decryption. It goes through the broker like any other read, is held to the
  same policy, and lands in the record under its own op.
- A wrong passphrase and a damaged file give the same answer. Telling them apart
  would be an oracle.

An import never overwrites a key the store already holds. It says which ones it
kept.

---

## On screen

Everything above is about which *processes* may have a credential. This is about
somebody — or something — watching the window.

An agent with computer use does not need a policy hole to read a key off your
screen. It takes a screenshot, or it reads the accessibility tree, which is
cheaper and needs no screenshot at all. A revealed value in an ordinary text
field is available to both, and to anyone you are screen sharing with.

So a revealed value is not text. PassBook draws it, in the app, and hands the
window a picture and a token.

- **There is no text to read.** Not in the page, not in the accessibility tree,
  not for `AXUIElementCopyAttributeValue` or UI Automation. A screen reader
  cannot read a credential here either — that is the same door, and it does not
  have two sides. Copy is the way through: it needs no eyes, and the value never
  passes through the window.
- **There is no string to scrape.** A JavaScript string cannot be erased —
  `delete` drops a reference and the bytes stay in the heap — and one reveal was
  never one copy: escaping, the row template and `innerHTML` each made another,
  so a value left on screen while you typed in the search box minted a fresh set
  every repaint. The value now stays in the app, in memory that is overwritten
  when the hold ends.
- **The window is excluded from capture.** The same `NSWindowSharingType::None`
  and `WDA_EXCLUDEFROMCAPTURE` a video player uses. Screenshots, screen
  recordings and screen shares do not contain it. **Linux has no equivalent and
  gets nothing here** — the drawing still applies, the capture exclusion does
  not. The app's Security page says which of the two you have rather than
  claiming both.
- **A revealed value hides itself after 30 seconds**, and the app overwrites its
  copy when it does.

Drawing and capture exclusion are worth little apart. A drawn value in a
capturable window is one an agent screenshots and reads with OCR; a protected
window full of ordinary text is one it reads out of the accessibility tree
without taking a screenshot at all. Together there is neither text nor pixels to
take.

On Mac, **Copy** and the keyboard shortcut ask for a fresh biometric check.
The service verifies the signed app on the local connection and checks the
workspace, profile and key protections. The native app puts the value on this
Mac's clipboard without passing it through the web page. Other apps can
read the clipboard during this time. Keep PassBook running so it can clear
the item after one minute. If you copy something else, PassBook leaves it alone.

### On a machine that seals reads

`reads: sealed` says values go only into processes the broker started. The app's
window is not one of those, so under a seal it stops reading values at all.

- **`passbook reveal` is refused**, including with `--confirm`. Until now it was
  not: `reveal` checked the guard list and nothing else, so the one command an
  agent reaches for printed values straight past a seal that says this machine
  does not print them.
- **The app still shows you your own key.** It asks the broker to spawn a child —
  itself, in a `--draw` mode with no window — which is handed the value the way
  every brokered child is, draws it, and writes a PNG the app reads back and
  unlinks. The value exists only in a process the broker started; what crosses
  back is pixels. The draw leaves a grant record like any other brokered run.
- **Copy is refused.** The clipboard is readable by every process on the machine
  and, on macOS, by your other devices. "Values go only into processes the broker
  started" and "here it is on the pasteboard" cannot both be true, so a sealed
  machine says which one it means.

**A new store starts sealed.** Upgrading never turns it on: an existing machine
has apps that read by name and would break, which is why `open` was the default
in the first place. But that reasoning is about migration, and a store created
five minutes ago has nothing to migrate — it was still handing
`DEPLOYER_PRIVATE_KEY` to any caller that asked for it. So the decision is made
at install time, where the two cases can be told apart. `passbook policy --reads
open` undoes it; `--reads sealed` turns it on for a machine that upgraded.

**Sealed means sealed — there is no list.** There used to be one: an app marked
approved could still read plaintext while it was being moved to `passbook run`.
It was documented as a migration path rather than a boundary, and it was still
wrong, because an app *name* is a claim. An agent refused a key under its own
name got the same key by asking again as an approved app — six lines, no
privilege, no warning. A list anything can join is not a list.

What replaces it is the one thing a caller cannot type: a grant. The broker
mints the token, so "a process I started" is checkable in a way "an app called
X" never was. Everything that genuinely needs plaintext — replication above all,
since copying a key to another machine means reading it — asks to be *started*
rather than to be trusted. `passbook sync` does this to itself.

So `--reads` takes no scope. `passbook policy --app X --key K --reads open` is
refused rather than obeyed, because what it asks for is the list that was
removed: an app allowed to read plaintext through a seal, keyed on a name
anything can claim. `--mode` is the scoped flag — it says who may have a key —
and `passbook run` is how a program uses one without printing it. `--reads` on
its own is the whole store's posture.

---

## Updating

On macOS, **Settings → Updates → Automatic updates** is on by default.
Install this release once on each Mac using **Update and restart** in the
previous version. Leave PassBook running in Applications. It checks at launch,
hourly and when the network comes back. Each Mac downloads future signed
releases from GitHub and reopens when PassBook is in the background and idle.

PassBook waits for edits, approvals and active calls to finish. A service
restart clears its in-memory vault key. If you chose to open the vault at
login, the app uses the device key again. Otherwise it may ask for Touch ID
or a sign-in. Automatic updates never enable unattended access.

The desktop update includes the app's own command line and background
service. On Mac, PassBook also refreshes the running HivemindOS collector's
connection after the update. It waits for the collector's active chats and
leaves a stopped collector off. HivemindOS software updates remain separate.

**Restart service** is available in **Settings → Advanced** and
**Settings → Updates**, even when the service is current or stopped. Use it
if the service stops responding. A manual restart can interrupt commands
and pending approvals. Existing pairings survive the restart.

A separate terminal installation has its own updater. Run
`passbook update --check` to check it or `passbook update` to update it.

Manual updates remain available. On Linux, update a `.deb` through the
package manager. Windows and AppImage builds can update from Settings.

**Finding things.** Cmd+K (Ctrl+K on Windows and Linux) opens a palette that
finds any key, page or action; Enter or the right arrow opens it and Cmd+Enter
copies a key's name. "/" jumps to the search box and Cmd+N opens Add key.
**Attention**, first in the sidebar, lists whatever wants a decision from you,
each with the one thing to press. On **Keys**, chips under the search box filter
to what is new, not on every device, not encrypted, guarded, refused by its
service or never used, and the list can be ordered by group, age, last use or
name.

**Keys, from the keyboard.** Typing anywhere on Keys searches. The search takes
several words and the name of a key's group ("stripe secret"), says how many it
found, and puts a cursor on the best match. The up and down arrows move the
cursor, Enter or the right arrow opens that key, the left arrow or Escape closes
it, Cmd+C copies its value and Cmd+E changes it. The search box, the add form
and the filters stay at the top of the window while the list scrolls.

**Changing a value.** Every key has a pencil. It opens an empty box for the new
value: Enter or **Save** keeps it, Escape or **Cancel** does not, and clicking
somewhere else does neither. The old value is never put in the box. A key that
other services hold a copy of is better changed with **Rotate…**, which updates
them too.

**Adding a key.** Enter adds from either field. A name that is already here is
said so as you type it and the button becomes **Replace value**; a name the
store cannot take is said so too, with the nearest name it can. The key is in
the list as soon as this device has it. Sending it to your other devices carries
on behind that, and the form says how it went. **Devices** opens on a
Sync panel: which devices have which keys, what is held up and where, and a
**Sync now** button (`passbook sync --status` from a terminal). Paste a `.env`
into Add key to add several at once. **Rotate…** in a key's settings walks
through replacing it: `passbook rotate`, one step at a time.

**Settings → Appearance** is System, Light or Dark. System follows the
computer; the other two hold whatever the computer is set to.

---

## What it does not claim

**Encryption protects the store at rest.** A stolen laptop, a backup, a synced
home folder, a copy that ends up in a repo. It does not stop code running as you
from reading a key. Nothing that hands values to your own processes can.

**The broker makes reads recorded and narrow, not impossible.** It is an audit
boundary and a blast radius limiter. Calling it an access control would be a lie
that someone eventually relies on.

**Using without reading keeps a value out of your output, not off the machine.**
A guarded key goes into the process that needs it and comes back redacted from
everything that process printed, so it never lands in an agent's transcript.
But the command still holds the real value, and a command that can reach the
network can send it wherever it likes — only binding the key to specific hosts
constrains that.

**`run --capture` keeps a value out of a command's environment, not away from
the command.** The command holds a stand-in, the key goes only to its own host,
and an echoed key comes back redacted. But the command can still use the key
against that host while it runs, and a host that reworks what it is sent can
hand the value back unrecognised. It narrows where a key can go. It does not
confine a program that is trying to take it.

**Refusing a debugger closes a hole that cost nothing to walk through.** The
broker and its children hold credentials in memory, and `lldb` ships with macOS
and attached to both on the first try — no exploit, no root. They now refuse
attachment, and the refusal survives the exec into a child, so `wrangler` is
covered without knowing PassBook exists. Root still wins. It always will.

**Until you run `sudo passbook harden --install`, PassBook's own code is
writable by you** — and so by anything running as you, which can edit the
redactor out and never need a debugger at all. That command locks the installed
tree where it already is and starts the broker from a root-owned LaunchAgent.
Updating needs root afterwards, which for the code holding your credentials is
the point rather than the cost. `passbook harden` reports what is true right now
rather than assuming.

**An allow needs proof of you, on a Mac.** It counts from PassBook's own window
(the answering process must be the signed app's own child), from your phone, or
with your vault password. A program that asked cannot answer itself by leaving
its session, and an agent is known by the signed program it runs under, not by
what it says. What is left: a job an agent hands to launchd is an ordinary
program, an agent that can drive your screen can press Allow once, and an answer
in an agent's own chat is the chat's word. Linux and Windows have no signature
to ask about, so there a caller's ancestry is still all there is.

**The window checks the service before it sends your password, and a determined
program can still race it.** The app's command line types the password only to a
process that is the app's own interpreter, started as the service, the way the
app starts it. A program running as you that hands the socket to a second
process and then becomes a real service can pass that check for a moment. The
command in a terminal is not checked at all. A socket only root can write, or a
service that is a signed program, would close it; neither exists yet.

**Drawing a value protects the screen, not the machine.** It removes the text an
agent reads and the copies the window could not erase. It does not stop code
running as you from asking the store for the same key without opening the window
at all — that is what `reads: sealed` and the broker are for, and no amount of
work on the screen substitutes for them. The plaintext is also in the app for as
long as the hold lasts, and same-uid means a caller willing to write custom code
can read it out of there.

**Capture exclusion is the compositor cooperating, not hardware.** It is the
weaker of the two things a video player does; the strong one — decoded frames in
memory the compositor cannot read back — exists only for video going through a
hardware decoder and cannot render a user interface. A privileged capture driver,
a virtual display, or a phone camera all defeat it. It also means a screenshot of
the PassBook window for a bug report comes out empty, which is the correct trade
for this window and is not a bug.

**The record is tamper evident, not tamper proof.** It does not prevent an
access, it makes one impossible to hide.

**The window lock stops a person, not a process.** It asks for a factor and it
survives quitting the app. Anything already running as you can read the store
without being asked.

Making refusals real needs the operating system to vouch for the caller. A code
signed binary and a keychain ACL on macOS, something different again elsewhere.
That is a signing and distribution project, not a file in here.

**A role is not a wall.** `--role use` keeps a shared key off somebody's screen and out of their
agent's transcript. It does not stop a person who sets out to take it: the value is on their
machine in order to be used there. That is why removing a member ends with a list of keys to rotate
rather than a claim that they are gone.

**What members report is what their machines volunteer.** Someone who has changed their PassBook
can leave things out. The record tells you what honest machines did. It is not a control.

**A phone's answer is only as honest as the page that made it.** The page a phone opens is served
by the relay. The protocol keeps a relay that stores and forwards from reading a question or
forging an answer, which covers a stolen database and a curious operator. It does not cover a relay
changed to serve the phone a different page, because that page would hold the phone's key. Every
phone answer is in Activity by name, a phone can only allow a use, and the longest it can say yes
for is an hour. If you need more than that, run your own relay.

**A plan is not a security boundary.** It limits what the default relay will carry for you. It does
not make anything on your machine more or less protected, and nothing here gets safer when you pay.

### What it will not do

- **Print a value.** Every status, diagnostic and error surface returns key
  *names*. There is no read back path for a stored value, including for its
  owner.
- **Overwrite a key you did not ask it to.** Another app on the machine is
  probably using it.
- **Create a second store.** If an implementation seems to need one, it has
  misread the spec. That includes inside a macOS App Sandbox, where `~`
  silently becomes a private container. PassBook detects that and refuses,
  because the alternative looks like missing credentials rather than a
  packaging bug.

---

## Reference

### What you need installed

Nothing, beyond the one file. An app that vendors `passbook.py` reads the store
on its own. No daemon, no CLI, no PassBook application.

| | Needed for | Without it |
|---|---|---|
| the store implementation | anything at all | — |
| `passbook install` | the commands on your PATH | apps still work, you just have no CLI |
| the broker | policy enforcement, a complete record | reads fall back to the files |
| a policy | asking, windows, unlocks | everything resolves as it always did |
| the app | the strongest approval surface | approve from the CLI |

A policy is enforced by the broker, so writing one cannot strand a machine that
has no broker. A brokerless read pays no socket timeout, so the common case
never subsidises the rare one. There are tests for each of those, because they
are the sort of promise that erodes one convenience at a time.

### The files

| | |
|---|---|
| `docs/SPEC.md` | the standard: layout, format, precedence, conformance |
| `passbook.py` | Python 3.9+ reference implementation, no dependencies |
| `passbook.mjs` | Node 18+ twin, byte compatible with the Python side |
| `passbook_vault.py` | profiles, sign-in, and encryption that travels |
| `passbook_keystore.py` | per-OS key storage for unattended machines |
| `passbook_access.py` | which app may read which key, and when |
| `passbook_rules.py` | the rules in force, sealed so only the vault's owner changes them |
| `passbook_catalog.py` | groups, audiences, and the access matrix |
| `passbook_mcp.py` | an MCP server, so agents can find all this |
| `passbook_oauth.py` | sign-ins that stay alive, renewed on read |
| `passbook_broker.py` | one door for reads, and a record of them |
| `passbook_capture.py` | `run --capture`: a stand-in for the command, the key only to its host |
| `passbook_stamp.py` | a tamper evident record of who read what |
| `passbook_services.py` | where each key lives, and pushing it there again |
| `passbook_sinks.py` | recognising a push in a command, and `--to` specs |
| `passbook_github.py` | the GitHub connection, and secrets sealed to GitHub's key |
| `passbook_link.py` | lending named keys to a second device |
| `passbook_join.py` | adding a computer with one line, and keeping it current |
| `passbook_plan.py` | what the relay carries for this PassBook, and buying more |
| `passbook_cloud_backup.py` | an encrypted export kept on the relay, and the recovery code |
| `passbook_phone.py` | answering a request from a phone: sealing the question, checking the answer |
| `passbook_team.py` | sharing with other people: roles, seats, and their sealed reports |
| `relay/` | the relay itself: a Cloudflare Worker you can run |
| `passbook_peer.py` | asking the kernel who is calling (macOS) |
| `bin/passbook` | the command line |
| `app/` | the desktop app, which holds no logic of its own |
| `app/src-tauri/biometric/` | Touch ID, behind a small safe API |
| `app/src-tauri/src/keychain.rs` | the device key the app keeps, in a keychain item only it may read |
| `docs/AGENT_PROMPT.md` | paste into a coding agent to put a project on PassBook |

### PassBook and the hive env

On a machine running HivemindOS, the store PassBook resolves **is** the hive env
at `~/.hivemindos/.env`, the same file `hive-env-check` and `hive-env-run`
already use. PassBook does not wrap it, shadow it, or migrate it. The commands
are interchangeable:

```bash
passbook-check ANTHROPIC_API_KEY && hive-env-check ANTHROPIC_API_KEY
```

The names differ because they answer different questions. Hive env names the
store on a Hive machine. PassBook names the standard, and is kept free of Hive
branding so an unrelated project can adopt it without adopting a product.

### Settings

Everything that is about how the machine works rather than what is in it lives
one press away.

![Settings: security, permissions, apps, advanced](docs/app-settings.png)

---

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Permissive on purpose. `passbook.py` is meant to be copied into a project as a
single file, and a copyleft licence would make the thing the spec asks you to do
legally awkward. The patent grant matters here too, because this is security
code.

## A note on the name

Apple shipped an app called Passbook between iOS 6 and iOS 8, renamed Wallet in
2015, and holds trademarks around it. This project is a developer tool for
machine credentials rather than a consumer wallet, and is not affiliated with,
endorsed by, or connected to Apple Inc. in any way. If that turns out to be a
problem, the name is the easiest part of this to change.
