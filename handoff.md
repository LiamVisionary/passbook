# Handoff: paired agent's key requests never reach the owner

You are running on the owner's Mac, where PassBook is installed. A cloud session investigated this in the
repository but could not see this machine. This file is everything it learned. Your job is to finish the
diagnosis here, using the real service, files and record, and then fix the cause in the repository with a
test that fails without the fix (see CONTRIBUTING.md).

## The bug, as the owner sees it

1. In PassBook's **Give an agent access** window, the owner pairs an agent (here: **Claude Code**, through the
   `passbook-agent` plugin, `plugins/passbook-agent`, which runs `uvx … passbook agent mcp`).
2. Pairing works. The agent says it is connected, and its first call or two work.
3. After that, the agent says it has sent a request and is waiting for approval. **No request card, banner or
   notification ever appears in PassBook.**
4. Originally this showed up "half an hour to a couple of hours" after pairing. On 2026-12-16 the owner
   paired again; the agent connected, then its next request again never appeared. So **re-pairing does
   not fix it**.

## What the cloud session established on this Mac (2026-12-16)

| Check | Result | Meaning |
| --- | --- | --- |
| `pgrep -fl passbook_broker` | one process: `/Applications/PassBook.app/Contents/Resources/runtime/bin/python3 -m passbook_broker --serve --root=~/.hivemindos` | One service, the app's own bundled one. Not a stray old service. |
| `passbook approve --json` | `{"pending": []}` | The running service holds no request at all, so nothing is hidden or stuck as a card. |
| `~/.hivemindos/passbook-agents.log` | does not exist | `failure_answer` in `src/passbook_agents.py` has never run for a paired request. |
| `~/.hivemindos/passbook-agents.json` | one agent, `Claude Code`, relay `https://hivemindos-passbook-relay.hivemindos.workers.dev`, `pairedAt 2026-12-16T15:26:26Z`, `lastUsed 2026-12-16T15:26:46Z`, `seen` holds **2** request ids, 0 open invites | The service has taken exactly two requests from this agent, both within 20 s of pairing, and none since. |
| `passbook --version; which passbook` | `1.10.71`, `~/.local/bin/passbook` | The terminal CLI is old. `passbook agent …` does not exist in it (added in 1.10.74). The app is 1.10.79. Not the cause (the service is the app's), but update it (`passbook update`, or reinstall the terminal commands) so the commands below work from PATH. |

To use the app's current CLI from a terminal in the meantime:

```bash
alias pbapp='/Applications/PassBook.app/Contents/Resources/runtime/bin/python3 /Applications/PassBook.app/Contents/Resources/cli/passbook_cli.py'
```

## How a paired request is supposed to flow

1. **Agent** (`src/passbook_agent_client.py`, `_send` then `_collect`): seals the request to PassBook's seal key
   and POSTs it to the relay at `/api/passbook/agents/<agent did>/requests?owner=<owner did>`. It then polls
   for the answer for `wait` + 5 s (170 s by default). With no answer by then it returns
   `state: "pending"`, "Still waiting for its owner to allow this in PassBook…". **That message is what the
   owner hears from the agent.** It only means PassBook did not answer in time; it does not mean the request
   was ever seen.
2. **Relay** (`relay/src/agents.ts`): stores it as `pending`. `GET /api/passbook/agents/requests` (owner-signed)
   hands out up to 20 `pending` rows, or `taken` rows older than 2 min (`TAKEN_RETRY_MS`), and marks them
   `taken`. Rows are deleted after 1 h (`REQUEST_TTL_MS`).
3. **PassBook service**: thread `passbook-agents`, started at `src/passbook_broker.py` (`_answer_paired_agents`),
   runs `serve()` in `src/passbook_agents.py`. It polls the relay every 2 to 6 s while an agent is paired, via
   `collect()`, which starts one `_answer_one` thread per request.
4. `_answer_one`: `open_box` (decrypt and check the signature), then `_remember_seen` (records the rid and
   updates `lastUsed`), then `_fresh` (±600 s), then `answer_request`, then `_use_answer`, then
   `_authorize_here`, then `passbook_managed_cli.authorize_use`. That goes through `authorize-begin`
   (`src/passbook_managed_authorize.py`) to `review_operation` and `_review_operation` in the broker, then
   `_decide_many` and `_queue`. **This is where the card is created** (`_PENDING`, shown by `pending()`).
5. The answer is sealed and POSTed back to the relay; the agent picks it up.

## Ruled out, with reasons

- **The relay's mailbox logic**: the queries, the re-offer of `taken` rows and the per-agent limits are correct.
  No starvation is possible at these volumes.
- **The service's poll loop hanging**: every relay call has a 20 s timeout (`passbook_join.TIMEOUT`), and the
  loop catches everything.
- **A vault session timing out**: sign-ins default to no expiry, and the app has no idle or sleep lock.
- **Request-card logic**: a paired agent given "1 hour", with that grant then ended, gets a fresh card on its
  next request. This was reproduced with a scratch test using the `asked` fixture from
  `tests/test_passbook_use_requests.py` and `pa._use_answer`.
- **A second or old service**: `pgrep` shows exactly one, from the app bundle.
- **Connector JS/Python serialisation mismatch**: not applicable, since this agent is the Python plugin, not
  the claude.ai connector.

## The open question, and how to answer it

The two requests the service saw were at 15:26:46. Most likely they were `list_credentials` (which "worked")
and the first `credential_use`. Decide between these:

**A. Later requests never reach the service.** They are lost on the agent side or at the relay.
**B. The `credential_use` reached the service (it is one of the two seen) and was settled without a card.**

Steps:

1. **Read PassBook's record** around 2026-12-16 15:26 UTC: `passbook access --limit 40` (any version works;
   it reads the same record). Look for rows with app `paired Claude Code`:
   - an `ask` row means a card was made (then why did the owner not see it?);
   - a `denied` row gives the reason (policy, `missing-key`, "PassBook could not ask about this request.", …);
   - no row at all means the request ended before `_decide_many`. The candidates are `_use_answer`'s early
     returns (`not-shared`, no `{{KEY}}`, a bad header name), `authorize-begin` raising a `ManagedError`
     (e.g. `authorization-busy`, `_normalize` rejecting the operation), or `review_operation` returning
     `missing-key` or `review: "signin"` (vault locked: a sign-in window should then have opened via
     `passbook://signin`).
2. **Get the raw tool result** from Claude Code: expand the `credential_use` and `credential_status` calls and
   read the exact JSON (`state`, `code`, `error`), not the agent's paraphrase.
3. **Send one fresh request** (`credential_use`, not `credential_status`), then re-read
   `~/.hivemindos/passbook-agents.json`. If `seen` goes from 2 to 3, it is B. If it stays at 2, it is A.
4. **If A**, check the agent's side: `~/.passbook-agent/links.json` (its `links`, `active`, and `requests`
   with timestamps), and run the client by hand. With the current code:
   `echo '{"method":"GET","url":"https://api.openai.com/v1/models","headers":{"Authorization":"Bearer {{OPENAI_API_KEY}}"},"reason":"test"}' | pbapp agent use`.
   That uses the same identity as the plugin when `PASSBOOK_AGENT_HOME` is unset. Also check whether the
   plugin's `uvx` copy is current and whether Claude Code runs the MCP server with a different `HOME` or
   `PASSBOOK_AGENT_HOME`, which would mean a different identity and a different link.
5. **To see what the service does live**, temporarily log in `collect()` and `_answer_one()`, then restart the
   service from the app. Note that the service drops its stderr after start (`_drop_stderr`), so write to a
   file.

## Silent drops that should be fixed regardless

Each of these loses a request with no card, no answer to the agent and no log line. The agent then sits at
"pending" until the relay deletes the row an hour later. Whatever the root cause turns out to be, these
are why the failure is invisible. Make each one log to `passbook-agents.log` and, where possible, answer the
agent.

- `collect()` (`src/passbook_agents.py`, around line 671): a request from a did not in `state["agents"]` is
  skipped with `continue`. The relay marks it `taken` and re-offers it every 2 min, forever.
- `_answer_one()` (around line 719): `open_box` failing returns silently.
- `_answer_one()`: `_remember_seen` runs before the answer is posted. If the final POST of the answer fails
  (around line 738, `except AgentError: pass`), or the thread dies (for example `_write_state` raising
  `OSError`, or `seal_box` failing), the rid is already recorded as seen. Every re-offer is then dropped by
  `_remember_seen` returning False, so that request is never answered. The same happens to requests in
  flight when the service restarts.
- The state file `passbook-agents.json` is read-modify-written by both the service (`_remember_seen`,
  `approve`) and CLI processes the app spawns (`invite`, `invite-status`, `decline`, `end`). `_STATE_LOCK`
  is only a thread lock, so an update can be lost across processes (for example an agent added by `approve`
  overwritten by a concurrent `invite-status` from the window), which leads straight to the first bullet.

## Repository notes

- Tests: `python -m pip install pytest pytest-xdist cryptography`, then `python -m pytest tests -q -n auto`.
  The paired-agent tests (`tests/test_passbook_agents.py`, `tests/test_passbook_agents_connector.py`) start
  the relay locally and need **Node ≥ 23.6** (`relay/scripts/serve-local.ts`; run `npm ci` in `relay/`).
- `passbook.py` and `passbook.mjs` must stay compatible (CONTRIBUTING.md). This bug lives in the optional
  modules, not there.
- Releases bump the app version in `app/src-tauri/tauri.conf.json` and add an entry to `CHANGELOG.md`.
  Follow the existing "Release PassBook 1.10.x: …" commits.
