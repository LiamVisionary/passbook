---
name: passbook
description: Use when a task needs one of the user's API keys, tokens or other credentials, or when the user mentions PassBook. Lists the names of the keys in their PassBook and makes HTTPS calls and Base transactions with a key filled in by PassBook, after the user allows it, so the key itself is never seen.
---

# Using the user's keys through PassBook

PassBook keeps the user's API keys on their own computer. You never see a key. You send PassBook the request you want
made, with the key written as `{{KEY_NAME}}` in an authentication header. PassBook asks the user when it needs to, makes
the call, and gives you the response.

## Connecting

The user connects PassBook once for their account, in this app's connector or plugin settings: they press Connect, a page
opens PassBook, and they tap the number the page shows. Every chat is then connected, this one included. You do not pair,
and there is no code to ask for. If the tools say you are not connected, ask the user to connect PassBook there.

## Calling an API

1. `list_credentials` gives the names of the keys and the user's notes. Read a key's note first and follow it. With many
   keys the notes are left out: call it again with `search` (part of a name).
2. `credential_use` with `url` (the full https address), `method`, `headers` with the key as a placeholder, an optional
   JSON `body`, and a short `reason` in plain words. The user reads the reason when they decide. For example:
   - OpenAI: `{"Authorization": "Bearer {{OPENAI_API_KEY}}"}`
   - Anthropic: `{"x-api-key": "{{ANTHROPIC_API_KEY}}", "anthropic-version": "2023-06-01"}`
   - AWS takes a signature, not the key. When that PassBook can sign, `list_credentials` has an `aws` field that says how
     to ask. If it is not there, the user needs to update PassBook: do not put an AWS secret in a header.
   For a request that changes, replaces or deletes something that is already there, call `credential_change` instead, with
   the same arguments. `credential_use` sends such a request nowhere and says so.
3. If the answer is `pending`, tell the user what its `error` says, then call `credential_status` with the `requestId`.
   Ask them to allow it only when `now` is `card`. With any other `now` there is nothing on their screen to allow.

A `{{KEY}}` never goes in the URL. If the user pastes a message that shares one key (it has a code starting `pba1.`), call
`pair` with that code and carry on.

The user can allow a key once, or for a week, a month or until they end it. After that PassBook does not ask again about
that key. Do not ask them to allow something they have allowed already.

## Sending a transaction

When a key is a wallet's private key, `transaction_send` proposes one transaction on Base: `key`, `to` (a full 0x address),
`function` with its types and `args`, `value_eth` if it pays, and a `reason`. There is no way to ask for a signature on
its own.

- PassBook tries it on the network first and shows the user what it would really do, beside your reason. One that would
  fail comes back with why, and the user is not asked.
- They allow it once, or give a small daily limit for that same call on that contract. Later ones inside the limit are
  sent without asking. They read and allow it on their computer, never on a phone.
- `confirmed` means the network has it. `sent` means it went out and is not confirmed yet: look at `link` and never send it
  again. `changed` means it would now do something else than what they allowed, and nothing was sent.
- One wallet sends one at a time. `still-sending` means an earlier one is not confirmed yet: wait, then propose it again.
- `went-through` means one you proposed before, and was not confirmed then, has landed. Propose it again only if the user
  wants a second one.
- An approval with no limit is refused: approve the exact amount.

## Never

- Never ask the user to paste a key into the chat, and never print one.
- Never approve a PassBook request yourself.
- `declined` is the user's answer. Do not try it another way.
