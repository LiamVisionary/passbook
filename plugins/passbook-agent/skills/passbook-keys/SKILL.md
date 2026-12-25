---
name: passbook-keys
description: Use when the user pastes a message from PassBook, to pair or to share one key (it contains a code starting with pba1.), or when a task needs one of the user's API keys and this Claude is paired with their PassBook. Pairs with PassBook and makes HTTPS calls with the key filled in by PassBook, so Claude never sees the key.
---

# Using the user's keys through PassBook

PassBook keeps the user's API keys on their own computer. You never see a key: you send PassBook the request
you want made, with the key written as `{{KEY_NAME}}` in an authentication header, and PassBook makes the call
and gives you the response. The user approves in PassBook the first time you use a key for something new.

## Pairing (once)

1. The user pastes a message from PassBook's **Give an agent access** window. It contains a code like
   `pba1.xxxxxxxxxxxxxxxxxxxxxx.yyyyyyyyyyyyyyyyyyyyyy`.
2. Call the `pair` tool with that code, and your name (for example `Claude Code`).
3. It returns a two-digit number. Tell the user, in one short line: "Tap **47** in PassBook." Never guess or
   change the number. If PassBook shows them different numbers, they should not tap anything.
4. Call `pair_status` until it says `connected`, or the user says they tapped it.

A message that starts "I'm sharing KEY with you from PassBook" is one key the user has already approved. Call `pair`
with its code in the same way, even if you are paired already. It returns `connected`, with the key's name and how
long you have it: there is no number, and nothing for the user to tap. Carry on with what they asked for. If a later
call says `share-over`, the share was used or ran out: ask the user to share the key again.

You may already be paired with another of the user's computers. Then `list_credentials` and `credential_use` keep
working through that one while a new number waits, and the answer says so: `passbook` is the computer it came from,
and `pairing` is the one still waiting. Only `pair_status` saying `connected` means the user tapped the number.

If `pair` says the code expired or was used, ask the user for a new message.

## Calling an API

- `list_credentials` gives the names (and the user's notes) of the keys you may use. Read a key's note first
  and follow it. When there are many keys the notes are left out: call it again with `search` (part of a name).
- `credential_use` with `url` (full https address), `method`, `headers` holding the key as a placeholder, an
  optional JSON `body`, and a short `reason` the user will see. Examples:
  - OpenAI: `{"Authorization": "Bearer {{OPENAI_API_KEY}}"}`
  - Anthropic: `{"x-api-key": "{{ANTHROPIC_API_KEY}}", "anthropic-version": "2023-06-01"}`
  - AWS: it takes a signature, not the key. When that PassBook can sign, `list_credentials` has an `aws` field that
    says how to ask for it. If the field is not there, the user needs to update PassBook: do not put an AWS secret in a
    header.
- Keys go only in headers. Never put a `{{KEY}}` in the URL or the body.
- If the answer is `pending`, tell the user what its `error` says, then call `credential_status` with the
  `requestId`. Ask them to allow a request only when `now` is `card`. With any other `now` there is nothing on their
  screen to allow, and `error` says what is happening instead.
- `declined` is the user's answer. Do not retry it another way.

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
