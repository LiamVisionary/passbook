# The PassBook standard, v1

One credential store per machine, shared by every app that opts in.

## PassBook and the hive env

**PassBook** is this standard and its drop-in implementations. It is deliberately
not branded to any one product, because its whole value is that unrelated
projects can adopt it and land on the same store.

**The hive env** is what that store is called on a machine running HivemindOS:
`~/.hivemindos/.env`, with `hive-env-check`, `hive-env-run` and `hive-env-add`
already built around it. PassBook resolves exactly that file. It does not
introduce a second store, wrap it, or migrate it — it agrees with it, so
`passbook-check FOO` and `hive-env-check FOO` are answering from one file.

On a machine with no HivemindOS, PassBook creates that same canonical path, so
installing HivemindOS later adopts what PassBook made rather than starting over.

## The problem it exists to solve

Ship three apps and you get three credential stores. The user pastes the same
OpenAI key three times, revokes it in one place and wonders why the other two
still work, and every app has its own idea of where "the env" lives. Installing
a fourth app makes it worse, not better.

The fix is not a synchronisation protocol. It is agreeing on one path.

## The rule

Every participating app resolves the same canonical file with the same rule.
Because the path is agreed, **provisioning and linking are the same operation**:
the first app that needs the env creates the canonical one, and every app after
it — including the HivemindOS desktop app — finds that same file and adopts it.
Nothing forks, so nothing has to be merged later.

An app that follows this spec never creates a private env of its own.

## Layout

```
$HIVE_HOME  or  ~/.hivemindos/         mode 0700   the hive root
  .env                                 mode 0600   the canonical credential store
  apps.json                            mode 0600   who participates (names only)
```

`HIVE_HOME` overrides the location for the whole machine. It exists for tests,
for portable installs, and for hosts whose home directory is not writable. When
it is set, every participating app must honour it.

## Format

`.env` is a flat `KEY=value` file, one pair per line.

- `#` begins a comment line.
- A leading `export ` is tolerated and ignored.
- Surrounding single or double quotes are stripped from the value.
- Keys match `[A-Za-z_][A-Za-z0-9_]*`.
- Later lines win, so an appended key supersedes an earlier one.

This is deliberately the same shape a shell would source, so the file stays
readable and repairable by hand.

## Precedence

When an app resolves a credential, the first hit wins:

1. the **process environment** — an explicit export, a CI secret, a launcher
2. the app's own **project env** files, if it has any
3. the **canonical hive env**

The hive env is a fleet-wide *default*, never an override. Setting a key in one
project must not change what another project sees, and an app that wants its own
value simply sets it locally.

## Writing

Writes are additive and non-destructive:

- an existing key is **never** replaced unless the caller explicitly asks
- the file is written atomically — write a temporary file in the same
  directory, then rename over the target — so a crash mid-write cannot
  truncate the store
- the file is created `0600` and the root `0700`; existing modes are
  tightened, never loosened
- comments, ordering, and unrelated keys are preserved

## Disclosure

Key **names** are public; key **values** are not. Every status and diagnostic
surface in this spec returns names only. An implementation must not log, print,
or return a value from any of them, and must not put one in an error message.

There is exactly one exception, and its shape matters: **a deliberate reveal**,
for the owner, of one named key. A credential manager that cannot show you your
own credential is not one — keys are kept in order to be pasted somewhere
eventually — but that path must be:

1. **its own call**, never a flag on a status or load function, so that "does
   this return secrets?" stays answerable by reading the signature
2. **recorded**, under its own operation, so a person looking at their own key
   is legible as that rather than indistinguishable from an app consuming it
3. **not policy-gated**. Refusing to show an owner their own key would be
   theatre; they can read the file. Recording it is the honest control.

An implementation that instead adds values to its status output has not gained
a feature, it has lost the property that made the rest of the surface safe.

There is one exception to (3), and it is narrow. Where an owner has explicitly
bound a key so that it is used and never printed, reveal may refuse it. That is
not the theatre (3) rules out, for two reasons: the owner asked for it by name,
and the owner can lift it by name — so what the refusal costs is a deliberate
second act, not access. It also stops being theatre in fact rather than only in
intent, because on a store where values are sealed and resolved through a
broker, "they can read the file" is no longer true; the file is ciphertext.

An implementation must not extend this to keys the owner has not bound. A blanket
refusal to show an owner their own credentials is the theatre, and it is also how
a person ends up copying values somewhere less careful.

## Participation

`apps.json` records which apps use the store:

```json
{
  "version": 1,
  "apps": [
    {"id": "hivemind-content-studio", "name": "Hivemind Content Studio",
     "first_seen": "2026-08-25T11:20:00Z", "last_seen": "2026-08-25T11:41:00Z"}
  ]
}
```

It is a registry, not a lock. Nothing reads it to decide access — it exists so a
person can answer "what is using my keys?" and so an installer can say "3 apps
already share this store" instead of silently adopting it. A corrupt or missing
`apps.json` is not an error; participation is re-recorded on next start.

## Containers and sandboxes

Inside a macOS App Sandbox, `~` resolves to
`~/Library/Containers/<bundle-id>/Data`, so a sandboxed app that follows this
spec naively would create a second, invisible store inside its own container —
exactly the forking this standard exists to prevent.

An implementation must detect that case and report it rather than write there.
The caller then decides: request the entitlement, ship unsandboxed, or run with
an explicit `HIVE_HOME`. Failing loudly is required because the alternative
looks like missing credentials rather than a packaging mistake.

## Linking (optional)

Linking is not required for conformance; an implementation that omits it is
still conformant. Where it is offered it must hold to these properties, because
each one is load-bearing and a partial version is worse than none:

1. reachability grants nothing — authorization is a human act on the owning
   machine, never network membership
2. an out-of-band fingerprint comparison is required to approve, and a
   non-interactive caller must not be able to skip it
3. the same comparison is required the first time a machine accepts from an
   issuer — an envelope that merely opens proves who it was sealed *to*, never
   who sealed it, so accepting an unknown issuer would let anyone who saw a
   pairing token plant their own values for real keys
4. values are sealed to the receiving device, so the transport is untrusted
5. a grant names specific keys, carries an expiry, and cannot be replayed
6. the signed grant, not the sealed payload, decides which keys land
7. revocation reports the keys that must still be rotated, rather than implying
   that revoking recalls them

Reference implementation: `passbook_link.py`. Grants are UCAN-shaped
(`iss`/`aud`/`att`/`exp`) and identities are `did:key`, so a receiver verifies
from the envelope alone with nothing to look up.

### A relay (optional)

Two machines that cannot hand each other a string may use a relay to carry it. A relay is optional
twice over: linking works without one, and an implementation may use any relay it trusts no more
than this section requires. Where one is used:

1. it is never trusted with a value: everything it stores is sealed to its recipient or encrypted
   with a secret that does not reach it
2. every request a machine makes is signed by that machine's own key
   (`X-PassBook-Proof: <did> <unix seconds> <signature>` over
   `passbook-relay:v1\n<METHOD>\n<path and query>\n<seconds>\n<sha256 hex of the body>`), so a relay
   needs no accounts and a proof cannot be replayed against another route or body
3. a machine talks only to relays its owner has allowed, so a link cannot send an envelope anywhere
   else
4. an invite's secret, a backup's passphrase and recovery secret, and a phone link's secret never
   reach the relay; what proves possession of each is checked by the machine that issued it
5. an answer carried from another device (a phone) is acted on only if that device signed it
   together with a digest of the exact request it was shown, and only for a request to use a key
6. a limit a relay applies is checked when something is added, and never removes what was delivered

Reference implementation: `relay/` (a Cloudflare Worker over D1) with `passbook_join.py`,
`passbook_cloud_backup.py`, `passbook_phone.py` and `passbook_team.py`. `relay/README.md` lists every
route and what the relay can and cannot read on each.

## Brokering (optional)

Not required for conformance. An implementation that offers it must be honest
about what it is, because the failure mode is someone relying on a boundary that
was never there:

1. a broker records every request it serves, granted or refused, so the record
   does not depend on each client opting in
2. a refused key never reaches the caller
3. an unreadable or missing policy grants rather than refuses — a parse error
   that silently denied everything would take a machine down and look like a
   credential fault the whole time
4. a client falls back to reading the stores when no broker answers, so stopping
   one degrades the record rather than the machine
5. an explicitly named store list bypasses the broker, since naming files is how
   a test or a sandbox declares it is not on the machine's store
6. every surface that reports on the broker also reports its limits
7. a broker does not outlive the store it serves. Once its socket is gone,
   nothing can reach it, and anything it holds in memory — a data key above all
   — is held for a store that no longer exists. It stands down and forgets it.
   Throwaway stores are deleted far more often than they are shut down, so this
   cannot be left to whatever created one

The limits are not incidental. Without the operating system vouching for the
caller, any process running as the user can claim to be any app; the stores
remain readable directly; and stopping the broker restores full access. A broker
is therefore an audit boundary and a blast-radius limiter, never an access
control against a determined attacker, and must not be described as one.

Reference implementation: `passbook_broker.py`.

## Using without reading (optional)

Not required for conformance. Reading a credential and *using* one are different
acts, and an implementation may offer the second without the first. This matters
for one caller in particular: an agent writes everything it observes into a
transcript that is stored and sent onward, so a value an agent reads has been
copied out of the machine whatever it intended. Approving that read does not
change where the value went — it only makes the copy authorised.

An implementation that offers this must hold to all of:

1. the value is resolved by the broker and placed into a process the **broker**
   started; it is never returned to the caller that asked
2. output returned to the caller has every injected value removed from it, in
   each encoding the value could plausibly appear in — the caller chooses the
   command, so a caller that chooses `printenv` is the case this is *for*, not
   an abuse of it
3. redaction that cannot cover a value reports that it could not, rather than
   implying coverage it does not have
4. a process the broker started may serve itself from the environment it was
   given, and may not obtain anything beyond the key set it was started with
5. a key may be bound to the commands it may enter and the hosts it may be sent
   to; where no host is bound, sending it to one is refused rather than allowed,
   because an unbound outbound path is an exfiltration primitive. A redirect
   from a bound host is returned to the caller and never followed: it names a
   host nobody checked, and following it would carry the key there
6. using a key is recorded distinctly from reading one — a record that said
   `read` would assert the single thing that did not happen
7. neither the record nor any status surface may echo a value back, including
   one the caller wrote into its own command line

A conforming implementation that seals reads must not offer an exemption keyed
on the caller's *name*. The name in a request is a claim — the same claim the
record already treats as unverified — so a list of names that may still read is
a hole with a list attached, whatever it is called in the documentation. Where
something genuinely needs plaintext, it must be identified by a property the
caller cannot assert: descent from a spawn this broker performed is the only one
this standard defines.

This has a cost and the cost is the point. Replication cannot be exempted by
name either, and copying a credential to another machine means reading it — so
replication runs as a process the broker started, like everything else.

The limits, again stated rather than implied. This does not confine what a
command does with what it was given: a command free to make network calls can
send its credential anywhere, and only the bindings in (5) constrain that. And
because the broker and the caller run as the same user, a caller willing to
write custom code can read a value out of the memory of the broker or of the
child it spawned. Closing that needs a privilege boundary — a separate service
account, an OS keychain ACL naming signed callers — which is a property of an
installation, not of this standard.

What it does buy is that the ordinary path stops leaking: the value is not in
the caller's output, not in its transcript, and not in the record.

Reference implementation: `passbook_grant.py`.

## Standing in for a credential (optional)

Not required for conformance. The previous section keeps a value out of the
caller's output. The process that was started still holds it, in its
environment, where every library it loads, every crash report it writes and
every other process running as the same user can read it. An implementation may
offer a launch in which the process is given a **stand-in** and the value is put
on the wire for it.

For one launch, asked for by name (`passbook run --only KEY --capture`):

- each named key's variable holds a random stand-in instead of the value
- a forward proxy listens on loopback, on a port the system chose, and is the
  process's HTTPS proxy
- a connection to a host a key may be sent to is terminated at the proxy, under
  a certificate authority made for that launch. A stand-in in the request is
  replaced by the value, and the request goes on over a connection whose
  certificate was verified against the system's roots and the host's own name
- a connection to any other host is copied through without being read

An implementation that offers this must hold to all of:

1. a stand-in is replaced only on a connection to a host **that key** may be
   sent to. The list is per key: a second key's stand-in on the same connection
   stays a stand-in unless its own list names the host
2. a key with no host does not start. The launch is refused, naming the key and
   what would fix it. It never falls back to the value in the environment, which
   would be the behaviour the caller asked to be rid of
3. a host comes from the owner's binding for the key (rule 5 above) or from the
   caller for that launch, and from nowhere else. A caller's host may narrow a
   binding and may not widen it. A host is an exact name or a leading dot for a
   domain and everything under it. An implementation must not infer a host from
   a key's name: a wrong guess sends a credential to somebody else's server
4. a connection to a host on no key's list is not decrypted, and no certificate
   is made for it
5. nothing is replaced on a cleartext request, and the process is given no
   cleartext proxy
6. the request's `Host` names the host the connection is to, or the request is
   refused. A shared front end routes on `Host`, so a request that connects to
   an allowed name and names another tenant would carry the key to that tenant
7. a redirect is returned to the process and never followed for it. The
   process's next connection is judged on its own host
8. what comes back on an opened connection has every stood-in value removed, in
   the encodings of rule 2 above, in headers and body. A response that cannot be
   read cannot be checked, and is refused rather than passed on
9. the proxy serves only a caller presenting a credential made for that launch
10. the authority's private key exists only in memory. What is written to disk
    is public certificates, in a file only the owner can read
11. the proxy, the key and the files are gone when the process exits, and its
    exit status is the launch's
12. it is asked for per launch. A launch that did not ask is not changed by it
13. where a broker holds the values (sealed reads, a guarded key, a pin) the
    broker runs the proxy, and the grant it gives the process lists no key: a
    grant that listed them could be traded back for the values. A client must
    confirm the broker knows the request before sending it, because one that
    ignores an unknown field starts the process holding real values
14. a launch the implementation knows will put the key's value somewhere (a
    secret store, a deploy target) is refused: it would put the stand-in there,
    succeed, and be recorded as a place the key lives

The limits, stated rather than implied.

**It is not a sandbox for hostile code.** The process can use the key against
its own host for as long as it runs. A host that will transform what it is sent
and return it (a model asked to spell a string backwards) hands the value back
in a form no redaction recognises. This stops a value sitting in an environment
and stops it travelling to another host. It does not confine a program that is
trying, and must not be described as if it did.

**Only what goes through the proxy is replaced.** A program that ignores the
proxy variables, pins certificates, or trusts the operating system's store and
not the variables it was given sends the stand-in or refuses the connection. It
fails to authenticate. It does not leak. Also bypassed: a host the caller's own
`NO_PROXY` names.

**Only a value sent as it is.** A bearer token, a key in a query string or a
body, a Basic-auth pair. A key used to *sign* (AWS SigV4, a JWT, a webhook
signature) is never on the wire, so the signature is made with the stand-in. A
client that checks the key's shape before sending may reject the stand-in.

**The stand-ins and the proxy credential are in the process's environment.**
Anything that can read that environment can use the key against its host while
the launch lasts. It cannot learn the value or send it elsewhere.

**Where the process can read the store, it can read the store.** A stand-in in
the environment does not stop a program opening the file. Sealed reads do.

The reference implementation is narrower than the rules require, and says so:

- HTTP/1.1 only on an opened connection. No HTTP/2, so no gRPC. A protocol
  upgrade (WebSocket) to a listed host is refused with `501`
- port 443 only. A listed host on another port is copied through unread
- a request body up to 8 MiB is searched. A larger one is passed on as it
  arrives, unsearched, with the request line and headers still replaced. A
  compressed request body is not searched
- responses are asked for uncompressed. `gzip` and `deflate` sent anyway are
  inflated and checked; any other coding is refused with `502`
- it connects to the host directly. A machine that reaches the internet only
  through its own proxy cannot use it
- a value under six characters cannot be removed from a response, and the launch
  says which
- the value is in the memory of the process running the proxy (PassBook, or the
  broker), with the same-user caveat of the previous section. The key is
  dropped when the launch ends, not wiped
- a PassBook that is killed outright leaves the process running with no proxy,
  and the directory of public certificates behind
- certificates last 365 days. A process that runs longer has to be restarted
- not on Windows

The stand-in is `pbk-standin-` and 32 lower-case hexadecimal characters, new for
each key on each launch. The process is given `HTTPS_PROXY` and `https_proxy`;
`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`, each a file holding
the roots that variable would otherwise have named plus the launch's own;
`NODE_EXTRA_CA_CERTS`, the launch's own; and `NODE_USE_ENV_PROXY=1`. No system
trust store, proxy setting or shell profile is touched.

The store's format is not involved, so the single-file implementations
(`passbook.py`, `passbook.mjs`) need nothing for this and do not load it.

Reference implementation: `passbook_capture.py`.

## Pinning what may hold a key (optional)

Not required for conformance. The bindings in the previous section constrain a
key by the command line it enters — text, matched against a pattern. A pattern
cannot see that the program behind the name has become different code, which is
the case where a dependency takes a compromised update and keeps the access it
was granted.

The obvious answer is to require a code signature, and it does not work. On a
normal developer machine, a permissive requirement admits the system shell, the
system Python and every build of Node — the three programs anything hostile
would reach for first. A requirement naming one vendor's team admits that
vendor's binaries only, which on a machine that ships a bundled interpreter
means admitting a program that will run whatever it is handed, while refusing
the shell, the system interpreter, and often the PassBook build doing the
enforcing, because a locally built or ad-hoc-signed interpreter carries no team
at all. A signature answers *who compiled this*, and an interpreter makes that
answer vacuous: the signature covers the interpreter, never the script.

The question with an answer is whether the code is the same as the code its
owner approved. An implementation that offers this must hold to all of:

1. an identity is the strongest available statement about a file and no
   stronger: a signing authority where one exists, and the file's contents where
   one does not. An ad-hoc signature is not an authority — minting one requires
   no account, no certificate and no review
2. where a program's behaviour comes from an argument rather than from itself —
   an interpreter given code inline or on stdin — the implementation reports
   that it cannot identify what will run, and does not substitute the
   interpreter's own identity for it
3. an unidentifiable command is refused where a pin is in force, and the refusal
   says which of those two cases it was
4. pinning is off until its owner turns it on, per app, and is established from
   what already runs. A scheme requiring every program be enumerated before
   anything works is switched off wholesale, and an unenforced setting protects
   nobody
5. turning enforcement off does not discard what was pinned, so turning it back
   on after an incident is a decision rather than a project
6. the identity a spawn ran under is recorded, so that the record answers what
   held a key and not merely what it was called

The limits, stated rather than implied. A pin is checked against a path, and the
file at that path can be replaced between the check and the `exec`; the window
is real and is not closed by this. What a pin is *for* is code that changed
between one run and the next, not an attacker racing the check — and such an
attacker, able to write the program at the moment it is read, could equally have
written it beforehand. A pin also says nothing about what an approved program
does with what it is given: the same program, handed a different argument, still
does what that argument says. Authority is delegable and pinning does not make
it otherwise.

Because a pin is enforced by the broker, the rule below applies to it in full:
a machine with no broker running is not locked out by one. Where a pin cannot be
checked and refusing would protect nothing — the values being readable by that
process regardless — an implementation runs the command and reports that it
could not check, rather than either refusing or implying a check it did not
perform.

Reference implementation: `passbook_identity.py`.

## Nothing else may become required

Every optional part of this standard — stamping, sealing, linking, brokering,
access modes, using without reading, standing in, process hardening — must leave
a bare implementation working on its own. Concretely:

1. an app that vendors only the store implementation resolves credentials with
   no daemon, no companion module and no other application installed
2. a policy is enforced *by* a broker, so a machine with no broker is never
   locked out by one — writing a policy must not be able to strand the apps on
   a box that cannot enforce it
3. resolving a credential with no broker running costs no socket timeout; the
   common case must not pay for the rare one
4. where a decision needs a person, **more than one surface** can carry it. A
   product that is the sole approver has made itself a dependency of every app
   on the machine, whatever the marketing says

The fourth is the one that erodes quietly. It is tempting to route approval
through the strongest surface only — a signed application whose identity the
system can vouch for — and that is a real security gain. But it converts an
optional product into a prerequisite for every other app's credentials, which
is the opposite of what agreeing on a path was for. Offer it as a setting an
owner turns on, never as the shape of the thing.

## Conformance

An implementation conforms if it:

1. resolves `HIVE_HOME` then `~/.hivemindos`, and nothing else
2. parses and writes the format above
3. applies the precedence above, filling only variables the process lacks
4. creates the canonical store when absent rather than a private one
5. never replaces an existing key without an explicit request
6. writes atomically, with `0600`/`0700`
7. returns key names, never values
8. detects a sandbox container and refuses to provision inside it

Where an implementation supports workspaces, reads layer machine store then
workspace store, and **writes target the workspace**. Writing to the machine
store from a workspace-scoped process would put a key where every sibling can
read it, which makes `"inherit": false` decorative. Implementations that
disagree here hand different keys to different processes on one machine, and the
disagreement surfaces as a provider that works in one and fails in the other.

Reference implementations: `passbook.py` (Python 3.9+) and `passbook.mjs`
(Node 18+). Both are single files with no dependencies, meant to be copied into
a project as-is. The optional halves — sealing and linking — do need a crypto
library, which is why they are separate files and separate commands: a project
that vendors the store must not inherit a dependency it did not ask for.

## Command line

`bin/passbook` ships with the reference implementation and is the same code the
library uses, so the CLI and an app can never disagree about what is stored.
`passbook install` symlinks the hyphenated aliases onto `PATH`.

```
passbook-check KEY...        set or missing, never the value; exit 1 if any is unset
passbook-add KEY[=value]     additive; a bare KEY prompts without echo
passbook-remove KEY...       delete; the one operation that can break another app
passbook-run -- cmd ...      run cmd with the store as a base, process env winning
passbook-list                key names
passbook-status              path, count, workspace, participating apps
passbook-access              the tamper-evident record of reads
passbook-seal                encrypt every plaintext value in place
```

A bare `passbook-add KEY` is the form to prefer. `KEY=value` on the command line
lands in shell history and is briefly visible to `ps`; the prompt is not.
