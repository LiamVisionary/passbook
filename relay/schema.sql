-- SPDX-License-Identifier: Apache-2.0
-- The PassBook relay's tables (Cloudflare D1, which is SQLite). Apply with:
--   wrangler d1 execute passbook_relay --remote --file=./schema.sql
-- Nothing stored here can be opened by the relay: envelopes are sealed to the machine they are for,
-- backups are encrypted with a passphrase the relay never sees, and an invite's secret never arrives.

-- A second computer joins through an invite, then collects envelopes sealed to it.
CREATE TABLE IF NOT EXISTS passbook_machine_invites (
  id TEXT PRIMARY KEY,
  issuer_did TEXT NOT NULL,
  label TEXT NOT NULL,
  status TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'machine',  -- 'machine': the owner's own computer. 'member': another person.
  device_did TEXT,
  pairing_token TEXT,
  join_mac TEXT,
  device_label TEXT,
  envelope TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  answered_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_passbook_machine_invites_issuer ON passbook_machine_invites(issuer_did, expires_at);

CREATE TABLE IF NOT EXISTS passbook_machine_mailboxes (
  device_did TEXT NOT NULL,
  issuer_did TEXT NOT NULL,
  label TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'machine',
  envelope TEXT,
  envelope_at TEXT,
  linked_at TEXT NOT NULL,
  revoked_at TEXT,
  PRIMARY KEY (device_did, issuer_did)
);

CREATE INDEX IF NOT EXISTS idx_passbook_machine_mailboxes_issuer ON passbook_machine_mailboxes(issuer_did, revoked_at);

-- An encrypted backup of a store (src/backup.ts). `blob` is the text `passbook export` writes,
-- encrypted with a passphrase that never comes here. `recovery_hash` is the SHA-256 of a secret
-- PassBook showed its owner once, so a new machine can ask for the ciphertext.
CREATE TABLE IF NOT EXISTS passbook_backups (
  id TEXT PRIMARY KEY,
  owner_did TEXT NOT NULL,
  label TEXT NOT NULL,
  blob TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  digest TEXT NOT NULL,
  recovery_hash TEXT NOT NULL,
  misses INTEGER NOT NULL DEFAULT 0,
  missed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_passbook_backups_owner ON passbook_backups(owner_did, created_at);

-- A phone that may be asked to allow or deny a request (src/phones.ts). The two keys are public:
-- one the phone signs its answers with, one PassBook encrypts questions to.
CREATE TABLE IF NOT EXISTS passbook_phones (
  id TEXT PRIMARY KEY,
  owner_did TEXT NOT NULL,
  label TEXT NOT NULL,
  status TEXT NOT NULL,             -- open, joined, linked, revoked
  sign_key TEXT,
  seal_key TEXT,
  join_mac TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  linked_at TEXT,
  seen_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_passbook_phones_owner ON passbook_phones(owner_did, status);

-- A question waiting on a phone. `sealed` is encrypted to the phone; `decision` is the phone's
-- signed answer exactly as it sent it, which only PassBook can check.
CREATE TABLE IF NOT EXISTS passbook_approvals (
  id TEXT PRIMARY KEY,
  phone_id TEXT NOT NULL,
  owner_did TEXT NOT NULL,
  sealed TEXT NOT NULL,
  status TEXT NOT NULL,             -- waiting, decided
  decision TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decided_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_passbook_approvals_phone ON passbook_approvals(phone_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_passbook_approvals_owner ON passbook_approvals(owner_did, expires_at);

-- What members reported about their use of an owner's keys (src/team.ts), sealed to the owner.
CREATE TABLE IF NOT EXISTS passbook_team_events (
  id TEXT PRIMARY KEY,
  owner_did TEXT NOT NULL,
  member_did TEXT NOT NULL,
  sealed TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_passbook_team_events_owner ON passbook_team_events(owner_did, created_at, id);

-- An AI agent pairs with an owner's PassBook (src/agents.ts). Both sides are did:keys and sign every
-- call. Stored here: public seal keys, the agent's commitment to a nonce, and HMACs only the two
-- parties can check, because the invite's secret never arrives. `answer` is a box sealed to the agent.
CREATE TABLE IF NOT EXISTS passbook_agent_invites (
  id TEXT PRIMARY KEY,
  owner_did TEXT NOT NULL,
  owner_label TEXT NOT NULL,
  status TEXT NOT NULL,             -- open, joined, revealed, matching, answered, declined
  agent_did TEXT,
  agent_seal TEXT,
  agent_name TEXT,
  commit_hash TEXT,                 -- base64url SHA-256("passbook-agent-commit:v1\n" || agent nonce)
  join_mac TEXT,
  owner_seal TEXT,
  owner_nonce TEXT,
  reveal_mac TEXT,
  agent_nonce TEXT,
  answer TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  answered_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_passbook_agent_invites_owner ON passbook_agent_invites(owner_did, expires_at);

-- An agent an owner linked. Ending it sets revoked_at and drops its waiting requests.
CREATE TABLE IF NOT EXISTS passbook_agent_links (
  agent_did TEXT NOT NULL,
  owner_did TEXT NOT NULL,
  name TEXT NOT NULL,
  linked_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT,
  PRIMARY KEY (agent_did, owner_did)
);

CREATE INDEX IF NOT EXISTS idx_passbook_agent_links_owner ON passbook_agent_links(owner_did, revoked_at);

-- A linked agent's request, sealed to the owner, and the owner's answer, sealed to the agent. The id
-- is the agent's own; an answer is deleted once the agent reads it, and anything is gone after an hour.
CREATE TABLE IF NOT EXISTS passbook_agent_requests (
  id TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  owner_did TEXT NOT NULL,
  status TEXT NOT NULL,             -- pending, taken, answered
  box TEXT NOT NULL,
  answer TEXT,
  created_at TEXT NOT NULL,
  taken_at TEXT,
  answered_at TEXT,
  PRIMARY KEY (agent_did, id)
);

CREATE INDEX IF NOT EXISTS idx_passbook_agent_requests_owner ON passbook_agent_requests(owner_did, status, created_at);

-- A remote MCP connector (src/connector.ts): an agent that lives here, for chat apps that cannot run code.
-- Its URL is /mcp/<cid>; the row is keyed by SHA-256(cid) in hex, and `state` (its Ed25519 and X25519
-- private keys, its pairings, and the ids of requests still waiting) is AES-GCM sealed under a key derived
-- from the cid, so whoever holds this database but not the URL cannot open it. It never holds an owner's key.
CREATE TABLE IF NOT EXISTS passbook_agent_connectors (
  id_hash TEXT PRIMARY KEY,         -- hex SHA-256 of the cid in the connector's URL
  state TEXT NOT NULL,              -- pbcs1.<nonce>.<AES-GCM ciphertext>, key HKDF(cid, "passbook-connector-state:v1")
  created_at TEXT NOT NULL,
  used_at TEXT NOT NULL
);

-- The PassBook plugin's sign-in (src/plugin.ts): a request to connect while its page is open, the one-time code it ends
-- in, and the tokens an app then holds. A row is keyed by SHA-256 of the secret that opens it, and `state` is AES-GCM
-- sealed under a key derived from that secret, so this table alone opens nothing.
CREATE TABLE IF NOT EXISTS passbook_plugin_grants (
  id_hash TEXT PRIMARY KEY,         -- hex SHA-256 of "<kind>:<secret>"
  kind TEXT NOT NULL,               -- connect, code, access, refresh
  state TEXT NOT NULL,              -- pbpg1.<nonce>.<AES-GCM ciphertext>, key HKDF(secret, "passbook-plugin:v1\n<kind>")
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_passbook_plugin_grants_expires ON passbook_plugin_grants(expires_at);
