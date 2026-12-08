-- Approve from your phone (src/approve.ts). The relay stores only what it must: ids, token hashes,
-- ciphertext it cannot open, a push subscription, and answers it cannot forge. No IPs, no content.
CREATE TABLE IF NOT EXISTS approve_pairings (
  id               TEXT PRIMARY KEY,   -- random 128-bit id, base64url
  mac_token_hash   TEXT NOT NULL,      -- hex SHA-256 of the Mac's bearer token
  phone_token_hash TEXT NOT NULL,      -- hex SHA-256 of the phone's bearer token
  status           TEXT NOT NULL,      -- waiting | paired
  blob_nonce       TEXT,               -- the phone's passkey public key, sealed under K
  blob_ct          TEXT,
  push             TEXT,               -- Web Push subscription JSON (endpoint + keys)
  created_at       INTEGER NOT NULL,   -- unix seconds
  expires_at       INTEGER NOT NULL    -- waiting: 15 min; paired: 180 days after the Mac last used it
);
CREATE INDEX IF NOT EXISTS approve_pairings_expires ON approve_pairings (expires_at);

CREATE TABLE IF NOT EXISTS approve_requests (
  pairing_id TEXT NOT NULL,
  id         TEXT NOT NULL,            -- random 128-bit id, base64url
  nonce      TEXT NOT NULL,            -- AES-GCM nonce and ciphertext (sealed under K)
  ct         TEXT NOT NULL,
  challenge  TEXT NOT NULL,            -- WebAuthn challenge the Mac expects (a hash; reveals nothing)
  status     TEXT NOT NULL,            -- pending | approved | denied
  answer     TEXT,                     -- the phone's passkey assertion (JSON)
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,         -- when the Mac stops waiting; the row goes 10 min later
  PRIMARY KEY (pairing_id, id)
);
CREATE INDEX IF NOT EXISTS approve_requests_expires ON approve_requests (expires_at);
