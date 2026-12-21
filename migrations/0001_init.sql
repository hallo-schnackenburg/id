-- An account is a person who can sign in. Its id is a ULID in lower case, made once: it is also the id of the person's entry in the
-- contents database (the `sub` of the token and the id of the entry `account`), so the two never need a mapping.
CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  handle TEXT UNIQUE,
  created_at INTEGER NOT NULL
);

-- The link in the mail. Only the hash of the token is kept; it can be used once, within a quarter of an hour.
CREATE TABLE login_tokens (
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

-- A signed-in browser. The cookie holds the secret, the table its hash. Signing out deletes the row.
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_account ON sessions(account_id);

-- Requests for a link, to limit them per address and per network address. Hashes only.
CREATE TABLE login_requests (
  email_hash TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX login_requests_email ON login_requests(email_hash, at);
CREATE INDEX login_requests_ip ON login_requests(ip_hash, at);
