CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, payload TEXT NOT NULL);

-- Multiuser schema; legacy app_state remains untouched.
CREATE TABLE IF NOT EXISTS accounts (
 id TEXT PRIMARY KEY,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 name TEXT NOT NULL DEFAULT '',
 role TEXT NOT NULL CHECK(role IN ('master','user')),
 status TEXT NOT NULL CHECK(status IN ('invited','active','blocked')),
 password_hash TEXT,
 password_salt TEXT,
 password_iterations INTEGER,
 must_change INTEGER NOT NULL DEFAULT 0 CHECK(must_change IN (0,1)),
 temporary_expires INTEGER,
 created_at INTEGER NOT NULL DEFAULT (unixepoch()),
 email_verified_at INTEGER,
 last_login INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS one_master ON accounts(role) WHERE role='master';
CREATE TABLE IF NOT EXISTS account_permissions (
 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 module TEXT NOT NULL,
 PRIMARY KEY(account_id,module)
);
CREATE TABLE IF NOT EXISTS account_sessions (
 token_hash TEXT PRIMARY KEY,
 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_account ON account_sessions(account_id);
CREATE TABLE IF NOT EXISTS account_invites (
 token_hash TEXT PRIMARY KEY,
 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS account_state (
 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 module TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version >= 1),
 payload TEXT NOT NULL,
 PRIMARY KEY(account_id,module)
);
CREATE TABLE IF NOT EXISTS account_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor_id TEXT REFERENCES accounts(id),
 target_id TEXT REFERENCES accounts(id),
 action TEXT NOT NULL,
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS auth_limits (bucket TEXT PRIMARY KEY, window_start INTEGER NOT NULL, attempts INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS login_codes (
 account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 challenge_hash TEXT NOT NULL UNIQUE,
 code_hash TEXT NOT NULL,
 expires_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0
);
