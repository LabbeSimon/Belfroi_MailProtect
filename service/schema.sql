-- Belfroi Mail Protect: SQLite schema (shared by bmp-check, the background service and the web dashboard).
-- Runtime settings (k/v): mode ('protect' | 'observe'), https_ok, https_checked_at,
-- learned_at:<mailbox>, digest_at:<mailbox>.
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS senders(mailbox TEXT, addr TEXT, kind TEXT CHECK(kind IN ('allow','block')), source TEXT, created_at TEXT DEFAULT (datetime('now')), PRIMARY KEY(mailbox, addr));
CREATE TABLE IF NOT EXISTS domains(mailbox TEXT, domain TEXT, kind TEXT CHECK(kind IN ('allow','block')), source TEXT, created_at TEXT DEFAULT (datetime('now')), PRIMARY KEY(mailbox, domain));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, ts TEXT DEFAULT (datetime('now')), mailbox TEXT, sender TEXT, sender_name TEXT, subject TEXT, msgid TEXT, verdict TEXT, reason TEXT, score REAL, auth TEXT, challenge_id INTEGER, status TEXT);
CREATE INDEX IF NOT EXISTS idx_msg_ts ON messages(mailbox, ts);
CREATE INDEX IF NOT EXISTS idx_msg_sender ON messages(mailbox, sender, status);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, token TEXT UNIQUE, mailbox TEXT, sender TEXT, sender_name TEXT, subject TEXT, msgid TEXT, created_at TEXT DEFAULT (datetime('now')), sent_at TEXT, solved_at TEXT, status TEXT DEFAULT 'pending');
CREATE INDEX IF NOT EXISTS idx_ch_sender ON challenges(mailbox, sender, created_at);
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, ts TEXT DEFAULT (datetime('now')), mailbox TEXT, action TEXT, arg TEXT, status TEXT DEFAULT 'pending', done_at TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS leads(id INTEGER PRIMARY KEY, ts TEXT DEFAULT (datetime('now')), email TEXT, name TEXT, company TEXT, mailboxes TEXT, message TEXT, source TEXT, ip TEXT);
-- Aperçus des messages retenus (bmp-preview) : state = pending | ready | snippet | missing | error | gone.
-- data (JSON nettoyé) est effacé après quelques heures ; snippet (extrait de la liste) reste tant que le message est retenu.
CREATE TABLE IF NOT EXISTS previews(msg_id INTEGER PRIMARY KEY, mailbox TEXT, state TEXT, requested_at TEXT, done_at TEXT, snippet TEXT, data TEXT, error TEXT);
