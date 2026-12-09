"""Outils communs aux tests : configuration et base SQLite temporaires, lancement des scripts."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(ROOT, "delivery", "bmp-check")
BANNER = os.path.join(ROOT, "delivery", "bmp-banner")
GEN_SIEVE = os.path.join(ROOT, "tools", "bmp-gen-sieve")
SCHEMA = os.path.join(ROOT, "service", "schema.sql")

# BMP_IMPL=rust : la même suite contre le binaire Rust (rust/target/release/bmp, ou BMP_RUST_BIN).
if os.environ.get("BMP_IMPL") == "rust":
    RUST_BIN = os.environ.get("BMP_RUST_BIN") or os.path.join(ROOT, "rust", "target", "release", "bmp")
    CHECK_CMD = [RUST_BIN, "check"]
    BANNER_CMD = [RUST_BIN, "banner"]
else:
    CHECK_CMD = [sys.executable, CHECK]
    BANNER_CMD = [sys.executable, BANNER]

BOX = "alice@example.org"


class Instance:
    """Une instance de test : dossier temporaire, config.json, base initialisée."""

    def __init__(self, mode="protect", https_ok="1", **overrides):
        self.dir = tempfile.mkdtemp(prefix="bmp-test-")
        self.db_path = os.path.join(self.dir, "bmp.db")
        self.config = {
            "public_host": "protect.example.org",
            "organization": "Example",
            "database": self.db_path,
            "protected_mailboxes": [BOX, "contact@example.org"],
            "owners": {BOX: [BOX, "contact@example.org"]},
            "trusted_domains": ["example.org"],
            "mta_hostnames": ["mail.example.org"],
            "from_address": "no-reply@example.org",
            "challenge_dedup_days": 7,
            "challenge_valid_days": 14,
            "banner_language": "fr",
        }
        self.config.update(overrides)
        self.config_path = os.path.join(self.dir, "config.json")
        self.write_config()
        db = sqlite3.connect(self.db_path)
        with open(SCHEMA, encoding="utf-8") as f:
            db.executescript(f.read())
        db.execute("INSERT INTO settings(k, v) VALUES ('mode', ?), ('https_ok', ?)", (mode, https_ok))
        db.commit()
        db.close()

    def write_config(self):
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self.config, f)

    def env(self):
        e = dict(os.environ)
        e["BMP_CONFIG"] = self.config_path
        return e

    def sql(self, query, args=()):
        db = sqlite3.connect(self.db_path)
        rows = db.execute(query, args).fetchall()
        db.commit()
        db.close()
        return rows

    def check(self, message, mailbox=BOX, env_from=None):
        if env_from is None:
            env_from = extract_from(message)
        p = subprocess.run(CHECK_CMD + [mailbox, env_from], input=message.encode("utf-8"),
                           capture_output=True, env=self.env(), timeout=30)
        return p.stdout.decode("utf-8")

    def banner(self, raw, arg):
        p = subprocess.run(BANNER_CMD + [arg], input=raw, capture_output=True,
                           env=self.env(), timeout=30)
        return p.stdout

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def extract_from(message):
    for line in message.splitlines():
        if line.lower().startswith("from:"):
            v = line.split(":", 1)[1]
            return v[v.find("<") + 1:v.find(">")] if "<" in v else v.strip()
    return ""


def spamd(*symbols, score=1.0):
    syms = "; ".join(f"{s}(0.00)[]" for s in symbols)
    return f"X-Spamd-Result: default: False [{score:.2f} / 15.00]; {syms}"


def message(sender, subject="Bonjour", extra=(), received=(), body="Bonjour,\nCeci est un test.\n"):
    head = list(received) + [
        f"From: Jean Test <{sender}>",
        f"To: {BOX}",
        f"Subject: {subject}",
        f"Message-ID: <{abs(hash((sender, subject)))}@test.example>",
        "Date: Wed, 02 Dec 2026 10:00:00 +0100",
    ] + list(extra)
    return "\r\n".join(head) + "\r\n\r\n" + body
