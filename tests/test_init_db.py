"""tools/bmp-init-db : base créée depuis service/schema.sql, idempotente, mode « observe »."""
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from helpers import SCHEMA
from tools_helpers import INIT_DB_CMD, PY_INIT_DB, RUST_INIT_DB, rust_built

RIGHTS = "Droits attendus : dossier <utilisateur web>:<groupe du livreur Dovecot> 2770, base 660.\n"


def schema_dump(db_path):
    """Équivalent de `sqlite3 base .schema` (CLI si présente, sinon sqlite_master)."""
    if shutil.which("sqlite3"):
        return subprocess.run(["sqlite3", db_path, ".schema"], capture_output=True, text=True,
                              check=True, timeout=30).stdout
    db = sqlite3.connect(db_path)
    rows = db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid").fetchall()
    db.close()
    return "\n".join(r[0] + ";" for r in rows) + "\n"


class Workdir:
    def __init__(self, database="sub/dir/bmp.db"):
        self.dir = tempfile.mkdtemp(prefix="bmp-initdb-")
        self.db = os.path.join(self.dir, database)
        self.config = os.path.join(self.dir, "config.json")
        with open(self.config, "w", encoding="utf-8") as f:
            json.dump({"database": self.db, "public_host": "protect.example.org"}, f)

    def run(self, cmd=INIT_DB_CMD, extra=()):
        p = subprocess.run(cmd + ["--config", self.config, *extra], capture_output=True,
                           text=True, timeout=60)
        p.stdout = p.stdout.replace(self.dir, "<dir>")
        p.stderr = p.stderr.replace(self.dir, "<dir>")
        return p

    def sql(self, query):
        db = sqlite3.connect(self.db)
        rows = db.execute(query).fetchall()
        db.commit()
        db.close()
        return rows

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class InitDbTests(unittest.TestCase):
    def setUp(self):
        self.w = Workdir()
        self.addCleanup(self.w.cleanup)

    def test_base_neuve(self):
        p = self.w.run()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, "Base prête : <dir>/sub/dir/bmp.db\n" + RIGHTS)
        self.assertEqual(p.stderr, "")
        self.assertEqual(self.w.sql("SELECT k, v FROM settings"), [("mode", "observe")])

    def test_schema_identique_a_schema_sql(self):
        self.assertEqual(self.w.run().returncode, 0)
        ref = os.path.join(self.w.dir, "ref.db")
        db = sqlite3.connect(ref)
        with open(SCHEMA, encoding="utf-8") as f:
            db.executescript(f.read())
        db.close()
        self.assertEqual(schema_dump(self.w.db), schema_dump(ref))

    def test_idempotent_et_mode_conserve(self):
        self.assertEqual(self.w.run().returncode, 0)
        self.w.sql("UPDATE settings SET v='protect' WHERE k='mode'")
        self.w.sql("INSERT INTO senders(mailbox, addr, kind) VALUES ('a@example.org', 'b@example.org', 'allow')")
        p = self.w.run()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.w.sql("SELECT v FROM settings WHERE k='mode'"), [("protect",)])
        self.assertEqual(self.w.sql("SELECT count(*) FROM senders"), [(1,)])

    def test_note_reglage_protected(self):
        self.assertEqual(self.w.run().returncode, 0)
        self.w.sql("INSERT INTO settings(k, v) VALUES ('protected', 'a@example.org')")
        p = self.w.run()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("« protected »", p.stderr)

    def test_schema_explicite(self):
        custom = os.path.join(self.w.dir, "schema.sql")
        with open(custom, "w", encoding="utf-8") as f:
            f.write("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);\n"
                    "CREATE TABLE IF NOT EXISTS extra(x);\n")
        p = self.w.run(extra=["--schema", custom])
        self.assertEqual(p.returncode, 0, p.stderr)
        tables = self.w.sql("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        self.assertEqual(tables, [("extra",), ("settings",)])

    def test_configuration_absente(self):
        os.remove(self.w.config)
        self.assertNotEqual(self.w.run().returncode, 0)


@unittest.skipUnless(rust_built(), "binaires Rust absents (cargo build --release dans rust/crates/bmp-tools)")
class InitDbParityTests(unittest.TestCase):
    def test_python_et_rust_identiques(self):
        bases = {}
        for impl, cmd in (("python", PY_INIT_DB), ("rust", RUST_INIT_DB)):
            w = Workdir()
            self.addCleanup(w.cleanup)
            first = w.run(cmd)
            w.sql("INSERT INTO settings(k, v) VALUES ('protected', 'a@example.org')")
            second = w.run(cmd)
            bases[impl] = (first.returncode, first.stdout, first.stderr,
                           second.returncode, second.stdout, second.stderr,
                           schema_dump(w.db), w.sql("SELECT k, v FROM settings ORDER BY k"))
        self.assertEqual(bases["python"], bases["rust"])


if __name__ == "__main__":
    unittest.main()
