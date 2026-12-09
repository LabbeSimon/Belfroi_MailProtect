"""Outils des tests du service de fond : instance temporaire, faux doveadm/sendmail, lanceur.

BMP_SERVICE_IMPL=rust : les tests visent le binaire Rust (rust/crates/bmp-service/target/release/
belfroi-mailprotect-rs, ou BMP_SERVICE_BIN). Sinon, le service Python.

Lancé directement (`service_helpers.py step <tâche> [...]` ou `service_helpers.py once`), ce fichier
exécute une tâche du service Python, avec la même interface que le binaire Rust.
"""
import email
import email.policy
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVICE = os.path.join(ROOT, "service", "belfroi-mailprotect")
SCHEMA = os.path.join(ROOT, "service", "schema.sql")
RUST_BIN = os.environ.get("BMP_SERVICE_BIN") or os.path.join(
    ROOT, "rust", "crates", "bmp-service", "target", "release", "belfroi-mailprotect-rs")
IMPL = os.environ.get("BMP_SERVICE_IMPL", "python")

BOX = "alice@example.org"
CONTACT = "contact@example.org"

FAKE_DOVEADM = r'''
import json, os, sys
d = os.environ["BMP_FAKE_DIR"]
args = sys.argv[1:]
with open(os.path.join(d, "doveadm.calls"), "a", encoding="utf-8") as f:
    f.write(json.dumps(args) + "\n")
try:
    with open(os.path.join(d, "doveadm.json"), encoding="utf-8") as f:
        conf = json.load(f)
except FileNotFoundError:
    conf = {}
if args[:1] == ["move"]:
    rc, err = conf.get("move", {}).get(args[-1], [0, ""])
    sys.stderr.write(err)
    sys.exit(rc)
if args[:2] == ["mailbox", "list"]:
    sys.stdout.write(conf.get("list", {}).get(args[3], ""))
    sys.exit(0)
if "fetch" in args:
    box, folder, query = args[4], args[7], args[8]
    sys.stdout.write(conf.get("fetch", {}).get(f"{box}|{folder}|{query}", ""))
    sys.exit(conf.get("fetch_rc", 0))
sys.exit(64)
'''

FAKE_SENDMAIL = r'''
import json, os, sys
d = os.environ["BMP_FAKE_DIR"]
raw = sys.stdin.buffer.read()
try:
    with open(os.path.join(d, "sendmail.json"), encoding="utf-8") as f:
        conf = json.load(f)
except FileNotFoundError:
    conf = {}
if conf.get("rc"):
    sys.stderr.write(conf.get("stderr", ""))
    sys.exit(conf["rc"])
os.makedirs(os.path.join(d, "mails"), exist_ok=True)
n = len(os.listdir(os.path.join(d, "mails")))
with open(os.path.join(d, "mails", f"{n:03d}.json"), "w", encoding="utf-8") as f:
    json.dump({"argv": sys.argv[1:], "raw": raw.decode("utf-8", "surrogateescape")}, f)
'''


def service_cmd(impl):
    """Commande des tâches ponctuelles (`step ...`, `once`)."""
    return [RUST_BIN] if impl == "rust" else [sys.executable, os.path.abspath(__file__)]


def daemon_cmd(impl):
    return [RUST_BIN] if impl == "rust" else [sys.executable, SERVICE]


class ServiceInstance:
    """Dossier temporaire avec config.json, base initialisée, journal et faux doveadm/sendmail."""

    def __init__(self, impl=IMPL, https_ok="1", **overrides):
        self.impl = impl
        self.dir = tempfile.mkdtemp(prefix="bmp-svc-test-")
        self.bin = os.path.join(self.dir, "bin")
        os.mkdir(self.bin)
        for name, body in (("doveadm", FAKE_DOVEADM), ("sendmail", FAKE_SENDMAIL)):
            path = os.path.join(self.bin, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"#!{sys.executable}\n{body}")
            os.chmod(path, 0o755)
        self.db_path = os.path.join(self.dir, "bmp.db")
        self.log_path = os.path.join(self.dir, "service.log")
        self.config = {
            "public_host": "protect.example.org",
            "database": self.db_path,
            "log_file": self.log_path,
            "sendmail": os.path.join(self.bin, "sendmail"),
            "protected_mailboxes": [BOX, CONTACT],
            "from_address": "no-reply@example.org",
            "challenge_valid_days": 14,
            "challenges_per_hour": 20,
            "digest_hour": 0,
        }
        self.config.update(overrides)
        self.config_path = os.path.join(self.dir, "config.json")
        self.write_config()
        db = sqlite3.connect(self.db_path)
        with open(SCHEMA, encoding="utf-8") as f:
            db.executescript(f.read())
        db.execute("INSERT INTO settings(k, v) VALUES ('mode', 'protect'), ('https_ok', ?)", (https_ok,))
        db.commit()
        db.close()
        self.extra_env = {}

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write_config(self, raw=None):
        tmp = self.config_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(raw if raw is not None else json.dumps(self.config))
        os.replace(tmp, self.config_path)

    def env(self):
        e = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        e["BMP_CONFIG"] = self.config_path
        e["BMP_FAKE_DIR"] = self.dir
        e["PATH"] = self.bin + os.pathsep + e.get("PATH", "/usr/bin:/bin")
        e.update(self.extra_env)
        return e

    # -- données
    def sql(self, query, args=()):
        db = sqlite3.connect(self.db_path)
        rows = db.execute(query, args).fetchall()
        db.commit()
        db.close()
        return rows

    def setting(self, k):
        rows = self.sql("SELECT v FROM settings WHERE k=?", (k,))
        return rows[0][0] if rows else None

    def add_message(self, sender, mailbox=BOX, msgid=None, reason="unknown", status="quarantined",
                    subject="Bonjour", sender_name="", ts=None):
        cols = "mailbox, sender, sender_name, subject, msgid, reason, status" + (", ts" if ts else "")
        vals = [mailbox, sender, sender_name, subject, msgid, reason, status] + ([ts] if ts else [])
        db = sqlite3.connect(self.db_path)
        cur = db.execute(f"INSERT INTO messages({cols}) VALUES ({','.join('?' * len(vals))})", vals)
        db.commit()
        db.close()
        return cur.lastrowid

    def add_challenge(self, sender, mailbox=CONTACT, token="tok", status="pending", sender_name="",
                      subject="", msgid="", created_at=None, sent_at=None):
        cols = ["token", "mailbox", "sender", "sender_name", "subject", "msgid", "status", "sent_at"]
        vals = [token, mailbox, sender, sender_name, subject, msgid, status, sent_at]
        if created_at:
            cols.append("created_at")
            vals.append(created_at)
        db = sqlite3.connect(self.db_path)
        cur = db.execute(f"INSERT INTO challenges({','.join(cols)}) VALUES ({','.join('?' * len(vals))})", vals)
        db.commit()
        db.close()
        return cur.lastrowid

    def add_job(self, action, arg, mailbox=BOX):
        db = sqlite3.connect(self.db_path)
        cur = db.execute("INSERT INTO jobs(mailbox, action, arg) VALUES (?,?,?)", (mailbox, action, arg))
        db.commit()
        db.close()
        return cur.lastrowid

    # -- faux programmes
    def set_doveadm(self, **conf):
        with open(os.path.join(self.dir, "doveadm.json"), "w", encoding="utf-8") as f:
            json.dump(conf, f)

    def set_sendmail(self, rc=0, stderr=""):
        with open(os.path.join(self.dir, "sendmail.json"), "w", encoding="utf-8") as f:
            json.dump({"rc": rc, "stderr": stderr}, f)

    def doveadm_calls(self):
        try:
            with open(os.path.join(self.dir, "doveadm.calls"), encoding="utf-8") as f:
                return [json.loads(line) for line in f]
        except FileNotFoundError:
            return []

    def mails(self):
        d = os.path.join(self.dir, "mails")
        if not os.path.isdir(d):
            return []
        out = []
        for name in sorted(os.listdir(d)):
            with open(os.path.join(d, name), encoding="utf-8") as f:
                out.append(json.load(f))
        return out

    def log_lines(self):
        """Lignes du journal sans l'horodatage."""
        try:
            with open(self.log_path, encoding="utf-8") as f:
                return [line[20:].rstrip("\n") for line in f if re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ", line)]
        except FileNotFoundError:
            return []

    # -- exécution
    def step(self, *args, timeout=60):
        return subprocess.run(service_cmd(self.impl) + ["step", *args], capture_output=True,
                              env=self.env(), timeout=timeout)

    def once(self, timeout=60):
        return subprocess.run(service_cmd(self.impl) + ["once"], capture_output=True, env=self.env(),
                              timeout=timeout)

    def start_daemon(self):
        return subprocess.Popen(daemon_cmd(self.impl), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=self.env())

    def wait_log(self, needle, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if any(needle in line for line in self.log_lines()):
                return True
            time.sleep(0.2)
        return False


def parse_mail(raw):
    return email.message_from_bytes(raw.encode("utf-8", "surrogateescape"), policy=email.policy.default)


def normalize_mail(raw):
    """Message brut sans ce qui change à chaque envoi (date, Message-ID, séparateur MIME)."""
    raw = re.sub(r"(?m)^Date: .*$", "Date: <date>", raw)
    raw = re.sub(r"(?m)^Message-ID: <[^>]*@", "Message-ID: <id@", raw)
    return re.sub(r"={15}\d{19}==", "<boundary>", raw)


TIME_COLUMNS = {"ts", "created_at", "sent_at", "solved_at", "done_at"}


def dump_db(path):
    """Contenu des tables, horodatages remplacés par un marqueur."""
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    out = {}
    for table in ("settings", "senders", "domains", "messages", "challenges", "jobs"):
        rows = []
        for r in db.execute(f"SELECT * FROM {table} ORDER BY rowid"):
            d = dict(r)
            for k in TIME_COLUMNS & d.keys():
                d[k] = "<t>" if d[k] is not None else None
            if table == "settings" and d["k"] == "https_checked_at":
                d["v"] = "<t>"
            rows.append(d)
        out[table] = rows
    db.close()
    return out


# ---------------------------------------------------------------- lanceur du service Python
def _load_service():
    loader = importlib.machinery.SourceFileLoader("bmp_service", SERVICE)
    spec = importlib.util.spec_from_loader("bmp_service", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _run(argv):
    svc = _load_service()
    svc.load_config(force=True)
    c = svc.db()
    task, rest = argv[0], argv[1:]
    if task == "once":  # un tour de main(), minuteries à zéro
        svc.load_config()
        svc.check_site(c)
        svc.run_jobs(c)
        svc.finish_solved(c)
        svc.send_challenges(c)
        for box in svc.protected(c):
            svc.learn(c, box, first_run=not svc.setting(c, f"learned_at:{box}"))
            svc.digest(c, box)
    elif task == "step":
        name = rest[0]
        if name == "check-site":
            svc.check_site(c)
        elif name == "jobs":
            svc.run_jobs(c)
        elif name == "solved":
            svc.finish_solved(c)
        elif name == "challenges":
            svc.send_challenges(c)
        elif name == "learn":
            svc.learn(c, rest[1], first_run="--first" in rest)
        elif name == "digest":
            svc.digest(c, rest[1])
        else:
            raise SystemExit(f"tâche inconnue : {name}")
    else:
        raise SystemExit("usage: service_helpers.py once | step <tâche> [...]")
    c.close()


if __name__ == "__main__":
    _run(sys.argv[1:])
