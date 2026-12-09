"""Service de fond (belfroi-mailprotect) : défis, travaux, défis réussis, apprentissage, récapitulatif.

Les tests tournent contre le service Python, ou contre le binaire Rust avec BMP_SERVICE_IMPL=rust.
ParityTest compare en plus les deux implémentations quand le binaire Rust est compilé.
"""
import datetime
import http.server
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

from service_helpers import (BOX, CONTACT, IMPL, RUST_BIN, ServiceInstance, dump_db, normalize_mail,
                             parse_mail)

TODAY = datetime.date.today().isoformat()
OLD = "2000-01-01 00:00:00"


def body(msg, subtype):
    return msg.get_body((subtype,)).get_content()


class Base(unittest.TestCase):
    def instance(self, **kw):
        inst = ServiceInstance(**kw)
        self.addCleanup(inst.cleanup)
        return inst

    def run_step(self, inst, *args):
        p = inst.step(*args)
        self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
        return p


class ChallengeTest(Base):
    def test_challenge_sent_from_protected_mailbox(self):
        inst = self.instance()
        inst.add_challenge("bob@example.net", token="tok1", sender_name=" Jean Dupont ",
                           subject="Devis <urgent> & \"vite\"", msgid="<m1@example.net>")
        self.run_step(inst, "challenges")
        [mail] = inst.mails()
        self.assertEqual(mail["argv"], ["-i", "-f", CONTACT, "--", "bob@example.net"])
        msg = parse_mail(mail["raw"])
        self.assertEqual(msg["From"], f'"{CONTACT} via Belfroi Mail Protect" <{CONTACT}>')
        self.assertEqual(msg["To"], "bob@example.net")
        self.assertEqual(msg["Subject"], f"Votre message pour {CONTACT} attend une confirmation")
        self.assertEqual(msg["In-Reply-To"], "<m1@example.net>")
        self.assertEqual(msg["References"], "<m1@example.net>")
        self.assertEqual(msg["Auto-Submitted"], "auto-replied")
        self.assertEqual(msg["X-Auto-Response-Suppress"], "All")
        self.assertTrue(msg["Message-ID"].endswith("@example.org>"))
        self.assertEqual(msg.get_content_type(), "multipart/alternative")
        text, html = body(msg, "plain"), body(msg, "html")
        self.assertTrue(text.startswith("Bonjour Jean Dupont,\n\nVous avez écrit à contact@example.org "
                                        "(« Devis <urgent> & \"vite\" »).\n"))
        self.assertIn("\nhttps://protect.example.org/c/tok1\n", text)
        self.assertIn("Ce lien est valable 14 jours.\n", text)
        self.assertNotIn("Vous aussi", text)
        self.assertIn("(« Devis &lt;urgent&gt; &amp; &quot;vite&quot; »)", html)
        self.assertIn('<a href="https://protect.example.org/c/tok1"', html)
        self.assertEqual(inst.sql("SELECT status, sent_at IS NOT NULL FROM challenges"), [("sent", 1)])
        self.assertIn(f"défi #1 envoyé à bob@example.net ({CONTACT})", inst.log_lines())

    def test_promo_validity_and_bare_challenge(self):
        inst = self.instance(landing_page=True, challenge_valid_days=3)
        inst.add_challenge("bob@example.net", msgid="pas-un-message-id")
        self.run_step(inst, "challenges")
        msg = parse_mail(inst.mails()[0]["raw"])
        self.assertIsNone(msg["In-Reply-To"])
        text, html = body(msg, "plain"), body(msg, "html")
        self.assertTrue(text.startswith("Bonjour,\n\nVous avez écrit à contact@example.org.\n"))
        self.assertIn("valable 3 jours", text)
        self.assertTrue(text.endswith("l'hameçonnage :\nhttps://protect.example.org/?ref=defi\n"))
        self.assertIn('href="https://protect.example.org/?ref=defi"', html)

    def test_hourly_budget(self):
        inst = self.instance(challenges_per_hour=2)
        inst.add_challenge("old@example.net", token="t0", status="sent",
                           sent_at=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S"))
        for i in range(1, 4):
            inst.add_challenge(f"s{i}@example.net", token=f"t{i}")
        self.run_step(inst, "challenges")
        self.assertEqual([m["argv"][-1] for m in inst.mails()], ["s1@example.net"])
        self.assertEqual(inst.sql("SELECT status FROM challenges ORDER BY id"),
                         [("sent",), ("sent",), ("pending",), ("pending",)])

    def test_no_challenge_while_site_unreachable(self):
        inst = self.instance(https_ok="0")
        inst.add_challenge("bob@example.net")
        self.run_step(inst, "challenges")
        self.assertEqual(inst.mails(), [])
        self.assertEqual(inst.sql("SELECT status FROM challenges"), [("pending",)])

    def test_sendmail_failure(self):
        inst = self.instance()
        inst.set_sendmail(rc=75, stderr="boom")
        inst.add_challenge("bob@example.net", token="t1")
        inst.add_challenge("carol@example.net", token="t2", mailbox="sans-arobase")
        self.run_step(inst, "challenges")
        self.assertEqual(inst.sql("SELECT status FROM challenges ORDER BY id"), [("error",), ("error",)])
        self.assertIn("défi #1 échec : boom", inst.log_lines())
        self.assertIn("défi #2 échec : list index out of range", inst.log_lines())


class JobTest(Base):
    def test_jobs(self):
        inst = self.instance()
        inst.set_doveadm(move={"<bad@example.net>": [2, "  mailbox not found\n"]})
        m1 = inst.add_message("bob@example.net", msgid="<m1@example.net>")
        m2 = inst.add_message("carol@example.net", msgid="<m2@example.net>")
        m3 = inst.add_message("carol@example.net", msgid="<m3@example.net>")
        m4 = inst.add_message("dave@example.net", msgid=None)
        m5 = inst.add_message("erin@example.net", msgid="<bad@example.net>")
        inst.sql("INSERT INTO senders(mailbox, addr, kind, source) VALUES (?, 'gone@example.net', 'allow', 'import')",
                 (BOX,))
        jobs = [
            ("release", str(m1), BOX),
            ("release", str(m1), "other@example.org"),
            ("allow", " <Carol@Example.NET> ", BOX),
            ("block", "spam@example.net", BOX),
            ("forget", "gone@example.net", BOX),
            ("allow_domain", "@Example.COM", BOX),
            ("block_domain", "bad.example", BOX),
            ("forget_domain", "example.com", BOX),
            ("release", str(m4), BOX),
            ("release", str(m5), BOX),
            ("release", "9999", BOX),
            ("release", "abc", BOX),
            ("explode", "", BOX),
        ]
        for action, arg, box in jobs:
            inst.add_job(action, arg, box)
        self.run_step(inst, "jobs")
        results = [r[0] for r in inst.sql("SELECT result FROM jobs ORDER BY id")]
        self.assertEqual(results, [
            "ok", "boîte non protégée", "ok", "ok", "ok", "ok", "ok", "ok",
            "sans Message-ID : à déplacer depuis la messagerie",
            "doveadm 2: mailbox not found",
            "message introuvable",
            "erreur : invalid literal for int() with base 10: 'abc'",
            "action inconnue",
        ])
        self.assertEqual(inst.sql("SELECT COUNT(*) FROM jobs WHERE status='done' AND done_at IS NOT NULL"),
                         [(len(jobs),)])
        status = dict(inst.sql("SELECT id, status FROM messages"))
        self.assertEqual([status[m] for m in (m1, m2, m3, m4, m5)],
                         ["released", "released", "released", "quarantined", "quarantined"])
        self.assertEqual(inst.sql("SELECT addr, kind, source FROM senders ORDER BY addr"),
                         [("carol@example.net", "allow", "manuel"), ("spam@example.net", "block", "manuel")])
        self.assertEqual(inst.sql("SELECT domain, kind, source FROM domains"), [("bad.example", "block", "manuel")])
        moves = [c for c in inst.doveadm_calls() if c[0] == "move"]
        self.assertEqual(moves[0], ["move", "-u", BOX, "INBOX", "mailbox", "Quarantaine",
                                    "header", "Message-ID", "<m1@example.net>"])
        self.assertEqual(len(moves), 4)
        log = inst.log_lines()
        self.assertIn(f"job #1 release {m1} ({BOX}) -> ok", log)
        self.assertIn(f"job #3 allow  <Carol@Example.NET>  ({BOX}) -> ok", log)
        self.assertTrue(any(line.startswith("job #12 release : ") for line in log))

    def test_custom_quarantine_folder(self):
        inst = self.instance(folders={"quarantine": "Retenus"})
        m = inst.add_message("bob@example.net", msgid="<m1@example.net>")
        inst.add_job("release", str(m))
        self.run_step(inst, "jobs")
        self.assertEqual(inst.doveadm_calls()[0][5], "Retenus")


class SolvedTest(Base):
    def test_solved_challenge_releases_unknown_messages(self):
        inst = self.instance()
        ok = inst.add_message("bob@example.net", msgid="<m1@example.net>")
        no_id = inst.add_message("bob@example.net", msgid="")
        spam = inst.add_message("bob@example.net", msgid="<m2@example.net>", reason="spam")
        other = inst.add_message("bob@example.net", mailbox=CONTACT, msgid="<m3@example.net>")
        inst.add_challenge("bob@example.net", mailbox=BOX, status="solved", token="a")
        inst.add_challenge("old@example.net", token="b", created_at=OLD)
        inst.add_challenge("old2@example.net", token="c", status="sent", created_at=OLD)
        inst.add_challenge("new@example.net", token="d")
        self.run_step(inst, "solved")
        self.assertEqual(inst.sql("SELECT mailbox, addr, kind, source FROM senders"),
                         [(BOX, "bob@example.net", "allow", "défi")])
        status = dict(inst.sql("SELECT id, status FROM messages"))
        self.assertEqual([status[m] for m in (ok, no_id, spam, other)],
                         ["released", "quarantined", "quarantined", "quarantined"])
        self.assertEqual(inst.sql("SELECT status FROM challenges ORDER BY id"),
                         [("done",), ("expired",), ("expired",), ("pending",)])
        self.assertIn("défi #1 réussi par bob@example.net : 1 message(s) délivré(s)", inst.log_lines())


SENT_JSON = ('[{"hdr.from": "Alice <alice@example.org>", "hdr.to": "Bob <Bob@Example.NET>, carol@example.net",'
             ' "hdr.cc": ""}, {"hdr.from": "alice@example.org", "hdr.to": "\\"Doe, J.\\" <j@example.net>"}]')


class LearnTest(Base):
    def test_first_run_imports_folders(self):
        inst = self.instance()
        inst.set_doveadm(
            list={BOX: "INBOX\nSent\nJunk\nTrash\nQuarantaine\n Archives \n\n"},
            fetch={
                f"{BOX}|Sent|all": SENT_JSON,
                f"{BOX}|INBOX|all": '[{"hdr.from": "dave@example.net", "hdr.to": "alice@example.org"}]',
                # une adresse mal formée fait ignorer tout le dossier (getaddresses strict)
                f"{BOX}|Archives|all": '[{"hdr.from": "eve@example.net"}, {"hdr.from": "x@example.net <y@example.net>"}]',
            },
        )
        self.run_step(inst, "learn", BOX, "--first")
        self.assertEqual(inst.sql("SELECT addr, kind, source FROM senders ORDER BY rowid"), [
            ("bob@example.net", "allow", "import"), ("carol@example.net", "allow", "import"),
            ("j@example.net", "allow", "import"), ("dave@example.net", "allow", "import")])
        fetched = [c[7] for c in inst.doveadm_calls() if "fetch" in c]
        self.assertEqual(fetched, ["Sent", "INBOX", "Archives"])
        self.assertEqual(inst.doveadm_calls()[0],
                         ["-f", "json", "fetch", "-u", BOX, "hdr.from hdr.to hdr.cc", "mailbox", "Sent", "all"])
        self.assertEqual(inst.setting(f"learned_at:{BOX}"), TODAY)
        self.assertIn(f"{BOX} : 4 correspondant(s) appris (import initial)", inst.log_lines())

    def test_incremental_run_reads_sent_since_last_pass(self):
        inst = self.instance()
        inst.sql("INSERT INTO settings(k, v) VALUES (?, '2026-01-02')", (f"learned_at:{BOX}",))
        inst.set_doveadm(fetch={f"{BOX}|Sent|savedsince": SENT_JSON})
        self.run_step(inst, "learn", BOX)
        self.assertEqual(inst.doveadm_calls(), [["-f", "json", "fetch", "-u", BOX, "hdr.from hdr.to hdr.cc",
                                                 "mailbox", "Sent", "savedsince", "2026-01-02"]])
        self.assertEqual(inst.sql("SELECT source FROM senders"), [("envoyés",)] * 3)
        self.assertIn(f"{BOX} : 3 correspondant(s) appris (Envoyés)", inst.log_lines())

    def test_failed_fetch_learns_nothing(self):
        inst = self.instance()
        inst.set_doveadm(fetch={f"{BOX}|Sent|all": "pas du json"})
        self.run_step(inst, "learn", BOX)
        self.assertEqual(inst.sql("SELECT COUNT(*) FROM senders"), [(0,)])
        self.assertEqual(inst.setting(f"learned_at:{BOX}"), TODAY)
        self.assertEqual(inst.log_lines()[1:], [])


class DigestTest(Base):
    def test_digest(self):
        inst = self.instance()
        inst.add_message("bob@example.net", sender_name="Bob <B>", subject="Devis")
        inst.add_message("carol@example.net", subject="", reason="spoof")
        inst.add_message("spam@example.net", reason="spam")
        inst.add_message("friend@example.net", status="delivered", reason="known")
        inst.add_message("old@example.net", ts=OLD)
        inst.add_message("other@example.net", mailbox=CONTACT)
        self.run_step(inst, "digest", BOX)
        [mail] = inst.mails()
        self.assertEqual(mail["argv"], ["-i", "-f", "no-reply@example.org", "--", BOX])
        msg = parse_mail(mail["raw"])
        self.assertEqual(msg["From"], "Belfroi Mail Protect <no-reply@example.org>")
        self.assertEqual(msg["Subject"], "Belfroi Mail Protect : 2 message(s) en quarantaine")
        self.assertIsNone(msg["In-Reply-To"])
        self.assertEqual(body(msg, "plain"), (
            "2 message(s) retenu(s) en quarantaine ces dernières 24 h sur 4 reçu(s).\n\n"
            "- carol@example.net — (sans objet)\n- bob@example.net — Devis\n\n"
            "1 spam(s) bloqué(s) en plus (visibles dans le tableau de bord).\n"
            "Les délivrer ou bloquer leur expéditeur : https://protect.example.org/app\n"))
        html = body(msg, "html")
        self.assertIn("<strong>Bob &lt;B&gt;</strong>", html)
        self.assertIn("usurpation</td>", html)
        self.assertIn(", plus 1 spam(s) bloqué(s).</p>", html)
        self.assertEqual(inst.setting(f"digest_at:{BOX}"), TODAY)
        self.assertIn(f"récapitulatif envoyé à {BOX} (2 messages)", inst.log_lines())
        self.run_step(inst, "digest", BOX)
        self.assertEqual(len(inst.mails()), 1)

    def test_no_digest_before_the_hour_or_without_messages(self):
        inst = self.instance(digest_hour=24)
        inst.add_message("bob@example.net")
        self.run_step(inst, "digest", BOX)
        self.assertIsNone(inst.setting(f"digest_at:{BOX}"))
        self.run_step(inst, "digest", CONTACT)
        inst.config["digest_hour"] = 0
        inst.write_config()
        self.run_step(inst, "digest", CONTACT)
        self.assertEqual(inst.mails(), [])
        self.assertEqual(inst.setting(f"digest_at:{CONTACT}"), TODAY)


class SiteTest(Base):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl absent")
        cls.certs = tempfile.mkdtemp(prefix="bmp-svc-certs-")
        d = cls.certs

        def openssl(*args):
            subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=d)

        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        openssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
                "-subj", "/CN=BMP Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", *ec, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=127.0.0.1")
        with open(os.path.join(d, "ext.cnf"), "w") as f:
            f.write("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                    "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                    "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "leaf.pem", "-days", "2", "-extfile", "ext.cnf")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.certs, ignore_errors=True)

    def serve(self, health_body):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                data = health_body if self.path == "/health" else b"not found"
                self.send_response(200 if self.path == "/health" else 404)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(self.certs, "leaf.pem"), os.path.join(self.certs, "leaf.key"))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def site_instance(self, port, https_ok="0"):
        inst = self.instance(public_host=f"127.0.0.1:{port}/", https_ok=https_ok)
        inst.extra_env["SSL_CERT_FILE"] = os.path.join(self.certs, "ca.pem")
        return inst

    def test_site_ok(self):
        inst = self.site_instance(self.serve(b"bmp-ok\n"))
        self.run_step(inst, "check-site")
        self.assertEqual(inst.setting("https_ok"), "1")
        self.assertTrue(inst.setting("https_checked_at").isdigit())
        self.assertIn("site joignable=1", inst.log_lines())

    def test_site_wrong_answer_or_unreachable(self):
        for port, health in ((self.serve(b"<html>maintenance</html>"), True), (1, False)):
            inst = self.site_instance(port, https_ok="1")
            self.run_step(inst, "check-site")
            self.assertEqual(inst.setting("https_ok"), "0", health)
            self.assertIn("site joignable=0", inst.log_lines())

    def test_untrusted_certificate(self):
        port = self.serve(b"bmp-ok")
        inst = self.instance(public_host=f"127.0.0.1:{port}")
        inst.extra_env["SSL_CERT_FILE"] = os.path.join(self.certs, "leaf.key")
        self.run_step(inst, "check-site")
        self.assertEqual(inst.setting("https_ok"), "0")


class LoopTest(Base):
    def test_once(self):
        inst = self.instance(public_host="127.0.0.1:1")
        inst.add_job("block", "spam@example.net")
        inst.add_challenge("bob@example.net")
        inst.set_doveadm(list={BOX: "INBOX\n", CONTACT: "INBOX\n"})
        p = inst.once()
        self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
        self.assertEqual(inst.setting("https_ok"), "0")
        self.assertEqual(inst.sql("SELECT status FROM challenges"), [("pending",)])
        self.assertEqual(inst.sql("SELECT result FROM jobs"), [("ok",)])
        self.assertEqual(inst.setting(f"learned_at:{CONTACT}"), TODAY)
        self.assertEqual(inst.log_lines(), [
            "configuration chargée : 2 boîte(s) protégée(s)",
            "site joignable=0",
            f"job #1 block spam@example.net ({BOX}) -> ok",
        ])

    def test_invalid_config_at_start(self):
        inst = self.instance()
        inst.write_config('{"public_host": "protect.example.org"}')
        p = inst.once()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("public_host et from_address sont obligatoires", p.stderr.decode())

    def test_daemon_reloads_config(self):
        inst = self.instance(public_host="127.0.0.1:1")
        inst.add_job("allow", "bob@example.net")
        proc = inst.start_daemon()
        self.addCleanup(proc.wait, 10)
        self.addCleanup(proc.terminate)
        self.assertTrue(inst.wait_log("job #1 allow"), inst.log_lines())
        inst.write_config("{ pas du json")
        self.assertTrue(inst.wait_log("configuration illisible, l'ancienne est gardée : "), inst.log_lines())
        inst.config["protected_mailboxes"] = [BOX]
        inst.write_config()
        self.assertTrue(inst.wait_log("configuration chargée : 1 boîte(s) protégée(s)"), inst.log_lines())
        inst.add_job("allow", "carol@example.net", mailbox=CONTACT)
        self.assertTrue(inst.wait_log("-> boîte non protégée"), inst.log_lines())
        log = inst.log_lines()
        self.assertEqual(log[:2], ["configuration chargée : 2 boîte(s) protégée(s)", "démarrage"])
        self.assertEqual(sum("illisible" in line for line in log), 1)
        self.assertIsNone(proc.poll())


@unittest.skipUnless(os.path.exists(RUST_BIN), "binaire Rust non compilé")
class ParityTest(unittest.TestCase):
    """Mêmes scénarios sur les deux implémentations : base, mails, appels doveadm et journal identiques."""
    maxDiff = None

    def snapshot(self, impl, scenario):
        inst = ServiceInstance(impl=impl)
        self.addCleanup(inst.cleanup)
        codes = [inst.step(*args).returncode == 0 for args in scenario(inst)]
        return {
            "succeeded": codes,
            "db": dump_db(inst.db_path),
            "mails": [(m["argv"], normalize_mail(m["raw"])) for m in inst.mails()],
            "doveadm": inst.doveadm_calls(),
            "log": inst.log_lines(),
        }

    def compare(self, scenario):
        py, rs = self.snapshot("python", scenario), self.snapshot("rust", scenario)
        for key in py:
            self.assertEqual(py[key], rs[key], key)

    def test_challenges(self):
        def scenario(inst):
            inst.config["landing_page"] = True
            inst.write_config()
            inst.add_challenge("bob@example.net", token="t1", sender_name='Jean "J" Dupont',
                               subject="Re: " + "très long objet " * 12, msgid="<m1@example.net>")
            inst.add_challenge("carol@example.net", token="t2", subject="   ", msgid="<x>")
            inst.add_challenge("dave@example.net", token="t3", mailbox="")
            inst.add_challenge("erin@example.net", token="t4", msgid="<a@b>")
            inst.add_challenge("frank@example.net", token="t5", sender_name="Ünïcødé ☃",
                               subject="\tligne avec espace final \x0b ")
            return [("challenges",)]
        self.compare(scenario)

    def test_jobs_and_solved(self):
        def scenario(inst):
            inst.set_doveadm(move={"<m2@example.net>": [1, "Error: déplacement\n"]})
            m1 = inst.add_message("bob@example.net", msgid=" <m1@example.net> ")
            inst.add_message("bob@example.net", msgid="<m2@example.net>")
            inst.add_message("carol@example.net", msgid="<m3@example.net>", mailbox=CONTACT)
            inst.add_job("release", f" {m1} ")
            inst.add_job("allow", "Bob@example.net")
            inst.add_job("release", "1_0")
            inst.add_job("block_domain", "<@Example.ORG>")
            inst.add_job("forget_domain", "example.org")
            inst.add_job(None, None)
            inst.add_job("allow", "x@example.net", mailbox=None)
            inst.add_challenge("carol@example.net", mailbox=CONTACT, status="solved")
            inst.add_challenge("carol@example.net", mailbox=CONTACT, token="u", status="solved")
            inst.add_challenge("zed@example.net", token="v", created_at=OLD)
            return [("jobs",), ("solved",)]
        self.compare(scenario)

    def test_learn_and_digest(self):
        def scenario(inst):
            inst.set_doveadm(
                list={BOX: "INBOX\r\nSent\r\nArchives\rJunk\n"},
                fetch={
                    f"{BOX}|Sent|all": SENT_JSON,
                    f"{BOX}|INBOX|all": '[{"hdr.from": "=?utf-8?q?Z=C3=A9?= <z@example.net>",'
                                        ' "hdr.to": "Groupe: a@example.net, b@example.net;"}]',
                    f"{BOX}|Archives|all": '[{"hdr.from": "x (commentaire) @example.net"}, {}]',
                    f"{CONTACT}|Sent|all": '{"pas": "une liste"}',
                })
            inst.add_message("bob@example.net", sender_name="", subject="x" * 120)
            inst.add_message("carol@example.net", reason="blocked", subject="Objet <b>")
            inst.add_message("spam@example.net", reason="spam")
            return [("learn", BOX, "--first"), ("learn", CONTACT), ("digest", BOX), ("digest", CONTACT)]
        self.compare(scenario)


if __name__ == "__main__":
    unittest.main()
