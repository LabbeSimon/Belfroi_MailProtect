"""Aperçu des messages retenus (service/bmp-preview) : nettoyage HTML, liens, pièces jointes, Maildir, service."""
import importlib.machinery
import importlib.util
import json
import os
import re
import sqlite3
import unittest

from helpers import BOX, ROOT, Instance
import mails

CANARY = "http://canary.invalid"


def load_preview():
    path = os.path.join(ROOT, "service", "bmp-preview")
    loader = importlib.machinery.SourceFileLoader("bmp_preview", path)
    spec = importlib.util.spec_from_loader("bmp_preview", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


P = load_preview()


class SanitizerTests(unittest.TestCase):
    def setUp(self):
        self.d = P.build_preview(mails.html_piege(CANARY))
        self.html = self.d["html"]

    def test_rien_d_actif_ni_de_distant(self):
        low = self.html.lower()
        for bad in ("<script", "<iframe", "<form", "<input", "<object", "<embed", "<svg", "<link", "<meta", "<base",
                    "<video", "<style", "javascript:", "onerror", "onload", "expression(", "position:", "href=",
                    "src=\"http", "background=", "url("):
            self.assertNotIn(bad, low, bad)
        self.assertNotIn("canary", low)

    def test_seules_les_balises_de_la_liste_sortent(self):
        tags = set(re.findall(r"<([a-z0-9]+)", self.html))
        self.assertTrue(tags <= P.ALLOWED_TAGS, tags - P.ALLOWED_TAGS)

    def test_ressources_bloquees_comptees(self):
        b = self.d["blocked"]
        self.assertGreaterEqual(b["remote_images"], 2)
        self.assertEqual(b["trackers"], 1)
        self.assertGreaterEqual(b["scripts"], 2)
        self.assertEqual(b["forms"], 1)
        self.assertGreaterEqual(b["remote_css"], 1)

    def test_texte_d_abord(self):
        self.assertEqual(self.d["text_source"], "plain")
        self.assertIn("Votre compte PayPal est suspendu", self.d["text"])
        self.assertTrue(self.d["snippet"].startswith("Bonjour, Votre compte PayPal"))

    def test_attributs_et_texte_echappes(self):
        d = P.sanitize_html('<p title="x&quot; onmouseover=&quot;alert(1)">a &lt;script&gt; b</p><img src=x onerror=alert(1)>')
        self.assertEqual(d["html"], '<p title="x&quot; onmouseover=&quot;alert(1)">a &lt;script&gt; b</p>')

    def test_balise_non_fermee_jette_la_suite_plutot_que_de_la_laisser_passer(self):
        d = P.sanitize_html("<p>avant</p><script>alert(1)<p>après")
        self.assertNotIn("alert", d["html"])

    def test_images_integrees_seulement(self):
        d = P.build_preview(mails.image_integree(CANARY))
        self.assertIn('src="data:image/png;base64,', d["html"])
        self.assertEqual(d["attachments"], [])  # l'image cid: utilisée n'est pas listée en pièce jointe
        d = P.sanitize_html('<img src="data:image/svg+xml;base64,PHN2Zz4=">')
        self.assertNotIn("<img", d["html"])


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.links = {ln["n"]: ln for ln in P.build_preview(mails.html_piege(CANARY))["links"]}

    def test_texte_trompeur(self):
        ln = self.links[1]
        self.assertTrue(ln["mismatch"])
        self.assertEqual(ln["domain"], "example.net")
        self.assertEqual(ln["host_prefix"], "paypal.com.secure-login.")

    def test_lien_javascript_neutralise(self):
        self.assertEqual(self.links[2]["kind"], "blocked")

    def test_punycode_ip_arobase_raccourci(self):
        self.assertEqual(self.links[3]["domain"], "xn--pypal-4ve.com")
        self.assertTrue(self.links[3]["host_unicode"])
        self.assertTrue(any("adresse IP" in w for w in self.links[4]["warnings"]))
        self.assertEqual(self.links[5]["host"], "evil.example.org")
        self.assertTrue(any("raccourci" in w for w in self.links[6]["warnings"]))

    def test_iframe_sans_cible(self):
        html = P.build_preview(mails.html_piege(CANARY))["html"]
        self.assertIn('class="bmpl"', html)
        self.assertNotIn("href", html)

    def test_domaine_reel(self):
        self.assertEqual(P.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(P.registrable("victime.sharepoint.com"), "victime.sharepoint.com")
        self.assertEqual(P.registrable("www.example.org"), "example.org")


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        self.att = {a["name"]: a for a in P.build_preview(mails.pieces_jointes(CANARY))["attachments"]}

    def alerts(self, name):
        return " ".join(x["text"] for x in self.att[name]["alerts"])

    def test_niveaux(self):
        for name in ("Facture-2026-118.pdf.exe", "releve.pdf", "documents.zip", "bon-de-commande.docm",
                     "connexion-securisee.html", "devis.pdf", "photos.zip"):
            self.assertEqual(self.att[name]["level"], "danger", name)
        self.assertEqual(self.att["signature.png"]["level"], "ok")

    def test_motifs(self):
        self.assertIn("double extension", self.alerts("Facture-2026-118.pdf.exe"))
        self.assertIn("exécutable Windows", self.alerts("releve.pdf"))
        self.assertIn("chiffrée", self.alerts("documents.zip"))
        self.assertIn("macros", self.alerts("bon-de-commande.docm"))
        self.assertIn("JavaScript", self.alerts("devis.pdf"))
        self.assertIn("lisez-moi.js", self.alerts("photos.zip"))

    def test_inversion_d_ecriture(self):
        self.assertIn("Facturefdp.exe", self.att)
        self.assertIn("inversion", self.alerts("Facturefdp.exe"))


class EncodingTests(unittest.TestCase):
    def test_quoted_printable_latin1_et_base64(self):
        d = P.build_preview(mails.encodages(CANARY))
        self.assertEqual(d["headers"]["subject"], "Ordre du jour de l'assemblée générale")
        self.assertEqual(d["headers"]["from_name"], "Françoise Lévesque")
        self.assertIn("trésorerie, goûter. Ça commence", d["text"])
        self.assertIn("<b>ordre du jour</b>", d["html"])
        self.assertEqual(d["blocked"]["remote_images"], 1)

    def test_texte_seul(self):
        d = P.build_preview(mails.texte_seul())
        self.assertIsNone(d["html"])
        self.assertIn("À bientôt", d["text"])
        self.assertNotIn("Ancien message cité", d["snippet"])
        self.assertEqual([ln["url"] for ln in d["links"]],
                         ["https://framadate.example.org/abc123", "http://www.exemple-asso.example.org/agenda"])


class ServiceTests(unittest.TestCase):
    """Le service retrouve le fichier, remplit l'aperçu et ne touche jamais au Maildir."""

    def setUp(self):
        self.i = Instance()
        self.maildir = os.path.join(self.i.dir, "vmail")
        self.i.config["maildir"] = self.maildir + "/%d/%n"
        self.i.write_config()
        q = os.path.join(self.maildir, "example.org", "alice", ".Quarantaine")
        for sub in ("cur", "new", "tmp"):
            os.makedirs(os.path.join(q, sub))
        self.files = []
        for n, (name, raw) in enumerate(mails.all_mails(CANARY, BOX).items()):
            path = os.path.join(q, "cur", f"17950000{n}.M1P1.test,S={len(raw)}:2,")
            with open(path, "wb") as f:
                f.write(raw)
            self.files.append(path)
            mid = re.search(rb"Message-ID: (<[^>]+>)", raw, re.I).group(1).decode()
            self.i.sql("INSERT INTO messages(mailbox, sender, subject, msgid, reason, auth, status) "
                       "VALUES (?, 'x@example.net', ?, ?, 'unknown', 'none', 'quarantined')", (BOX, name, mid))
        os.environ["BMP_CONFIG"] = self.i.config_path
        P.CONFIG = self.i.config_path
        P.load_config()

    def tearDown(self):
        os.environ.pop("BMP_CONFIG", None)
        self.i.cleanup()

    def test_extraits_puis_apercu_complet_sans_toucher_au_maildir(self):
        before = {p: (os.stat(p).st_mtime_ns, os.stat(p).st_size) for p in self.files}
        P.serve(once=True)
        rows = self.i.sql("SELECT msg_id, state, snippet, data FROM previews ORDER BY msg_id")
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(r[1] == "snippet" and r[2] and r[3] is None for r in rows))
        self.i.sql("UPDATE previews SET state='pending', requested_at=datetime('now') WHERE msg_id=1")
        P.serve(once=True)
        state, data = self.i.sql("SELECT state, data FROM previews WHERE msg_id=1")[0]
        self.assertEqual(state, "ready")
        self.assertEqual(json.loads(data)["headers"]["from_addr"], "securite@paypa1-support.example.net")
        after = {p: (os.stat(p).st_mtime_ns, os.stat(p).st_size) for p in self.files}
        self.assertEqual(before, after)
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.files[0]))), sorted(os.path.basename(p) for p in self.files))

    def test_boite_non_protegee_ou_message_libere(self):
        self.i.sql("UPDATE messages SET status='released' WHERE id=2")
        self.i.sql("INSERT INTO previews(msg_id, mailbox, state) VALUES (2, ?, 'pending')", (BOX,))
        self.i.sql("UPDATE messages SET mailbox='intrus@example.net' WHERE id=3")
        P.serve(once=True)
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM previews WHERE msg_id IN (2, 3) AND data IS NOT NULL")[0][0], 0)

    def test_chemin_de_boite_hostile(self):
        self.assertEqual(P.quarantine_dirs("../../etc@example.org"), [])
        self.assertEqual(P.quarantine_dirs("a/b@example.org"), [])


if __name__ == "__main__":
    unittest.main()
