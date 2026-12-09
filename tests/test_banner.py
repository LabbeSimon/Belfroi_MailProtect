"""Bandeau « raison d'entrée » ajouté par delivery/bmp-banner."""
import unittest
from email import policy
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.parser import BytesParser

from helpers import Instance


def parse(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


def body_of(msg, ctype):
    for part in msg.walk():
        if part.get_content_type() == ctype:
            return part.get_content()
    return None


class BannerTests(unittest.TestCase):
    def setUp(self):
        self.i = Instance()

    def tearDown(self):
        self.i.cleanup()

    def test_html_et_texte(self):
        alt = MIMEMultipart("alternative")
        alt["From"] = "carol@example.net"
        alt["Subject"] = "Bonjour"
        alt.attach(MIMEText("Bonjour Alice.", "plain", "utf-8"))
        alt.attach(MIMEText("<html><body><p>Bonjour Alice.</p></body></html>", "html", "utf-8"))
        out = parse(self.i.banner(alt.as_bytes(), "sender|pass|3|example.net"))
        self.assertEqual(out["X-Belfroi-Protect"], "sender; auth=pass")
        html = body_of(out, "text/html")
        self.assertIn("Belfroi Mail Protect", html)
        self.assertIn("Correspondant connu", html)
        self.assertLess(html.index("<body>"), html.index("Belfroi Mail Protect"))
        self.assertLess(html.index("Belfroi Mail Protect"), html.index("<p>Bonjour Alice.</p>"))
        text = body_of(out, "text/plain")
        self.assertTrue(text.startswith("[Belfroi Mail Protect] Correspondant connu"))
        self.assertIn("Bonjour Alice.", text)

    def test_texte_seul_converti_en_html(self):
        m = MIMEText("Voici le lien : https://example.net/doc?a=1\nCordialement.", "plain", "utf-8")
        m["From"] = "no-reply@shop.example.net"
        m["Subject"] = "Votre commande"
        out = parse(self.i.banner(m.as_bytes(), "transactional|pass|0|shop.example.net"))
        self.assertEqual(out.get_content_type(), "multipart/alternative")
        self.assertEqual(out["Subject"], "Votre commande")
        text = body_of(out, "text/plain")
        html = body_of(out, "text/html")
        self.assertIn("Premier message reçu de sa part", text)
        self.assertIn("Cordialement.", text)
        self.assertIn('<a href="https://example.net/doc?a=1">', html.replace("&amp;", "&"))
        self.assertIn("Vérifiez avant de cliquer", html)

    def test_texte_seul_avec_piece_jointe(self):
        mixed = MIMEMultipart("mixed")
        mixed["From"] = "bob@example.org"
        mixed.attach(MIMEText("Ci-joint.", "plain", "utf-8"))
        pj = MIMEText("a;b\n1;2\n", "plain", "utf-8")
        pj.add_header("Content-Disposition", "attachment", filename="data.csv")
        mixed.attach(pj)
        out = parse(self.i.banner(mixed.as_bytes(), "internal|pass|0|example.org"))
        kinds = [p.get_content_type() for p in out.walk()]
        self.assertEqual(kinds, ["multipart/mixed", "multipart/alternative", "text/plain", "text/html", "text/plain"])
        att = [p for p in out.walk() if p.get_filename() == "data.csv"][0]
        self.assertEqual(att.get_content(), "a;b\n1;2\n")
        self.assertIn("Message interne", body_of(out, "text/html"))

    def test_mail_signe_intact(self):
        raw = (b"From: carol@example.net\r\nSubject: Signe\r\nMIME-Version: 1.0\r\n"
               b'Content-Type: multipart/signed; protocol="application/pgp-signature"; micalg=pgp-sha256; boundary="b1"\r\n\r\n'
               b"--b1\r\nContent-Type: text/plain\r\n\r\nTexte signe.\r\n--b1\r\n"
               b"Content-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nxx\r\n"
               b"-----END PGP SIGNATURE-----\r\n--b1--\r\n")
        self.assertEqual(self.i.banner(raw, "sender|pass|2|example.net"), raw)

    def test_deja_traite_ou_raison_inconnue_intact(self):
        m = MIMEText("Bonjour", "plain", "utf-8")
        m["X-Belfroi-Protect"] = "sender; auth=pass"
        raw = m.as_bytes()
        self.assertEqual(self.i.banner(raw, "sender|pass|2|example.net"), raw)
        raw2 = MIMEText("Bonjour", "plain", "utf-8").as_bytes()
        self.assertEqual(self.i.banner(raw2, "bounce|none|0|example.net"), raw2)
        self.assertEqual(self.i.banner(raw2, ""), raw2)

    def test_non_authentifie_avertit(self):
        m = MIMEText("<html><body>Salut</body></html>", "html", "utf-8")
        out = parse(self.i.banner(m.as_bytes(), "domain|none|0|example.net"))
        html = out.get_content()
        self.assertIn("Domaine de confiance (example.net).", html)
        self.assertIn("non authentifié", html)
        self.assertIn("#b86e00", html)  # orange

    def test_anglais(self):
        self.i.config["banner_language"] = "en"
        self.i.write_config()
        m = MIMEText("<html><body>Hi</body></html>", "html", "utf-8")
        html = parse(self.i.banner(m.as_bytes(), "ecosystem|pass|0|example.org")).get_content()
        self.assertIn("Example ecosystem (example.org). Sender authenticated.", html)


if __name__ == "__main__":
    unittest.main()
