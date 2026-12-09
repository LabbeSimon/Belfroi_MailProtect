"""Décisions de delivery/bmp-check sur des messages fictifs (base SQLite et configuration temporaires)."""
import json
import os
import unittest

from helpers import BOX, Instance, message, spamd

LMTP = "Received: from mail.example.org by mail.example.org with LMTP id abc; Wed, 02 Dec 2026 10:00:01 +0100"
MX = ("Received: from mx.example.net (mx.example.net [192.0.2.10]) by mail.example.org (Postfix) "
      "with ESMTPS id 4F2A1; Wed, 02 Dec 2026 10:00:00 +0100")
AUTH_OK = spamd("DMARC_POLICY_ALLOW", "R_DKIM_ALLOW", "R_SPF_ALLOW")


def verdict(out):
    return out.split("|")


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.i = Instance()

    def tearDown(self):
        self.i.cleanup()

    def last_message(self):
        return self.i.sql("SELECT sender, verdict, reason, auth, status, challenge_id FROM messages ORDER BY id DESC LIMIT 1")[0]

    def test_inconnu_authentifie_quarantaine_et_defi(self):
        out = self.i.check(message("bob@example.net", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(out, "quarantine|unknown|pass|0|example.net")
        sender, v, reason, auth, status, ch = self.last_message()
        self.assertEqual((v, reason, auth, status), ("quarantine", "unknown", "pass", "quarantined"))
        self.assertIsNotNone(ch)
        # Un seul défi par expéditeur sur la fenêtre : le deuxième message réutilise le premier.
        self.i.check(message("bob@example.net", subject="Relance", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM challenges")[0][0], 1)
        self.assertEqual(self.last_message()[5], ch)

    def test_inconnu_non_authentifie_sans_defi(self):
        out = self.i.check(message("bob@example.net", received=[LMTP, MX], extra=[spamd("R_SPF_NA")]))
        self.assertEqual(verdict(out)[:3], ["quarantine", "unknown", "none"])
        self.assertIsNone(self.last_message()[5])
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM challenges")[0][0], 0)

    def test_correspondant_connu(self):
        self.i.sql("INSERT INTO senders(mailbox, addr, kind, source) VALUES (?, 'carol@example.net', 'allow', 'envoyés')", (BOX,))
        out = self.i.check(message("carol@example.net", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(out, "allow|sender|pass|0|example.net")
        self.assertEqual(self.last_message()[4], "delivered")
        # Le compteur « déjà reçus » suit les messages délivrés
        out = self.i.check(message("carol@example.net", subject="Suite", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[3], "1")

    def test_domaine_autorise_par_la_boite(self):
        self.i.sql("INSERT INTO domains(mailbox, domain, kind, source) VALUES (?, 'example.net', 'allow', 'manuel')", (BOX,))
        out = self.i.check(message("dave@sub.example.net", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[:2], ["allow", "domain"])

    def test_domaine_de_confiance_et_usurpation(self):
        out = self.i.check(message("bob@example.org", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[:2], ["allow", "ecosystem"])
        out = self.i.check(message("boss@example.org", received=[LMTP, MX], extra=[spamd("DMARC_POLICY_REJECT")]))
        self.assertEqual(verdict(out)[:3], ["quarantine", "spoof", "fail"])

    def test_spam_quarantaine_motif_spam(self):
        out = self.i.check(message("promo@example.net", received=[LMTP, MX],
                                   extra=[spamd("DMARC_POLICY_ALLOW", score=9.5), "X-Spam: Yes"]))
        self.assertEqual(verdict(out)[:2], ["quarantine", "spam"])
        self.assertEqual(self.last_message()[2], "spam")
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM challenges")[0][0], 0)

    def test_spam_d_un_correspondant_authentifie_passe(self):
        self.i.sql("INSERT INTO senders(mailbox, addr, kind, source) VALUES (?, 'carol@example.net', 'allow', 'envoyés')", (BOX,))
        out = self.i.check(message("carol@example.net", received=[LMTP, MX], extra=[AUTH_OK, "X-Spam: Yes"]))
        self.assertEqual(verdict(out)[:2], ["allow", "sender"])

    def test_automate_transactionnel_passe(self):
        out = self.i.check(message("no-reply@shop.example.net", subject="Votre commande 12345 est confirmée",
                                   received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(out, "allow|transactional|pass|0|shop.example.net")
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM challenges")[0][0], 0)

    def test_newsletter_inconnue_retenue_sans_defi(self):
        out = self.i.check(message("hello@news.example.net", subject="Nos nouveautés de l'hiver",
                                   received=[LMTP, MX],
                                   extra=[AUTH_OK, "List-Unsubscribe: <mailto:unsub@news.example.net>"]))
        # La raison transmise au bandeau vaut « transactional » pour tout automate (comportement
        # d'origine, sans effet ici puisque le message est retenu) ; la base garde « automated ».
        self.assertEqual(verdict(out)[0], "quarantine")
        self.assertEqual(self.last_message()[2], "automated")
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM challenges")[0][0], 0)

    def test_regex_transactionnelle_configurable(self):
        self.i.config["transactional_regex"] = r"hiver"
        self.i.write_config()
        out = self.i.check(message("hello@news.example.net", subject="Nos nouveautés de l'hiver",
                                   received=[LMTP, MX], extra=["List-Id: <news.example.net>"]))
        self.assertEqual(verdict(out)[:2], ["allow", "transactional"])

    def test_envoi_interne_esmtpsa(self):
        sub = ("Received: from [198.51.100.7] (unknown [198.51.100.7]) by mail.example.org (Postfix) "
               "with ESMTPSA id 9C1D2 for <alice@example.org>; Wed, 02 Dec 2026 10:00:00 +0100")
        # Pas de symbole d'authentification : c'est l'envoi interne qui la fournit
        out = self.i.check(message("bob@example.org", received=[LMTP, sub]))
        self.assertEqual(out, "allow|internal|pass|0|example.org")

    def test_envoi_interne_localhost_et_sendmail(self):
        loc = ("Received: from localhost (localhost [127.0.0.1])\r\n\tby mail.example.org (Postfix) with ESMTP id 1A; "
               "Wed, 02 Dec 2026 10:00:00 +0100")
        self.assertEqual(verdict(self.i.check(message("bob@example.org", received=[LMTP, loc])))[:3],
                         ["allow", "internal", "pass"])
        uid = "Received: by mail.example.org (Postfix, from userid 33) id 2B; Wed, 02 Dec 2026 10:00:00 +0100"
        self.assertEqual(verdict(self.i.check(message("bob@example.org", received=[LMTP, uid])))[:3],
                         ["allow", "internal", "pass"])

    def test_received_falsifie_plus_bas_ignore(self):
        forged = ("Received: from x by mail.example.org (Postfix) with ESMTPSA id FAKE; "
                  "Wed, 02 Dec 2026 09:00:00 +0100")
        out = self.i.check(message("boss@example.org", received=[LMTP, MX, forged],
                                   extra=[spamd("DMARC_POLICY_REJECT")]))
        self.assertEqual(verdict(out)[:3], ["quarantine", "spoof", "fail"])

    def test_sa_propre_adresse(self):
        out = self.i.check(message(BOX, received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[:2], ["allow", "self"])

    def test_bloque(self):
        self.i.sql("INSERT INTO senders(mailbox, addr, kind, source) VALUES (?, 'pest@example.net', 'block', 'manuel')", (BOX,))
        out = self.i.check(message("pest@example.net", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[:2], ["quarantine", "blocked"])

    def test_retour_de_message(self):
        out = self.i.check(message("mailer-daemon@example.net", received=[LMTP, MX]), env_from="")
        self.assertEqual(verdict(out)[:2], ["allow", "bounce"])

    def test_boite_non_protegee(self):
        out = self.i.check(message("bob@example.net", received=[LMTP, MX]), mailbox="other@example.org")
        self.assertEqual(out, "allow")
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM messages")[0][0], 0)

    def test_mode_observation(self):
        self.i.sql("UPDATE settings SET v='observe' WHERE k='mode'")
        out = self.i.check(message("bob@example.net", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[:2], ["allow", "unknown"])
        self.assertEqual(self.last_message()[4], "observed")
        self.assertEqual(self.i.sql("SELECT COUNT(*) FROM challenges")[0][0], 0)

    def test_site_injoignable_equivaut_a_observation(self):
        self.i.sql("UPDATE settings SET v='0' WHERE k='https_ok'")
        out = self.i.check(message("bob@example.net", received=[LMTP, MX], extra=[AUTH_OK]))
        self.assertEqual(verdict(out)[0], "allow")

    def test_regle_d_or_configuration_illisible(self):
        with open(self.i.config_path, "w") as f:
            f.write("{ pas du json")
        self.assertEqual(self.i.check(message("bob@example.net", received=[LMTP, MX])), "allow")

    def test_regle_d_or_base_absente(self):
        self.i.config["database"] = os.path.join(self.i.dir, "absent", "bmp.db")
        self.i.write_config()
        self.assertEqual(self.i.check(message("bob@example.net", received=[LMTP, MX])), "allow")


if __name__ == "__main__":
    unittest.main()
