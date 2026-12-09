"""Mails piégés fictifs pour tester l'aperçu (aucune donnée réelle).

Chaque message vise un piège précis : script, image distante et pixel espion, lien au texte trompeur,
pièces jointes dangereuses, encodages (quoted-printable, base64, latin-1), accents, texte seul.
`canary` = adresse d'un serveur témoin : aucune requête ne doit jamais l'atteindre.
"""
import base64
import hashlib
import io
import zipfile
from email.message import EmailMessage
from email.utils import formatdate

PNG_1PX = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")


def _base(sender, subject, to="alice@example.org", msgid=None):
    m = EmailMessage()
    m["From"] = sender
    m["To"] = to
    m["Subject"] = subject
    m["Date"] = formatdate(1795000000, localtime=False)
    m["Message-ID"] = msgid or f"<{hashlib.sha1((sender + subject).encode()).hexdigest()[:16]}.apercu@test.example>"
    m["Return-Path"] = "<bounce-4471@mailer.example.net>"
    return m


def html_piege(canary, to="alice@example.org"):
    m = _base('"Service Client PayPal" <securite@paypa1-support.example.net>',
              "Votre compte est suspendu — action requise", to)
    m["Reply-To"] = "recuperation@freemail.example.com"
    m["X-Spamd-Result"] = ("default: True [9.80 / 15.00]; MARQUE_USURPEE(9.00)[]; R_SPF_SOFTFAIL(0.60)[~all]; "
                           "R_DKIM_NA(0.00)[]; DMARC_POLICY_SOFTFAIL(0.10)[example.net : SPF not aligned]; "
                           "PHISHING(2.50)[paypal.com->secure-login.example.net]")
    m.set_content("Bonjour,\nVotre compte PayPal est suspendu. Connectez-vous : https://www.paypal.com/connexion\n")
    m.add_alternative(f"""<!doctype html><html><head><title>PayPal</title>
<meta http-equiv="refresh" content="0;url={canary}/meta-refresh">
<base href="{canary}/base/">
<link rel="stylesheet" href="{canary}/style.css">
<style>@import url({canary}/import.css); body {{ background: url({canary}/bg-style.png) }}</style>
<script>fetch("{canary}/script-fetch"); document.title = "PWNED";</script>
</head>
<body onload="fetch('{canary}/onload')" background="{canary}/body-bg.png">
<p style="color:#003087;font-size:18px;background-image:url({canary}/inline-bg.png)">Cher client, votre compte
est <b>suspendu</b>.</p>
<p><img src="{canary}/logo.png" alt="Logo PayPal" width="120"></p>
<img src="{canary}/pixel.gif" width="1" height="1">
<img src="x" onerror="fetch('{canary}/onerror')">
<p>Rétablissez l'accès : <a href="https://paypal.com.secure-login.example.net/connexion?id=42">https://www.paypal.com/connexion</a></p>
<p><a href="javascript:fetch('{canary}/javascript-href')">Cliquez ici</a></p>
<p><a href="https://xn--pypal-4ve.com/">paypal.com</a> · <a href="http://203.0.113.7/login">Espace client</a>
· <a href="https://www.paypal.com@evil.example.org/">Se connecter</a> · <a href="https://bit.ly/3abc">Suivi</a></p>
<form action="{canary}/form" method="post"><input name="password" type="password"><button>Valider</button></form>
<iframe src="{canary}/iframe"></iframe>
<object data="{canary}/object.swf"></object><embed src="{canary}/embed.swf">
<svg><script>fetch('{canary}/svg')</script><image href="{canary}/svg-image.png"/></svg>
<video poster="{canary}/poster.jpg"><source src="{canary}/v.mp4"></video>
<table background="{canary}/table-bg.png"><tr><td style="position:fixed;top:0;left:0;width:100%">overlay</td></tr></table>
<div style="width:expression(alert(1));color:red">expression</div>
</body></html>""", subtype="html")
    return m.as_bytes()


def pieces_jointes(canary, to="alice@example.org"):
    m = _base("Comptabilité Fournisseur <compta@fournisseur.example.net>", "Facture n° 2026-118 à régler", to)
    m.set_content("Bonjour,\n\nVeuillez trouver ci-joint la facture et le bon de commande.\n\nCordialement,\nLa compta\n")
    m.add_attachment(b"MZ\x90\x00" + b"\x00" * 200, maintype="application", subtype="octet-stream",
                     filename="Facture-2026-118.pdf.exe")
    m.add_attachment(b"MZ\x90\x00" + b"\x00" * 64, maintype="application", subtype="pdf",
                     filename="releve.pdf")
    m.add_attachment(b"MZ\x90\x00" + b"\x00" * 64, maintype="application", subtype="octet-stream",
                     filename="Facture\u202efdp.exe")
    m.add_attachment(_zip_chiffre(), maintype="application", subtype="zip", filename="documents.zip")
    m.add_attachment(_zip({"word/document.xml": b"<w/>", "word/vbaProject.bin": b"\x00"}),
                     maintype="application", subtype="vnd.ms-word.document.macroEnabled.12",
                     filename="bon-de-commande.docm")
    m.add_attachment(f"<html><form action='{canary}/phish'><input type=password></form></html>".encode(),
                     maintype="text", subtype="html", filename="connexion-securisee.html")
    m.add_attachment(b"%PDF-1.4\n1 0 obj << /OpenAction 2 0 R >> 2 0 obj << /S /JavaScript /JS (app.alert(1)) >>",
                     maintype="application", subtype="pdf", filename="devis.pdf")
    m.add_attachment(_zip({"photos/IMG_001.jpg": b"\xff\xd8\xff", "lisez-moi.js": b"WScript"}),
                     maintype="application", subtype="zip", filename="photos.zip")
    m.add_attachment(PNG_1PX, maintype="image", subtype="png", filename="signature.png")
    return m.as_bytes()


def texte_seul(to="alice@example.org"):
    m = _base("Élodie Bérénger <elodie@exemple-asso.example.org>", "Réunion de l'été : où et quand ?", to)
    m.set_content("Bonjour à tous,\n\nLa réunion aura lieu à la salle « Les Peupliers », à 18 h 30.\n"
                  "Pensez à confirmer votre présence ici : https://framadate.example.org/abc123\n"
                  "ou sur www.exemple-asso.example.org/agenda.\n\n> Ancien message cité\n\nÀ bientôt,\nÉlodie\n",
                  charset="utf-8", cte="8bit")
    return m.as_bytes()


def encodages(canary, to="alice@example.org"):
    """text/plain en ISO-8859-1 quoted-printable + HTML UTF-8 en base64, objet encodé RFC 2047."""
    text = "Chère adhérente, voici l'ordre du jour : élection, trésorerie, goûter. Ça commence à 14 h.\n"
    html_part = ("<p>Chère adhérente, voici l'<b>ordre du jour</b> : élection, trésorerie, goûter.</p>"
                 f"<p><img src='{canary}/encodage.png' alt='bannière'></p><p>Ça commence à 14 h.</p>")
    raw = (
        "From: =?utf-8?q?Fran=C3=A7oise_L=C3=A9vesque?= <francoise@club.example.org>\r\n"
        f"To: {to}\r\n"
        "Subject: =?iso-8859-1?q?Ordre_du_jour_de_l'assembl=E9e_g=E9n=E9rale?=\r\n"
        "Date: Wed, 02 Dec 2026 10:00:00 +0100\r\n"
        "Message-ID: <encodages.apercu@test.example>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n"
        "--b1\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
        + _qp(text.encode("latin-1")) +
        "\r\n--b1\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + base64.encodebytes(html_part.encode("utf-8")).decode("ascii").replace("\n", "\r\n") +
        "--b1--\r\n")
    return raw.encode("ascii")


def image_integree(canary, to="alice@example.org"):
    m = _base("Boutique Exemple <commandes@boutique.example.org>", "Votre commande est expédiée", to)
    m.set_content("Votre commande est expédiée.\n")
    m.add_alternative(f"<p>Votre commande est expédiée.</p><p><img src='cid:logo-boutique@example' alt='logo'></p>"
                      f"<p><a href='https://boutique.example.org/suivi'>Suivre mon colis</a></p>", subtype="html")
    m.get_payload()[1].add_related(PNG_1PX, maintype="image", subtype="png", cid="<logo-boutique@example>")
    return m.as_bytes()


def _qp(data):
    import quopri
    return quopri.encodestring(data).decode("ascii").replace("\n", "\r\n")


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


def _zip_chiffre():
    """Zip dont les entrées portent le drapeau « chiffré » (bit 0), comme une archive à mot de passe."""
    data = bytearray(_zip({"facture.exe": b"MZ" + b"\x00" * 30}))
    i = data.find(b"PK\x03\x04")
    data[i + 6] |= 1
    j = data.find(b"PK\x01\x02")
    data[j + 8] |= 1
    return bytes(data)


def all_mails(canary, to="alice@example.org"):
    return {
        "html-piege": html_piege(canary, to),
        "pieces-jointes": pieces_jointes(canary, to),
        "texte-seul": texte_seul(to),
        "encodages": encodages(canary, to),
        "image-integree": image_integree(canary, to),
    }
