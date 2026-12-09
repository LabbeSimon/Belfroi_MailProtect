"""tools/bmp-gen-sieve : une seule liste de boîtes, reprise dans les deux scripts."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import GEN_SIEVE, ROOT


def generate(cfg):
    d = tempfile.mkdtemp(prefix="bmp-sieve-")
    path = os.path.join(d, "config.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    p = subprocess.run([sys.executable, GEN_SIEVE, "--config", path, "--output-dir", d],
                       capture_output=True, text=True, timeout=30)
    out = {}
    if p.returncode == 0:
        for name in ("belfroi-protect.sieve", "spam-to-folder.sieve"):
            with open(os.path.join(d, name), encoding="utf-8") as f:
                out[name] = f.read()
    return p, out


class GenSieveTests(unittest.TestCase):
    def test_exemples_a_jour(self):
        with open(os.path.join(ROOT, "config.example.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        p, out = generate(cfg)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("sievec", p.stderr)
        for name, text in out.items():
            with open(os.path.join(ROOT, "sieve", name + ".example"), encoding="utf-8") as f:
                self.assertEqual(f.read(), text, name)

    def test_meme_liste_dans_les_deux_scripts(self):
        p, out = generate({"protected_mailboxes": ["A@Example.org", "b@example.org", "a@example.org"],
                           "folders": {"quarantine": "Retenus", "junk": "Spam"}})
        self.assertEqual(p.returncode, 0, p.stderr)
        liste = '["a@example.org", "b@example.org"]'
        self.assertIn(liste, out["belfroi-protect.sieve"])
        self.assertIn(liste, out["spam-to-folder.sieve"])
        self.assertIn('fileinto :create "Retenus"', out["belfroi-protect.sieve"])
        self.assertIn('fileinto "Spam"', out["spam-to-folder.sieve"])

    def test_sans_bandeau(self):
        p, out = generate({"protected_mailboxes": ["a@example.org"], "banner": False})
        self.assertNotIn("bmp-banner", out["belfroi-protect.sieve"])
        self.assertNotIn("vnd.dovecot.filter", out["belfroi-protect.sieve"])

    def test_adresse_invalide_refusee(self):
        p, _ = generate({"protected_mailboxes": ['x"@example.org']})
        self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
