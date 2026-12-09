"""tools/bmp-gen-sieve : une seule liste de boîtes, reprise dans les deux scripts."""
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

from helpers import ROOT
from tools_helpers import GEN_SIEVE_CMD, PY_GEN_SIEVE, RUST_GEN_SIEVE, rust_built

NAMES = ("belfroi-protect.sieve", "spam-to-folder.sieve")


def run_gen(cfg, cmd=GEN_SIEVE_CMD, extra=()):
    """Lance le générateur ; renvoie le processus (sorties texte, dossier remplacé par <dir>),
    les scripts écrits et leurs modes."""
    d = tempfile.mkdtemp(prefix="bmp-sieve-")
    try:
        path = os.path.join(d, "config.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        p = subprocess.run(cmd + ["--config", path, "--output-dir", d, *extra],
                           capture_output=True, timeout=30)
        out, modes = {}, {}
        if p.returncode == 0 and "--stdout" not in extra:
            for name in NAMES:
                with open(os.path.join(d, name), "rb") as f:
                    out[name] = f.read().decode("utf-8")
                modes[name] = stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode)
        p.stdout = p.stdout.decode("utf-8").replace(d, "<dir>")
        p.stderr = p.stderr.decode("utf-8").replace(d, "<dir>")
        return p, out, modes
    finally:
        shutil.rmtree(d, ignore_errors=True)


def generate(cfg, cmd=GEN_SIEVE_CMD, extra=()):
    p, out, _ = run_gen(cfg, cmd, extra)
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

    def test_fichiers_en_644_et_rappel_sievec(self):
        p, out, modes = run_gen({"protected_mailboxes": ["a@example.org"]})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(modes, {name: 0o644 for name in NAMES})
        self.assertEqual(p.stdout, "".join(f"écrit : <dir>/{name}\n" for name in NAMES))
        for name in NAMES:
            self.assertIn(f"  sievec <dir>/{name}\n", p.stderr)

    def test_stdout(self):
        p, out = generate({"protected_mailboxes": ["a@example.org"]}, extra=["--stdout"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(p.stdout.startswith("### belfroi-protect.sieve\n# Belfroi Mail Protect"))
        self.assertIn("\n### spam-to-folder.sieve\n", p.stdout)
        self.assertEqual(out, {})


# Configurations limites : chaque cas doit donner exactement la même chose en Python et en Rust.
CASES = [
    {},
    {"protected_mailboxes": []},
    {"protected_mailboxes": ["  Alice@Example.ORG\t", "", "   ", "bob@example.org", "alice@example.org"]},
    {"protected_mailboxes": ["a@example.org"], "banner": False},
    {"protected_mailboxes": ["a@example.org"], "banner": 0},
    {"protected_mailboxes": ["a@example.org"], "banner": None},
    {"protected_mailboxes": ["a@example.org"], "banner": "non"},
    {"protected_mailboxes": ["a@example.org"], "folders": {}},
    {"protected_mailboxes": ["a@example.org"], "folders": None},
    {"protected_mailboxes": ["a@example.org"], "folders": {"quarantine": "", "junk": None}},
    {"protected_mailboxes": ["a@example.org"], "folders": {"quarantine": 'Q "x" \\ y', "junk": "Spam/Été"}},
    {"protected_mailboxes": ["a@example.org"], "folders": {"quarantine": 12, "junk": 1.5e16}},
    {"protected_mailboxes": ["a@example.org"], "folders": {"quarantine": True, "junk": 0.0001}},
    {"protected_mailboxes": {"c@example.org": 1, "a@example.org": 2}},
    {"protected_mailboxes": ["ÉLODIE@exemple.example.org", "x@a..b"]},
    {"folders": {"junk": "Indésirables"}},
    {"protected_mailboxes": ['x"@example.org']},
    {"protected_mailboxes": ["a@example"]},
    {"protected_mailboxes": ["a b@example.org"]},
    {"protected_mailboxes": ["a\u00a0b@example.org"]},
    {"protected_mailboxes": ["a\x1cb@example.org"]},
    {"protected_mailboxes": [None]},
    {"protected_mailboxes": [5]},
    {"protected_mailboxes": "a@example.org"},
    {"protected_mailboxes": [["a@example.org"]]},
]


@unittest.skipUnless(rust_built(), "binaires Rust absents (cargo build --release dans rust/crates/bmp-tools)")
class GenSieveParityTests(unittest.TestCase):
    def test_python_et_rust_identiques(self):
        for cfg in CASES:
            with self.subTest(cfg=cfg):
                py, py_out = generate(cfg, PY_GEN_SIEVE)
                rs, rs_out = generate(cfg, RUST_GEN_SIEVE)
                self.assertEqual(py.returncode, rs.returncode, (py.stderr, rs.stderr))
                self.assertEqual(py_out, rs_out)
                if py.returncode == 0:
                    self.assertEqual(py.stdout, rs.stdout)
                    self.assertEqual(py.stderr, rs.stderr)
                elif "adresse invalide" in py.stderr:
                    self.assertEqual(py.stderr.strip(), rs.stderr.strip())

    def test_stdout_identique(self):
        for cfg in CASES[:4]:
            with self.subTest(cfg=cfg):
                py, _ = generate(cfg, PY_GEN_SIEVE, ["--stdout"])
                rs, _ = generate(cfg, RUST_GEN_SIEVE, ["--stdout"])
                self.assertEqual(py.returncode, 0, py.stderr)
                self.assertEqual(py.stdout, rs.stdout)


if __name__ == "__main__":
    unittest.main()
