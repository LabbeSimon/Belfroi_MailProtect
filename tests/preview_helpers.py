"""Choix de l'implémentation de l'aperçu testée : Python (service/bmp-preview) ou Rust.

BMP_PREVIEW_IMPL=rust : la suite tourne contre le binaire de rust/crates/bmp-preview (ou
BMP_PREVIEW_BIN), appelé exactement comme le ferait l'exploitation : --file, --once, plus les
outils d'essai --html, --registrable et --quarantine-dirs.
"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import tempfile

from helpers import ROOT

IMPL = os.environ.get("BMP_PREVIEW_IMPL", "python")
RUST_BIN = os.environ.get("BMP_PREVIEW_BIN") or os.path.join(
    ROOT, "rust", "crates", "bmp-preview", "target", "release", "bmp-preview")


def load_python():
    path = os.path.join(ROOT, "service", "bmp-preview")
    loader = importlib.machinery.SourceFileLoader("bmp_preview", path)
    spec = importlib.util.spec_from_loader("bmp_preview", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class RustPreview:
    """Mêmes fonctions que le module Python, servies par le binaire Rust."""

    def __init__(self, reference):
        # La liste blanche de référence reste celle de Python : la sortie Rust doit s'y tenir.
        self.ALLOWED_TAGS = reference.ALLOWED_TAGS
        self.CONFIG = reference.CONFIG

    def _run(self, *args, data=None):
        p = subprocess.run([RUST_BIN, *args], capture_output=True, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(f"bmp-preview {' '.join(args)} : code {p.returncode}\n{p.stderr.decode()}")
        return p.stdout.decode("utf-8")

    def _with_file(self, option, content):
        with tempfile.NamedTemporaryFile(suffix=".eml") as f:
            f.write(content)
            f.flush()
            return json.loads(self._run(option, f.name))

    def build_preview(self, raw):
        return self._with_file("--file", raw)

    def sanitize_html(self, source, cid_images=None):
        if cid_images:
            raise NotImplementedError("images cid: : passer par build_preview")
        return self._with_file("--html", (source or "").encode("utf-8"))

    def registrable(self, host):
        return self._run("--registrable", host).strip()

    def quarantine_dirs(self, mailbox):
        return json.loads(self._run("--quarantine-dirs", mailbox))

    def load_config(self):
        pass  # le binaire relit BMP_CONFIG à chaque appel

    def serve(self, once=False):
        if not once:
            raise NotImplementedError("seul --once est testable")
        self._run("--once")


def load_preview():
    ref = load_python()
    return RustPreview(ref) if IMPL == "rust" else ref
