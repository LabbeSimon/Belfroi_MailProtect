"""Commandes des outils d'administration (tools/) selon l'implémentation testée.

BMP_TOOLS_IMPL=rust : binaires de rust/crates/bmp-tools/target/release (ou BMP_TOOLS_BIN_DIR).
"""
import os
import sys

from helpers import ROOT

PY_GEN_SIEVE = [sys.executable, os.path.join(ROOT, "tools", "bmp-gen-sieve")]
PY_INIT_DB = [sys.executable, os.path.join(ROOT, "tools", "bmp-init-db")]

RUST_BIN_DIR = os.environ.get("BMP_TOOLS_BIN_DIR") or os.path.join(
    ROOT, "rust", "crates", "bmp-tools", "target", "release")
RUST_GEN_SIEVE = [os.path.join(RUST_BIN_DIR, "bmp-gen-sieve")]
RUST_INIT_DB = [os.path.join(RUST_BIN_DIR, "bmp-init-db")]

RUST = os.environ.get("BMP_TOOLS_IMPL") == "rust"
GEN_SIEVE_CMD = RUST_GEN_SIEVE if RUST else PY_GEN_SIEVE
INIT_DB_CMD = RUST_INIT_DB if RUST else PY_INIT_DB


def rust_built():
    """Vrai si les deux binaires Rust existent (comparaisons Python/Rust, sautées sinon)."""
    return all(os.access(cmd[0], os.X_OK) for cmd in (RUST_GEN_SIEVE, RUST_INIT_DB))
