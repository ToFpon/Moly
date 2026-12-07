"""Session de démonstration jetable (tests d'interface, captures) : dossiers XDG, base de signatures de test,
fausse base « officielle » (en-têtes), arbre d'essai, historique. À appeler AVANT d'importer moly."""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import samples  # noqa: E402


def setup(base: str) -> dict:
    home = os.path.join(base, "home")
    os.makedirs(home, exist_ok=True)
    for k, sub in (("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"), ("XDG_CACHE_HOME", ".cache")):
        os.environ[k] = os.path.join(home, sub)
        os.makedirs(os.environ[k], exist_ok=True)
    os.environ["HOME"] = home
    db = os.path.join(base, "clamav")
    os.makedirs(db, exist_ok=True)
    now = int(time.time())
    samples.make_cvd_header(os.path.join(db, "main.cvd"), "main", 62, 6647427, now - 86400 * 300)
    samples.make_cvd_header(os.path.join(db, "daily.cld"), "daily", 27845, 2079534, now - 3 * 3600)
    samples.make_cvd_header(os.path.join(db, "bytecode.cvd"), "bytecode", 339, 80, now - 86400 * 30)
    os.environ["MOLY_DB_DIR"] = db
    os.environ["MOLY_CLAM_DB"] = samples.make_db(base)
    fake = os.path.join(base, "systemctl")
    with open(fake, "w") as fh:
        fh.write('#!/bin/sh\ncase "$*" in *show*clamav-freshclam*) printf "loaded\\nactive\\n";; esac\nexit 0\n')
    os.chmod(fake, 0o755)
    os.environ["MOLY_SYSTEMCTL"] = fake
    os.environ["MOLY_UPDATE_CMD"] = "true"
    tree = os.path.join(home, "Téléchargements")
    os.makedirs(tree, exist_ok=True)
    files = samples.tree(tree)
    return {"base": base, "home": home, "tree": tree, "files": files}


def fill_quarantine(env: dict):
    from moly.backend import quarantine
    for k in ("virus", "deep"):
        p = env["files"][k]
        if os.path.exists(p):
            quarantine.isolate(p, samples.SIGNATURE + ".UNOFFICIAL")
