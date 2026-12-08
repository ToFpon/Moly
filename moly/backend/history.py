"""Analyses passées (100 au plus), dans ~/.local/share/moly/history.json (sans GTK)."""

from __future__ import annotations

import json
import os
from typing import Optional

LIMIT = 100
ERRORS_KEPT = 200        # fichiers non lus gardés par analyse (la page en montre autant) ; le nombre total reste


def path() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "moly", "history.json")


def load() -> list[dict]:
    try:
        with open(path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []


def add(result, scheduled: bool = False) -> dict:
    """Ajoute une analyse finie (scan.Result) en tête de liste et la renvoie."""
    entry = {
        "date": result.finished or result.started,
        "targets": list(result.targets),
        "scanned": result.scanned,
        "threats": [{"path": t.path, "name": t.name} for t in result.threats],
        "errors": len(result.errors),
        # la liste elle-même (retour d'un utilisateur : rouverte depuis « Dernière analyse », la liste était vide)
        "error_list": [[p, m] for p, m in result.errors[:ERRORS_KEPT]],
        "state": result.state,
        "message": result.message,
        "scheduled": scheduled,
    }
    entries = [entry] + load()
    p = path()
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(entries[:LIMIT], fh, ensure_ascii=True, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except OSError:
        pass
    return entry


def last(scheduled: Optional[bool] = None) -> Optional[dict]:
    for e in load():
        if scheduled is None or bool(e.get("scheduled")) == scheduled:
            return e
    return None


def clear():
    try:
        os.unlink(path())
    except OSError:
        pass
