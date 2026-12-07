"""Fonctionnalités facultatives de Moly, toutes désactivables sans redémarrage.

Chaque fonctionnalité se consulte au moment de l'usage (enabled(id)), jamais à l'import :
Préférences → Fonctionnalités l'active ou la coupe tout de suite. (Repris de Sirène.)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from .i18n import tr
from .settings import settings


@dataclass(frozen=True)
class Feature:
    id: str
    title: str
    description: str
    icon: str
    default: bool = True
    available: Optional[Callable[[], bool]] = None    # composant indispensable présent ? (sinon grisée)
    missing: str = ""                                 # ce qu'il faut installer


def _systemd() -> bool:
    from .backend.schedule import available
    return available()


FEATURES = [
    Feature("schedule", tr("Analyse programmée"),
            tr("Analyser des dossiers chaque jour ou chaque semaine, sans ouvrir Moly (minuteur de votre "
               "session, sans droits d'administrateur)"),
            "alarm-symbolic", default=False, available=_systemd, missing=tr("Demande systemd (systemctl)")),
    Feature("notify", tr("Notifications"),
            tr("Prévenir à la fin d'une analyse quand la fenêtre n'est pas au premier plan, et toujours en cas "
               "de menace"),
            "preferences-system-notifications-symbolic"),
    Feature("db_warning", tr("Base ancienne"),
            tr("Signaler une base de signatures qui n'a pas été mise à jour depuis plus de 3 jours"),
            "dialog-warning-symbolic"),
]

BY_ID = {f.id: f for f in FEATURES}


def enabled(fid: str) -> bool:
    f = BY_ID.get(fid)
    if f is None:
        return False
    value = settings["features"].get(fid, f.default)
    return value if isinstance(value, bool) else f.default     # « "no" » écrit à la main ne vaut pas vrai


def blocked(fid: str) -> bool:
    f = BY_ID.get(fid)
    return f is not None and f.available is not None and not f.available()


def set_enabled(fid: str, value: bool):
    feats = dict(settings["features"])
    feats[fid] = bool(value)
    settings["features"] = feats
