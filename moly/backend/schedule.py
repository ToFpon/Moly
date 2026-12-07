"""Analyse programmée : minuteur systemd de l'UTILISATEUR (~/.config/systemd/user), jamais de root (sans GTK).

moly-scan.timer (OnCalendar quotidien ou hebdomadaire à l'heure choisie, Persistent=true : rattrapée au
démarrage si le PC était éteint) lance moly-scan.service = « moly --scheduled » : analyse sans fenêtre des
dossiers choisis, notification, résultat dans l'historique. Coupé : minuteur arrêté, fichiers retirés.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from typing import Optional

TIMER = "moly-scan.timer"
SERVICE = "moly-scan.service"
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def unit_dir() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "systemd", "user")


def command() -> list[str]:
    """La commande installée si elle existe, sinon ce Python + bin/moly (lancé depuis les sources)."""
    installed = shutil.which("moly")
    if installed and not os.environ.get("MOLY_FROM_SOURCES"):
        return [installed, "--scheduled"]
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return [sys.executable, os.path.join(here, "bin", "moly"), "--scheduled"]


def on_calendar(frequency: str, weekday: int, hour: int, minute: int) -> str:
    hh, mm = max(0, min(23, hour)), max(0, min(59, minute))
    if frequency == "weekly":
        return f"{DAYS[max(0, min(6, weekday))]} *-*-* {hh:02d}:{mm:02d}:00"
    return f"*-*-* {hh:02d}:{mm:02d}:00"


def unit_texts(frequency: str, weekday: int, hour: int, minute: int) -> tuple[str, str]:
    service = ("[Unit]\nDescription=Moly : analyse antivirus programmée\n\n"
               "[Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\n"
               f"ExecStart={shlex.join(command())}\n")
    timer = ("[Unit]\nDescription=Moly : analyse antivirus programmée\n\n"
             f"[Timer]\nOnCalendar={on_calendar(frequency, weekday, hour, minute)}\nPersistent=true\n"
             "RandomizedDelaySec=120\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def _systemctl(*args: str) -> tuple[int, str]:
    exe = os.environ.get("MOLY_SYSTEMCTL") or shutil.which("systemctl")
    if not exe:
        return 127, "systemctl"
    try:
        p = subprocess.run([exe, "--user", *args], capture_output=True, text=True, timeout=20,
                           env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)
    return p.returncode, (p.stderr or p.stdout or "").strip()


def available() -> bool:
    return bool(os.environ.get("MOLY_SYSTEMCTL") or shutil.which("systemctl"))


def _write(path: str, text: str):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def enable(frequency: str, weekday: int, hour: int, minute: int) -> Optional[str]:
    """Pose (ou met à jour) le minuteur et le démarre. None si tout va bien, sinon le message d'erreur."""
    d = unit_dir()
    try:
        os.makedirs(d, exist_ok=True)
        service, timer = unit_texts(frequency, weekday, hour, minute)
        _write(os.path.join(d, SERVICE), service)
        _write(os.path.join(d, TIMER), timer)
    except OSError as e:
        return str(e)
    code, msg = _systemctl("daemon-reload")
    if code:
        return msg
    code, msg = _systemctl("enable", "--now", TIMER)
    if code:
        return msg
    _systemctl("restart", TIMER)          # heure changée : prise en compte tout de suite
    return None


def disable() -> Optional[str]:
    _systemctl("disable", "--now", TIMER)
    for name in (TIMER, SERVICE):
        try:
            os.unlink(os.path.join(unit_dir(), name))
        except FileNotFoundError:
            pass
        except OSError as e:
            return str(e)
    _systemctl("daemon-reload")
    return None


def installed() -> bool:
    return os.path.exists(os.path.join(unit_dir(), TIMER))


def next_run() -> Optional[str]:
    """Prochaine analyse, en texte de systemd (« Tue 2026-12-08 20:00:00 CET »), si le minuteur tourne."""
    code, out = _systemctl("show", TIMER, "--property=NextElapseUSecRealtime", "--value")
    out = out.strip()
    return out if code == 0 and out and out != "n/a" else None
