"""ClamAV du système, sans GTK : programmes présents, état de la base des signatures, mise à jour.

La base (/var/lib/clamav) appartient au système : sur Ubuntu / Debian, le service clamav-freshclam la tient
à jour tout seul, plusieurs fois par jour. Moly montre son ÉTAT (lu dans l'en-tête des fichiers .cvd / .cld,
sans programme extérieur) et propose « Mettre à jour maintenant » : relancer le service (pkexec systemctl
restart — il télécharge au démarrage), ou lancer freshclam s'il n'y a pas de service. Appeler freshclam
pendant que le service tourne échoue sur son verrou.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

DB_FILES = ("main", "daily", "bytecode")
FRESHCLAM_CONF = "/etc/clamav/freshclam.conf"
SERVICE = "clamav-freshclam.service"


def clamscan() -> Optional[str]:
    return os.environ.get("MOLY_CLAMSCAN") or shutil.which("clamscan")


def freshclam() -> Optional[str]:
    return shutil.which("freshclam")


def extra_database() -> Optional[str]:
    """Base de signatures imposée (tests, captures) : MOLY_CLAM_DB, passée à clamscan par --database."""
    return os.environ.get("MOLY_CLAM_DB") or None


def db_dir() -> str:
    env = os.environ.get("MOLY_DB_DIR")
    if env:
        return env
    try:
        with open(FRESHCLAM_CONF, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "DatabaseDirectory":
                    return parts[1]
    except OSError:
        pass
    return "/var/lib/clamav"


@dataclass
class DbPart:
    name: str          # main, daily, bytecode
    version: int
    sigs: int
    built: float       # date de construction (secondes, epoch)


@dataclass
class DbInfo:
    parts: list = field(default_factory=list)

    @property
    def present(self) -> bool:
        return any(p.name in ("main", "daily") for p in self.parts)

    @property
    def signatures(self) -> int:
        return sum(p.sigs for p in self.parts)

    @property
    def updated(self) -> float:
        """Date de la partie la plus récente (en pratique « daily »)."""
        return max((p.built for p in self.parts), default=0.0)

    @property
    def daily_version(self) -> int:
        for p in self.parts:
            if p.name == "daily":
                return p.version
        return 0

    def age_days(self, now: Optional[float] = None) -> float:
        if not self.updated:
            return float("inf")
        return max(0.0, ((now or time.time()) - self.updated) / 86400)


def read_header(path: str) -> Optional[DbPart]:
    """En-tête de 512 octets d'un .cvd / .cld : « ClamAV-VDB:date:version:signatures:niveau:md5:signature:
    auteur:heure » — l'heure (secondes) est le dernier champ ; la date en texte ne sert pas."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
    except OSError:
        return None
    text = head.split(b"\0", 1)[0].decode("ascii", "replace").strip()
    if not text.startswith("ClamAV-VDB:"):
        return None
    fields = text.split(":")
    try:
        version, sigs = int(fields[2]), int(fields[3])
    except (IndexError, ValueError):
        return None
    built = 0.0
    for f in reversed(fields):
        if f.strip().isdigit() and len(f.strip()) >= 9:
            built = float(f.strip())
            break
    name = os.path.basename(path).rsplit(".", 1)[0]
    return DbPart(name, version, sigs, built)


def db_info(directory: Optional[str] = None) -> DbInfo:
    d = directory or db_dir()
    info = DbInfo()
    for name in DB_FILES:
        best = None
        for ext in (".cld", ".cvd"):            # .cld = base complétée par des mises à jour partielles
            part = read_header(os.path.join(d, name + ext))
            if part and (best is None or part.version > best.version):
                best = part
        if best:
            info.parts.append(best)
    return info


def _systemctl(*args: str, timeout: float = 5) -> tuple[int, str]:
    exe = os.environ.get("MOLY_SYSTEMCTL") or shutil.which("systemctl")
    if not exe:
        return 127, ""
    try:
        p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout,
                           env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    return p.returncode, (p.stdout or "").strip()


def service_state() -> str:
    """« active », « inactive », « failed »… ou « absent » (pas de service : pas de mises à jour seules).
    Lecture seule, sans droits."""
    code, out = _systemctl("show", SERVICE, "--property=LoadState,ActiveState", "--value")
    if code == 127:
        return "absent"
    lines = out.splitlines()
    if not lines or lines[0] in ("not-found", "masked") or len(lines) < 2:
        return "absent"
    return lines[1] or "unknown"


def service_enabled() -> Optional[bool]:
    """Le service de mise à jour démarre-t-il avec l'ordinateur ? None = pas de service (lecture seule)."""
    if service_state() == "absent":
        return None
    code, out = _systemctl("is-enabled", SERVICE)
    return out.splitlines()[0].strip() in ("enabled", "enabled-runtime") if out else False


def auto_updates() -> Optional[bool]:
    """Mises à jour automatiques actives = service activé ET en marche ; None = pas de service."""
    enabled = service_enabled()
    if enabled is None:
        return None
    return enabled and service_state() in ("active", "activating", "reloading")


def freshclam_conf() -> str:
    return os.environ.get("MOLY_FRESHCLAM_CONF") or "/etc/clamav/freshclam.conf"


def checks_per_day() -> int:
    """Vérifications par jour du service (« Checks » de freshclam.conf ; 12 par défaut dans freshclam). Lecture
    seule : Debian / Ubuntu réécrivent ce fichier (debconf) à chaque mise à jour de ClamAV."""
    try:
        with open(freshclam_conf(), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "Checks" and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        pass
    return 12


def auto_command(on: bool) -> Optional[list]:
    """Activer / couper les mises à jour automatiques : le service du SYSTÈME (pour tous les utilisateurs), avec les
    droits d'administrateur. MOLY_AUTO_CMD remplace pkexec systemctl (tests)."""
    action = ["enable", "--now"] if on else ["disable", "--now"]
    env = os.environ.get("MOLY_AUTO_CMD")
    if env:
        return env.split() + action + [SERVICE]
    pkexec = shutil.which("pkexec")
    return [pkexec, "systemctl", *action, SERVICE] if pkexec else None


def set_auto_updates(on: bool, timeout: float = 120) -> tuple[bool, str]:
    """(réussi, message) ; bloquant, dans un fil. « cancelled » : mot de passe refusé ou fenêtre fermée."""
    cmd = auto_command(on)
    if not cmd:
        return False, "nocommand"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env=dict(os.environ, LC_ALL="C"))
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except OSError as e:
        return False, str(e)
    if p.returncode in (126, 127) and "pkexec" in cmd[0]:
        return False, "cancelled"
    if p.returncode != 0:
        return False, ((p.stderr or p.stdout or "").strip().splitlines() or [str(p.returncode)])[-1]
    return True, ""


def update_command() -> Optional[list]:
    """Commande à lancer (avec les droits d'administrateur, par pkexec) pour mettre la base à jour tout de
    suite. MOLY_UPDATE_CMD remplace tout (tests)."""
    env = os.environ.get("MOLY_UPDATE_CMD")
    if env:
        return env.split()
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return None
    if service_state() not in ("absent",):
        return [pkexec, "systemctl", "restart", SERVICE]
    fc = freshclam()
    return [pkexec, fc] if fc else None


def run_update(timeout: float = 600) -> tuple[bool, str]:
    """Mise à jour (bloquant : à appeler dans un fil). (réussi, message)."""
    cmd = update_command()
    if not cmd:
        return False, "nocommand"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env=dict(os.environ, LC_ALL="C"))
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except OSError as e:
        return False, str(e)
    if p.returncode in (126, 127) and "pkexec" in cmd[0]:
        return False, "cancelled"                  # mot de passe refusé ou fenêtre fermée
    if p.returncode != 0:
        return False, ((p.stderr or p.stdout or "").strip().splitlines() or [str(p.returncode)])[-1]
    return True, ""
