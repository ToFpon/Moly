"""Quarantaine : un fichier dangereux mis à l'écart, sans droits (0000), dans ~/.local/share/moly/quarantine,
avec de quoi le remettre à sa place (sans GTK).

Chaque élément = un dossier « <horodatage>-<hasard> » : « file » (le contenu) + « info.json » (chemin d'origine,
menace, date, droits d'origine). Mise à l'écart par renommage (même disque) ou copie + fsync puis suppression
de l'original ; jamais l'original retiré avant que la copie soit sur le disque. Remise en place : jamais
par-dessus un fichier existant (« nom (2) »).
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import stat
import time
from dataclasses import dataclass
from typing import Optional


def root() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "moly", "quarantine")


@dataclass
class Item:
    id: str
    original: str
    threat: str
    date: float
    size: int
    mode: int

    @property
    def name(self) -> str:
        return os.path.basename(self.original)


def _fsync_dir(path: str):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write_json(path: str, data: dict):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=True, indent=1)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def isolate(path: str, threat: str) -> Item:
    """Met le fichier en quarantaine. OSError si impossible (l'original reste alors en place)."""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"{path}: pas un fichier ordinaire")
    base = root()
    os.makedirs(base, mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    qid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)
    d = os.path.join(base, qid)
    os.mkdir(d, 0o700)
    target = os.path.join(d, "file")
    item = Item(qid, os.path.abspath(path), threat, time.time(), st.st_size, stat.S_IMODE(st.st_mode))
    try:
        # la fiche AVANT le fichier : disque plein, il partait dans un dossier sans fiche, invisible dans Moly
        _write_json(os.path.join(d, "info.json"), item.__dict__)
        _fsync_dir(d)
        try:
            os.rename(path, target)
        except OSError:
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src, open(target, "xb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
                dst.flush()
                os.fsync(dst.fileno())
            if os.path.getsize(target) != st.st_size:
                raise OSError(f"{path}: copie incomplète")
            _fsync_dir(d)
            os.unlink(path)
        os.chmod(target, 0)
        _fsync_dir(d)
        return item
    except OSError:
        if os.path.lexists(path):
            shutil.rmtree(d, ignore_errors=True)     # l'original est toujours là : rien à garder
        raise


def items() -> list[Item]:
    out = []
    try:
        names = os.listdir(root())
    except OSError:
        return out
    for name in names:
        try:
            with open(os.path.join(root(), name, "info.json"), encoding="utf-8") as fh:
                data = json.load(fh)
            if not os.path.exists(os.path.join(root(), name, "file")):
                continue
            out.append(Item(name, str(data["original"]), str(data.get("threat", "")), float(data.get("date", 0)),
                            int(data.get("size", 0)), int(data.get("mode", 0o644))))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    out.sort(key=lambda i: i.date, reverse=True)
    return out


def _free(path: str) -> str:
    if not os.path.lexists(path):
        return path
    stem, ext = os.path.splitext(path)
    n = 2
    while os.path.lexists(f"{stem} ({n}){ext}"):
        n += 1
    return f"{stem} ({n}){ext}"


def restore(item: Item, dest: Optional[str] = None) -> str:
    """Remet le fichier (à sa place d'origine, ou dans `dest`), jamais par-dessus un autre. Chemin rendu."""
    d = os.path.join(root(), item.id)
    src = os.path.join(d, "file")
    target_dir = dest or os.path.dirname(item.original)
    os.makedirs(target_dir, exist_ok=True)
    target = _free(os.path.join(target_dir, item.name))
    os.chmod(src, 0o600)
    try:
        try:
            os.link(src, target)            # échoue si le nom a été pris entre-temps : jamais d'écrasement
        except OSError:
            with open(src, "rb") as s, open(target, "xb") as t:
                shutil.copyfileobj(s, t, 1 << 20)
                t.flush()
                os.fsync(t.fileno())
    except OSError:
        os.chmod(src, 0)
        raise
    try:
        os.chmod(target, item.mode & 0o7777 or 0o644)
    except OSError:
        pass                                # clé FAT, partage : pas de droits à rendre, le fichier est bien là
    shutil.rmtree(d, ignore_errors=True)
    return target


def delete(item: Item):
    d = os.path.join(root(), item.id)
    if os.path.isdir(d):
        os.chmod(os.path.join(d, "file"), 0o600) if os.path.exists(os.path.join(d, "file")) else None
        shutil.rmtree(d)
