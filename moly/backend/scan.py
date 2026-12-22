"""Une analyse : clamscan dans son groupe de processus, sortie lue ligne à ligne (sans GTK).

Les réglages de ClamTK (demandés par l'utilisateur à l'origine de Moly) deviennent des options de clamscan :
- PUA (programmes potentiellement indésirables) : --detect-pua ;
- analyse heuristique : --heuristic-alerts ;
- fichiers cachés (nom commençant par un point) : analysés par défaut, sinon --exclude / --exclude-dir ;
- fichiers de plus de 20 Mo : sinon --max-filesize / --max-scansize à 20 Mo ; oui = 2 Go (clamscan ne sait
  pas aller au-delà : « scanning files greater than 2 GiB - 1 is not supported ») ;
- sous-dossiers : -r (sans lui, un dossier n'est analysé qu'à son premier niveau).

Avancement : clamscan ne le donne pas. Les fichiers à analyser sont comptés à part (même règles), chaque
ligne « chemin: OK » / « FOUND » / « Excluded »… fait avancer. Avant la première ligne, clamscan charge la base
(10 à 20 s avec la vraie, un fichier de test passe en 0,02 s) : état « loading ».
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import clam

SMALL_LIMIT = "20M"
BIG_LIMIT = "2047M"
BIG_BYTES = 2047 * 1024 * 1024


def _regex(path: str) -> str:
    """Chemin pris à la lettre dans une expression de clamscan (POSIX étendue)."""
    return re.sub(r"([][.(){}*+?^$|\\])", r"\\\1", path)


@dataclass
class Options:
    pua: bool = True
    heuristic: bool = True
    hidden: bool = True
    big: bool = True
    recursive: bool = True


def _quarantine_dir() -> str:
    from .quarantine import root
    return os.path.abspath(root())


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def arguments(opts: Options, targets: list = ()) -> list[str]:
    args = ["--stdout", "--no-summary",
            "--detect-pua=" + ("yes" if opts.pua else "no"),
            "--heuristic-alerts=" + ("yes" if opts.heuristic else "no")]
    limit = BIG_LIMIT if opts.big else SMALL_LIMIT
    args += ["--max-filesize=" + limit, "--max-scansize=" + limit]
    if not opts.hidden:
        # seulement SOUS les dossiers demandés : ~/.config choisi exprès était écarté lui-même, et l'analyse annonçait
        # « Aucune menace trouvée » sans avoir rien lu
        for t in targets:
            if os.path.isdir(t):
                hidden = "^" + _regex(t.rstrip("/")) + r"/(.*/)?\.[^/]*$"
                args += ["--exclude=" + hidden, "--exclude-dir=" + hidden]
    q = _quarantine_dir()
    if any(_inside(q, t) and not _inside(t, q) for t in targets):
        args.append("--exclude-dir=^" + _regex(q) + "$")      # sans aucun droit : « non lus » à chaque analyse
    if opts.recursive:
        args.append("-r")
    db = clam.extra_database()
    if db:
        args.append("--database=" + db)
    return args


@dataclass
class Threat:
    path: str
    name: str          # nom de la signature (« Win.Test.EICAR_HDB-1 »)


@dataclass
class Result:
    targets: list
    started: float = 0.0
    finished: float = 0.0
    scanned: int = 0
    threats: list = field(default_factory=list)
    errors: list = field(default_factory=list)       # (chemin, message)
    state: str = "running"       # running, done, cancelled, failed
    message: str = ""


def count_files(targets: list, opts: Options, stop: Optional[threading.Event] = None) -> int:
    """Nombre de fichiers que clamscan va lire (mêmes règles), pour la barre d'avancement."""
    n = 0
    q = _quarantine_dir()
    for t in targets:
        if os.path.isfile(t) or not os.path.isdir(t):
            n += 1
            continue
        for root, dirs, files in os.walk(t):
            if stop is not None and stop.is_set():
                return n
            if os.path.dirname(q) == root:
                dirs[:] = [d for d in dirs if d != os.path.basename(q)]
            if not opts.hidden:
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                files = [f for f in files if not f.startswith(".")]
            n += len(files)
            if not opts.recursive:
                break
    return n


def _too_big(path: str) -> bool:
    try:
        return os.stat(path).st_size > BIG_BYTES
    except OSError:
        return False


_LINE = re.compile(r"^(.*): (.*)$", re.S)


def parse_line(line: str) -> tuple[str, str, str]:
    """(genre, chemin, détail) : found, ok, skip, error, other."""
    if line.startswith("WARNING: "):
        rest = line[9:]
        path, _, msg = rest.rpartition(": ")
        return "error", path or rest, msg
    m = _LINE.match(line)
    if not m:
        return "other", "", line
    path, msg = m.group(1), m.group(2)
    if msg.endswith(" FOUND"):
        return "found", path, msg[:-6]
    if msg == "OK":
        return "ok", path, ""
    if msg.endswith(" ERROR"):
        return "error", path, msg[:-6]
    if msg in ("Excluded", "Symbolic link", "Empty file", "Ignored"):
        return "skip", path, msg
    if msg in ("No such file or directory", "Permission denied", "Access denied") or msg.startswith("Can't "):
        return "error", path, msg             # « Can't open directory. » : un dossier entier non lu
    return "other", path, msg


def resolve_line(line: str, before: list) -> tuple[str, str, str]:
    """parse_line, avec les noms qui contiennent un retour à la ligne (coupés par clamscan sur plusieurs lignes) :
    si les lignes d'avant + celle-ci forment un fichier qui existe, c'est lui. Sinon un nom piégé (dossier « a\\n »
    contenant « home/moi/lettre.odt ») faisait passer un AUTRE fichier pour la menace : mis en quarantaine à sa place."""
    for k in range(1, len(before) + 1):
        if before[-k].startswith("/"):
            joined = parse_line("\n".join(before[-k:] + [line]))
            if joined[0] != "other" and os.path.lexists(joined[1]):
                return joined
    return parse_line(line)


class Scan:
    """Une analyse en cours. Les rappels partent du fil de lecture : l'interface les repasse par idle_add.
    on_progress(scan) à chaque ligne (au plus 20 fois par seconde), on_threat(scan, threat), on_done(scan)."""

    def __init__(self, targets: list, opts: Options,
                 on_progress: Optional[Callable] = None, on_threat: Optional[Callable] = None,
                 on_done: Optional[Callable] = None):
        self.targets = [os.path.abspath(t) for t in targets]
        self.opts = opts
        self.on_progress, self.on_threat, self.on_done = on_progress, on_threat, on_done
        self.result = Result(list(self.targets))
        self.total = 0                  # 0 = pas encore compté
        self.current = ""
        self.loading = True             # base en cours de chargement (aucune ligne encore)
        self._proc: Optional[subprocess.Popen] = None
        self._stop = threading.Event()
        self._last_tick = 0.0
        self._thread: Optional[threading.Thread] = None

    def start(self):
        self.result.started = time.time()
        threading.Thread(target=self._count, daemon=True).start()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def cancel(self):
        self._stop.set()
        p = self._proc
        if p is not None and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except OSError:
                pass

    def wait(self, timeout: Optional[float] = None) -> bool:
        if self._thread is not None:
            self._thread.join(timeout)
            return not self._thread.is_alive()
        return True

    @property
    def fraction(self) -> float:
        if not self.total:
            return 0.0
        return min(1.0, self.result.scanned / self.total)

    def _count(self):
        n = count_files(self.targets, self.opts, self._stop)
        self.total = max(n, 1)
        self._tick(force=True)

    def _tick(self, force: bool = False):
        now = time.monotonic()
        if self.on_progress and (force or now - self._last_tick > 0.05):
            self._last_tick = now
            self.on_progress(self)

    def _run(self):
        exe = clam.clamscan()
        r = self.result
        if not exe:
            r.state, r.message = "failed", "noclamscan"
            self._finish()
            return
        cmd = [exe, *arguments(self.opts, self.targets), "--", *self.targets]
        try:
            self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                          stdin=subprocess.DEVNULL, start_new_session=True,
                                          env=dict(os.environ, LC_ALL="C"))
        except OSError as e:
            r.state, r.message = "failed", str(e)
            self._finish()
            return
        if self._stop.is_set():
            self.cancel()               # « Arrêter » juste avant le lancement : l'analyse allait jusqu'au bout
        errs: list = []
        t = threading.Thread(target=lambda: errs.append(self._proc.stderr.read()), daemon=True)
        t.start()                       # stderr lu à part : plein, il bloquerait clamscan
        before: list = []
        for raw in self._proc.stdout:
            line = raw.decode("utf-8", "surrogateescape").rstrip("\n")
            kind, path, detail = resolve_line(line, before)
            before = before[-3:] + [line]
            if kind == "other" or kind != "error" and not path.startswith("/"):
                if not (path.startswith("/") and os.path.lexists(path)):
                    continue
                kind = "error"          # message inconnu sur un vrai fichier : jamais passé sous silence
            self.loading = False
            self.current = path
            if kind == "found":
                r.scanned += 1
                th = Threat(path, detail)
                r.threats.append(th)
                if self.on_threat:
                    self.on_threat(self, th)
            elif kind == "ok" or (kind == "skip" and detail != "Excluded"):
                if kind == "ok" and self.opts.big and _too_big(path):
                    r.errors.append((path, "toobig"))        # clamscan répond « OK » sans l'avoir lu
                r.scanned += 1           # « Excluded » : pas compté par count_files non plus
            elif kind == "error":
                r.errors.append((path, detail))
            self._tick()
        code = self._proc.wait()
        t.join(2)
        stderr = (errs[0] if errs else b"").decode("utf-8", "replace")
        if self._stop.is_set():
            r.state = "cancelled"
        elif code in (0, 1):
            r.state = "done"
        elif code == 2 and (r.scanned or r.threats):
            r.state = "done"            # erreurs sur quelques fichiers (droits…) : l'analyse a eu lieu
        else:
            r.state = "failed"
            if "No supported database files" in stderr or "Can't open file or directory" in stderr \
                    and "database" in stderr.lower():
                r.message = "nodb"            # base jamais téléchargée (freshclam pas encore passé)
            else:
                r.message = _clam_error(stderr) or (": ".join(r.errors[0]) if r.errors else f"clamscan {code}")
        self._finish()

    def _finish(self):
        self.result.finished = time.time()
        self.loading = False
        if self.on_done:
            self.on_done(self)


def _clam_error(stderr: str) -> str:
    """Message utile de clamscan (base absente…), sans les avertissements de LibClamAV."""
    lines = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
    for ln in lines:
        if ln.startswith("ERROR:"):
            return ln[6:].strip()
    return lines[-1] if lines else ""
