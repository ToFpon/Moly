"""Interface de Moly sur une session de démonstration (tests/demo.py, vrai clamscan, base de test EICAR). Doit
finir par « Aucune erreur. »

    xvfb-run -a python3.12 tests/ui_smoke.py
    LANGUAGE=en xvfb-run -a python3.12 tests/ui_smoke.py
"""

import os
import shutil
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import demo  # noqa: E402

TMP = tempfile.mkdtemp(prefix="moly-ui-")
ENV = demo.setup(TMP)

import gi  # noqa: E402

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Gio, GLib  # noqa: E402

from moly import features  # noqa: E402
from moly.app import MolyApp  # noqa: E402
from moly.backend import history, quarantine, schedule  # noqa: E402
from moly.i18n import ntr, tr  # noqa: E402
from moly.settings import settings  # noqa: E402
from moly.ui import window as uiw  # noqa: E402
import samples  # noqa: E402

errors: list = []
app = MolyApp()
steps = []
notes = []
app.send_notification = lambda nid, n: notes.append(nid)      # pas de serveur de notifications ici


def step(fn):
    steps.append(fn)
    return fn


class Wait:
    def __init__(self, seconds=0.3, until=None):
        self.seconds, self.until = seconds, until


def check(cond, msg):
    if cond:
        print("✓", msg)
    else:
        errors.append("ÉCHEC : " + msg)
        print("✗", msg)


CRITICALS = []
_err_r, _err_w = os.pipe()
_err_orig = os.dup(2)
os.dup2(_err_w, 2)


def _tee():
    with os.fdopen(_err_r, "rb", 0) as f:
        for line in iter(f.readline, b""):
            os.write(_err_orig, line)
            if (b"-CRITICAL **" in line or b"-WARNING **" in line) and b"a11y" not in line:
                CRITICALS.append(line.decode("utf-8", "replace").strip())


threading.Thread(target=_tee, daemon=True).start()

shown_alerts = []
_orig_alert = uiw.alert


def _spy_alert(parent, heading, body="", responses=(("ok", "OK"),), **kw):
    shown_alerts.append((heading, responses, kw.get("callback")))
    return _orig_alert(parent, heading, body, responses, **kw)


uiw.alert = _spy_alert


def answer(response):
    """Répond à la dernière question posée (comme un clic) et la ferme."""
    heading, _r, cb = shown_alerts[-1]
    for w in Gio.Application.get_default().get_windows():
        if w.get_title() == "" and getattr(w, "get_heading", None) and w.get_heading() == heading:
            w.close()
    if cb:
        cb(response)


@step
def accueil(win):
    check(win.status_title.get_label() == tr("Prêt à analyser"), f"accueil : prêt ({win.status_title.get_label()})")
    sub = win.status_sub.get_label()
    check(tr("mise à jour automatique active") in sub and "8" in sub,
          f"accueil : date, signatures, service ({sub})")
    check(not win.update_btn.get_visible() and win.updates_row.get_visible()
          and win.updates_row.get_subtitle() == tr("Automatiques"),
          "base à jour : pas de bouton sur l'accueil, ligne « Mises à jour de la base »")
    check(not win.last_row.get_visible() and not win.schedule_row.get_visible(),
          "rien d'autre tant qu'aucune analyse n'est faite")
    win.update_database()
    yield Wait(5, until=lambda: not win._updating)
    check(not win._updating, "mise à jour faite (commande factice)")
    yield Wait(0.2)


@step
def base_ancienne(win):
    old = os.path.join(TMP, "clamav-old")
    os.makedirs(old)
    samples.make_cvd_header(os.path.join(old, "daily.cvd"), "daily", 1, 10, int(time.time()) - 86400 * 9)
    os.environ["MOLY_DB_DIR"] = old
    win.refresh_home()
    check(win.status_icon.has_css_class("warning") and "9" in win.status_title.get_label(),
          f"base vieille de 9 jours signalée ({win.status_title.get_label()})")
    check(win.update_btn.get_visible(), "base vieille : « Mettre à jour maintenant » sur l'accueil")
    features.set_enabled("db_warning", False)
    win.refresh_home()
    check(win.status_title.get_label() == tr("Prêt à analyser"), "« Base ancienne » coupée : plus signalé")
    features.set_enabled("db_warning", True)
    os.environ["MOLY_DB_DIR"] = os.path.join(TMP, "clamav")
    win.refresh_home()
    yield Wait(0.1)


@step
def analyse(win):
    win.start_scan([ENV["tree"]])
    check(win.nav.get_visible_page() is win.scan_page, "analyse : page de l'analyse")
    check(not win.scan_group.get_sensitive(), "pas de deuxième analyse pendant la première")
    yield Wait(20, until=lambda: win.scan is None)
    check(win.nav.get_visible_page() is win.results_page, "fin : page du résultat")
    check(win.results_title.get_label() == ntr("{n} menace trouvée", "{n} menaces trouvées", 5).format(n=5),
          f"5 menaces (cachées et gros fichier compris) ({win.results_title.get_label()})")
    names = sorted(os.path.basename(r.path) for r in win.threat_rows)
    check(names == sorted([".config.sh", "facture.pdf.exe", "gros.iso", "pièce jointe.doc", "x"]),
          f"menaces listées ({names})")
    check(win.all_btn.get_visible(), "« Tout mettre en quarantaine » proposé")
    check(history.last()["scanned"] == 7, f"historique : 7 fichiers ({history.last()['scanned']})")
    row = next(r for r in win.threat_rows if os.path.basename(r.path) == "facture.pdf.exe")
    row.isolate()
    check(not os.path.exists(row.path) and not row.pending, "une menace mise en quarantaine")
    row = next(r for r in win.threat_rows if os.path.basename(r.path) == "gros.iso")
    row.ask_delete()
    yield Wait(0.2)
    answer("delete")
    check(not os.path.exists(row.path) and row.state.get_label() == tr("Supprimé"), "supprimer définitivement")
    win.isolate_all()
    check(all(not r.pending for r in win.threat_rows), "tout le reste en quarantaine")
    check(len(quarantine.items()) == 4, f"quarantaine : 4 fichiers ({len(quarantine.items())})")
    check(win.quarantine_btn.has_css_class("moly-has-items"), "bouton de la quarantaine signalé")
    win.nav.pop_to_tag("home")
    yield Wait(0.2)
    win.refresh_home()
    check(win.last_row.get_visible() and ntr("{n} menace", "{n} menaces", 5).format(n=5) in win.last_row.get_subtitle(),
          f"accueil : dernière analyse ({win.last_row.get_subtitle()})")


@step
def reglages_de_clamtk(win):
    settings["scan_hidden"] = False
    settings["scan_big"] = False
    for k in ("virus", "deep", "hidden", "hidden_file", "big"):
        with open(ENV["files"][k], "wb") as fh:
            fh.write(samples.EICAR if k != "big" else b"\0" * (21 * 1024 * 1024) + samples.EICAR)
    win.start_scan([ENV["tree"]])
    yield Wait(20, until=lambda: win.scan is None)
    names = sorted(os.path.basename(r.path) for r in win.threat_rows)
    check(names == ["facture.pdf.exe", "pièce jointe.doc"], f"sans cachés ni gros fichiers ({names})")
    settings["scan_recursive"] = False
    win.start_scan([ENV["tree"]])
    yield Wait(20, until=lambda: win.scan is None)
    names = sorted(os.path.basename(r.path) for r in win.threat_rows)
    check(names == ["facture.pdf.exe"], f"sans sous-dossiers ({names})")
    for k in ("scan_hidden", "scan_big", "scan_recursive"):
        settings[k] = True


@step
def arreter(win):
    many = os.path.join(TMP, "beaucoup")
    os.makedirs(many)
    for i in range(4000):
        with open(os.path.join(many, f"f{i}"), "w") as fh:
            fh.write("x" * 200)
    win.start_scan([many])
    win.stop_scan()                   # tout de suite : clamscan lit 4000 petits fichiers en un clin d'œil
    yield Wait(20, until=lambda: win.scan is None)
    check(win.results_title.get_label() == tr("Analyse arrêtée"), f"analyse arrêtée ({win.results_title.get_label()})")
    shutil.rmtree(many)


@step
def quarantaine(win):
    win.show_quarantine()
    yield Wait(0.2)
    check(win.nav.get_visible_page() is win.quarantine_page and len(win.q_rows) == 4, "page de la quarantaine")
    item = next(i for i in quarantine.items() if i.name == "facture.pdf.exe")
    with open(item.original, "w") as fh:
        fh.write("un autre fichier")
    win._ask_restore(item)
    yield Wait(0.2)
    answer("restore")
    check(os.path.exists(os.path.join(os.path.dirname(item.original), "facture.pdf (2).exe")),
          "remis sans écraser le fichier qui a pris sa place")
    check(len(win.q_rows) == 3, "liste à jour")
    item = quarantine.items()[0]
    win._ask_delete_item(item)
    yield Wait(0.2)
    answer("delete")
    check(len(win.q_rows) == 2 and not any(i.id == item.id for i in quarantine.items()), "supprimé de la quarantaine")


@step
def historique(win):
    win.show_history()
    yield Wait(0.2)
    check(len(win.h_rows) >= 4, f"historique : {len(win.h_rows)} analyses")
    win.h_rows[-1].emit("activated")
    yield Wait(0.2)
    check(win.nav.get_visible_page() is win.results_page, "une analyse passée se rouvre")
    when = history.load()[-1]["date"]
    check(all(r.pending == (os.path.lexists(r.path) and os.lstat(r.path).st_mtime <= when + 1)
              for r in win.threat_rows), "analyse passée : actions seulement pour les fichiers encore là, inchangés")
    win.nav.pop_to_tag("home")


@step
def fichiers_non_lus(win):
    """Retour de l'utilisateur allemand : la liste des fichiers non lus était vide une fois l'analyse rouverte depuis
    « Dernière analyse » (seul leur nombre était gardé)."""
    import time
    from moly.backend import scan
    errs = [(f"/root/secret-{i}", "Permission denied") for i in range(250)]
    history.add(scan.Result(targets=["/"], started=time.time(), finished=time.time(), scanned=1000, errors=errs,
                            state="done"))
    win.nav.pop_to_tag("home")
    win.refresh_home()
    win.last_row.emit("activated")
    yield Wait(0.3)
    rows = win._error_rows
    check(win.errors_group.get_visible() and win.errors_row.get_enable_expansion() and len(rows) == 201
          and rows[0].get_title() == "/root/secret-0"
          and rows[-1].get_title() == ntr("… et {n} autre", "… et {n} autres", 50).format(n=50),
          f"dernière analyse rouverte : fichiers non lus listés ({len(rows)} lignes)")
    old = dict(history.last())
    old.pop("error_list")                       # analyse d'avant 0.1.1 : nombre seulement
    win.show_entry(old)
    yield Wait(0.2)
    check(not win._error_rows and not win.errors_row.get_enable_expansion()
          and tr("liste non gardée pour cette analyse") in win.errors_row.get_subtitle(),
          "ancienne analyse : pas de flèche vers une liste vide, et on dit pourquoi")
    win.nav.pop_to_tag("home")


@step
def programmee(win):
    log = os.path.join(TMP, "systemctl.log")
    fake = os.environ["MOLY_SYSTEMCTL"]
    os.replace(fake, fake + ".orig")            # même faux systemctl (service de mise à jour), commandes notées
    with open(fake, "w") as fh:
        fh.write(f'#!/bin/sh\necho "$@" >> {log}\nexec {fake}.orig "$@"\n')
    os.chmod(fake, 0o755)
    features.set_enabled("schedule", True)
    settings["schedule_frequency"] = "daily"
    settings["schedule_hour"] = 8
    settings["schedule_minute"] = 30
    yield Wait(3, until=lambda: schedule.installed())
    timer = open(os.path.join(schedule.unit_dir(), schedule.TIMER)).read()
    check("OnCalendar=*-*-* 08:30:00" in timer, "minuteur posé à 08:30")
    check("enable --now moly-scan.timer" in open(log).read(), "minuteur activé (systemctl --user)")
    win.refresh_home()
    check(win.schedule_row.get_visible() and "08:30" in win.schedule_row.get_subtitle(),
          f"accueil : analyse programmée ({win.schedule_row.get_subtitle()})")
    from moly.ui.preferences import PreferencesWindow
    p = PreferencesWindow(win)
    p.present()
    yield Wait(0.3)
    check(p.sched_switch.get_active() and not p.day_row.get_visible(), "Préférences : activée, quotidienne")
    settings["schedule_frequency"] = "weekly"
    yield Wait(0.2)
    check(p.day_row.get_visible(), "hebdomadaire : choix du jour")
    p.sched_switch.set_active(False)
    yield Wait(3, until=lambda: not schedule.installed())
    check(not schedule.installed(), "coupée : minuteur retiré")
    p.close()
    # analyse programmée sans fenêtre visible : quarantaine automatique, notification
    with open(ENV["files"]["virus"], "wb") as fh:
        fh.write(samples.EICAR)
    settings["schedule_folders"] = [ENV["tree"]]
    settings["schedule_action"] = "quarantine"
    win.set_visible(False)
    app.window = None                  # comme si la fenêtre était fermée
    before = len(quarantine.items())
    notes.clear()
    app.run_scheduled()
    yield Wait(20, until=lambda: app.background_scan is None)
    app.window = win
    win.present()
    check(history.last()["scheduled"] and len(quarantine.items()) > before, "programmée : menaces en quarantaine")
    check(notes == ["scan"], "programmée : notification")
    yield Wait(0.2)


@step
def depot_et_ligne_de_commande(win):
    win.nav.pop_to_tag("home")
    clean = ENV["files"]["clean"]
    f = Gio.File.new_for_path(clean)
    from gi.repository import Gdk
    win._on_drop(None, Gdk.FileList.new_from_list([f]))
    yield Wait(20, until=lambda: win.scan is None)
    check(win.results_title.get_label() == tr("Aucune menace trouvée"), "fichier déposé : analysé, rien trouvé")


@step
def chasse_decembre(win):
    """Analyse demandée pendant une autre, dossier vide, fichier changé depuis, fermeture pendant la programmée."""
    win.nav.pop_to_tag("home")
    a, b, vide = (os.path.join(TMP, x) for x in ("file-a", "file-b", "vide"))
    for d in (a, b, vide):
        os.makedirs(d)
    for d in (a, b):
        with open(os.path.join(d, "v"), "wb") as fh:
            fh.write(samples.EICAR)
    n = len(history.load())
    win.start_scan([a])
    win.start_scan([b])
    yield Wait(20, until=lambda: win.scan is None)
    yield Wait(0.3)
    check(win.scan is None and win.results_page is win.nav.get_visible_page(), "menaces de la première : restent à l'écran")
    win.nav.pop()
    yield Wait(20, until=lambda: len(history.load()) >= n + 2)
    check([e["targets"] for e in history.load()[:2]] == [[b], [a]], "analyse demandée pendant une autre : faite après")
    old = dict(history.last(), date=time.time() - 3600)
    win.show_entry(old)
    check(not win.threat_rows[0].pending, "fichier changé depuis l'analyse : pas de bouton « Supprimer »")
    win.nav.pop_to_tag("home")
    win.start_scan([vide])
    yield Wait(20, until=lambda: win.scan is None)
    check(win.results_title.get_label() == tr("Rien n'a été analysé"), f"dossier vide ({win.results_title.get_label()})")
    win.refresh_home()
    check(tr("aucune menace") not in win.last_row.get_subtitle(), "accueil : pas « aucune menace » sans rien lire")
    # fenêtre fermée pendant l'analyse programmée
    settings["schedule_action"] = "notify"
    second = uiw.MainWindow(app)
    second.start_scan([a], scheduled=True)
    second.close()
    yield Wait(20, until=lambda: history.last()["targets"] == [a])
    e = history.last()
    check(e["targets"] == [a] and e["scheduled"] and e["state"] == "done" and app.background_scan is None,
          "fenêtre fermée : l'analyse programmée va jusqu'au bout")


@step
def noms_hostiles(win):
    odd = os.path.join(ENV["tree"], "Tom & <Jerry>.exe")
    with open(odd, "wb") as fh:
        fh.write(samples.EICAR)
    win.start_scan([odd])
    yield Wait(20, until=lambda: win.scan is None)
    check(win.threat_rows and win.threat_rows[0].get_title() == "Tom & <Jerry>.exe",
          "nom « Tom & <Jerry> » affiché tel quel")


@step
def preferences(win):
    from moly.ui.preferences import PreferencesWindow
    p = PreferencesWindow(win)
    p.present()
    yield Wait(0.3)
    for name in ("general", "updates", "scan", "schedule", "features"):
        p.set_visible_page_name(name)
        yield Wait(0.1)
    # onglet Mises à jour (idée de l'utilisateur allemand) : service du système, fréquence en lecture seule
    from moly.backend import clam
    check(p.auto_row.get_active() and p.auto_row.get_sensitive() and "24" in p.checks_row.get_subtitle()
          and p.db_now.get_visible(), "Mises à jour : automatiques, 24 vérifications par jour, « maintenant »")
    p.auto_row.set_active(False)
    yield Wait(5, until=lambda: clam.auto_updates() is False and p.auto_row.get_sensitive())
    check(clam.auto_updates() is False and not p.auto_row.get_active()
          and win.updates_row.get_subtitle() == tr("Coupées"), "mises à jour automatiques coupées (service arrêté)")
    p.auto_row.set_active(True)
    yield Wait(5, until=lambda: clam.auto_updates() is True and p.auto_row.get_sensitive())
    check(clam.auto_updates() and p.auto_row.get_active() and win.updates_row.get_subtitle() == tr("Automatiques"),
          "mises à jour automatiques remises")
    p.db_now.emit("clicked")
    yield Wait(5, until=lambda: not win._updating and p.db_now.get_visible())
    check(not win._updating and p.db_now.get_visible(), "« Mettre à jour maintenant » depuis l'onglet")
    check(not win.update_btn.get_visible() and win.updates_row.get_visible(),
          "accueil : base à jour → pas de bouton, ligne « Mises à jour de la base »")
    check(set(p.feature_rows) == {f.id for f in features.FEATURES}, "toutes les fonctionnalités dans les Préférences")
    p.close()


def run_all(win):
    def driver():
        for fn in steps:
            print(f"— {fn.__name__}")
            gen = fn(win)
            if gen is not None and hasattr(gen, "__next__"):
                yield from gen
            yield Wait(0.1)

    it = driver()

    def tick():
        try:
            w = next(it)
        except StopIteration:
            app.quit()
            return False
        except Exception:
            errors.append(traceback.format_exc())
            app.quit()
            return False
        end = time.time() + w.seconds

        def waiting():
            if w.until is None and time.time() < end or w.until is not None and not w.until() \
                    and time.time() < end:
                return True
            GLib.idle_add(tick)
            return False
        GLib.timeout_add(20, waiting)
        return False

    GLib.idle_add(tick)
    return False


started = []


def on_window(_a, w):
    if not started:
        started.append(w)
        GLib.timeout_add(300, run_all, w)


app.connect("window-added", on_window)
app.run([sys.argv[0]])
shutil.rmtree(TMP, ignore_errors=True)
sys.stderr.flush()
time.sleep(0.2)
for line in CRITICALS:
    errors.append("ÉCHEC : avertissement critique de GTK / GLib : " + line)
if not started:
    errors.append("ÉCHEC : la fenêtre ne s'est jamais ouverte (exception au démarrage ?)")
print("\n".join(errors) if errors else "\nAucune erreur.")
sys.exit(1 if errors else 0)
