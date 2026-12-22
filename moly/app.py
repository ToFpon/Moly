"""Point d'entrée de Moly : une seule instance, une seule fenêtre.

`moly FICHIER|DOSSIER…` : fenêtre ouverte et analyse lancée. `moly --scheduled` (minuteur systemd de
l'utilisateur, backend/schedule.py) : analyse des dossiers choisis SANS fenêtre, notification, historique ; une
fenêtre déjà ouverte montre l'analyse.
"""

from __future__ import annotations

import os
import signal
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import APP_ID, APP_NAME, VERSION, features  # noqa: E402
from .i18n import ntr, tr  # noqa: E402
from .settings import settings  # noqa: E402

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def scan_options():
    from .backend.scan import Options
    return Options(pua=settings["scan_pua"], heuristic=settings["scan_heuristic"], hidden=settings["scan_hidden"],
                   big=settings["scan_big"], recursive=settings["scan_recursive"])


def failure_text(message: str) -> str:
    """Message d'échec d'une analyse, en clair."""
    return {"nodb": tr("Pas encore de base de signatures : « Mettre à jour maintenant », ou patientez quelques "
                       "minutes après l'installation de ClamAV"),
            "noclamscan": tr("ClamAV n'est pas installé")}.get(message, message)


def scheduled_folders() -> list[str]:
    folders = [f for f in settings["schedule_folders"] if isinstance(f, str) and f]
    return folders or [os.path.expanduser("~")]


class MolyApp(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        GLib.set_application_name(APP_NAME)
        self.window = None
        self.background_scan = None         # analyse programmée sans fenêtre
        self._schedule_pending = 0

    def do_startup(self):
        Adw.Application.do_startup(self)
        display = Gdk.Display.get_default()
        if display is not None:
            css = Gtk.CssProvider()
            css.load_from_path(os.path.join(DATA_DIR, "base.css"))
            Gtk.StyleContext.add_provider_for_display(display, css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
            Gtk.IconTheme.get_for_display(display).add_search_path(os.path.join(DATA_DIR, "icons"))
            Gtk.Window.set_default_icon_name(APP_ID)
        from .ui.preferences import apply_theme
        apply_theme()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, lambda: (self.quit(), False)[1])
        for name, cb, accels in (("preferences", self._prefs, ["<Control>comma"]),
                                 ("about", self._about, []),
                                 ("show", self.show_window, []),
                                 ("quit", self._quit, ["<Control>q"])):
            a = Gio.SimpleAction.new(name, None)
            a.connect("activate", lambda _a, _p, cb=cb: cb())
            self.add_action(a)
            if accels:
                self.set_accels_for_action(f"app.{name}", accels)
        settings.connect(self._on_setting)

    # ------------------------------------------------------------------ ligne de commande
    def do_command_line(self, cmdline):
        args = cmdline.get_arguments()[1:]
        cwd = cmdline.get_cwd() or os.path.expanduser("~")
        if "--scheduled" in args:
            self.run_scheduled()
            return 0
        paths = [a if os.path.isabs(a) else os.path.join(cwd, a) for a in args if not a.startswith("-")]
        win = self.show_window()
        if paths:
            win.start_scan(paths)
        return 0

    def do_activate(self):
        self.show_window()

    def show_window(self):
        if self.window is None:
            from .ui.window import MainWindow
            self.window = MainWindow(self)
            self.window.connect("destroy", lambda *_: setattr(self, "window", None))
        self.window.present()
        return self.window

    # ------------------------------------------------------------------ analyse programmée
    def run_scheduled(self):
        if self.window is not None:
            self.window.start_scan(scheduled_folders(), scheduled=True)
            return
        if self.background_scan is not None:
            return
        from .backend.scan import Scan
        self.hold()
        self.background_scan = Scan(scheduled_folders(), scan_options(),
                                    on_done=lambda s: GLib.idle_add(self._scheduled_done, s))
        self.background_scan.start()

    def adopt_scan(self, s):
        """Fenêtre fermée pendant une analyse programmée : elle continue sans fenêtre."""
        self.hold()
        self.background_scan = s
        s.on_progress = s.on_threat = None
        s.on_done = lambda s: GLib.idle_add(self._scheduled_done, s)
        if s.wait(0):
            GLib.idle_add(self._scheduled_done, s)        # finie juste avant

    def do_shutdown(self):
        # session fermée, « Quitter » : clamscan a son propre groupe, il continuait seul
        for s in (self.background_scan, getattr(self.window, "scan", None)):
            if s is not None:
                s.cancel()
        Adw.Application.do_shutdown(self)

    def _scheduled_done(self, s):
        if s is not self.background_scan:
            return False
        self.background_scan = None
        self.finish_scan(s, scheduled=True)
        self.release()
        return False

    def finish_scan(self, s, scheduled: bool = False, window_active: bool = False):
        """Fin d'une analyse (fenêtre ou programmée) : quarantaine automatique si voulue, historique,
        notification."""
        from .backend import history, quarantine
        r = s.result
        isolated = 0
        if scheduled and settings["schedule_action"] == "quarantine":
            for t in list(r.threats):
                try:
                    quarantine.isolate(t.path, t.name)
                    isolated += 1
                except OSError:
                    pass
        entry = history.add(r, scheduled=scheduled)
        entry["isolated"] = isolated
        if features.enabled("notify") and (r.threats or not window_active) and r.state in ("done", "failed"):
            self.notify_result(r, isolated)
        return entry

    def notify_result(self, r, isolated: int = 0):
        n = len(r.threats)
        if r.state == "failed" and not n:
            title, body = tr("L'analyse a échoué"), failure_text(r.message)
        elif n:                             # même si l'analyse s'est mal finie : c'est ce qui compte
            title = ntr("{n} menace trouvée", "{n} menaces trouvées", n).format(n=n)
            body = (ntr("{n} fichier mis en quarantaine", "{n} fichiers mis en quarantaine", isolated)
                    .format(n=isolated) if isolated else tr("Ouvrez Moly pour décider quoi en faire"))
        elif not r.scanned:
            title, body = tr("Rien n'a été analysé"), ""
        else:
            title = tr("Aucune menace trouvée")
            body = ntr("{n} fichier analysé", "{n} fichiers analysés", r.scanned).format(n=r.scanned)
        note = Gio.Notification.new(title)
        note.set_body(body)
        note.set_icon(Gio.ThemedIcon.new(APP_ID))
        note.set_default_action("app.show")
        if n:
            note.set_priority(Gio.NotificationPriority.HIGH)
        self.send_notification("scan", note)

    # ------------------------------------------------------------------ programmation suivie
    def _on_setting(self, key, _value):
        if key.startswith("schedule_") or key == "features":
            if self._schedule_pending:
                GLib.source_remove(self._schedule_pending)
            self._schedule_pending = GLib.timeout_add(400, self.sync_schedule)

    def sync_schedule(self):
        """Minuteur posé / mis à jour / retiré d'après les réglages. Renvoie None ou le message d'erreur."""
        self._schedule_pending = 0
        from .backend import schedule
        if features.enabled("schedule") and not features.blocked("schedule"):
            err = schedule.enable(settings["schedule_frequency"], settings["schedule_weekday"],
                                  settings["schedule_hour"], settings["schedule_minute"])
        else:
            err = schedule.disable() if schedule.installed() else None
        if err and self.window is not None:
            from .ui.common import toast
            toast(self.window, tr("Analyse programmée : {msg}").format(msg=err))
        if self.window is not None:
            self.window.refresh_home()
        return False

    # ------------------------------------------------------------------
    def _quit(self):
        if self.window is not None:
            self.window.close()
        self.quit()

    def _prefs(self):
        from .ui.preferences import PreferencesWindow
        PreferencesWindow(self.window).present()

    def _about(self):
        about = Adw.AboutWindow(
            transient_for=self.window, application_name=APP_NAME, application_icon=APP_ID, version=VERSION,
            developer_name="Tof", license_type=Gtk.License.GPL_3_0,
            comments=tr("Analyse antivirus simple, avec ClamAV"),
            website="https://github.com/ToFpon/Moly", issue_url="https://github.com/ToFpon/Moly/issues")
        about.add_credit_section(tr("Moteur"), ["ClamAV https://www.clamav.net"])
        about.add_credit_section(tr("Idée"), ["ClamTK https://github.com/dave-theunsub/clamtk"])
        about.add_credit_section(tr("Remerciements"), ["Ponce De Leon https://forum.zorin.com/u/Ponce-De-Leon"])
        about.present()


def _process_name(name: str):
    """Nom du processus : « moly » dans le Moniteur système, ps, killall (repris d'Odysseus)."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(15, ctypes.c_char_p(name.encode()[:15]), 0, 0, 0)     # 15 = PR_SET_NAME
    except (OSError, AttributeError):
        pass


def main(argv=None) -> int:
    if "--version" in (argv or sys.argv[1:]):
        print(f"{APP_NAME} {VERSION}")
        return 0
    _process_name("moly")
    GLib.set_prgname(APP_ID)
    return MolyApp().run(argv if argv is not None else sys.argv)
