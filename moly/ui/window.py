"""Fenêtre de Moly : accueil (état de la protection, analyser), analyse en cours, résultats, quarantaine,
historique. Adw.NavigationView : chaque écran est une page, « ← » revient à l'accueil."""

from __future__ import annotations

import os
import time
from typing import Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from .. import features  # noqa: E402
from ..backend import clam, history, quarantine  # noqa: E402
from ..backend.scan import Scan  # noqa: E402
from ..i18n import LANGUAGE, ntr, tr  # noqa: E402
from ..settings import settings  # noqa: E402
from .common import alert, shown, toast  # noqa: E402

OLD_DAYS = 3


def when(ts: float) -> str:
    """« aujourd'hui à 14:05 », « hier à 09:12 », « 3 décembre 2026 à 18:40 »."""
    if not ts:
        return "—"
    t = time.localtime(ts)
    today = time.localtime()
    hm = time.strftime("%H:%M", t)
    days = (time.mktime(today[:3] + (0, 0, 0, 0, 0, -1)) - time.mktime(t[:3] + (0, 0, 0, 0, 0, -1))) / 86400
    if round(days) == 0:
        return tr("aujourd'hui à {time}").format(time=hm)
    if round(days) == 1:
        return tr("hier à {time}").format(time=hm)
    months = [tr("janvier"), tr("février"), tr("mars"), tr("avril"), tr("mai"), tr("juin"), tr("juillet"),
              tr("août"), tr("septembre"), tr("octobre"), tr("novembre"), tr("décembre")]
    return tr("le {day} {month} {year} à {time}").format(day=t.tm_mday, month=months[t.tm_mon - 1], year=t.tm_year,
                                                     time=hm)


def number(n: int) -> str:
    text = f"{n:,}"
    # espace fine INSÉCABLE en français : « 8 727 041 » ne se coupe plus en fin de ligne
    return text.replace(",", "\u202f" if LANGUAGE == "fr" else ("." if LANGUAGE == "de" else ","))


def weekday_names() -> list[str]:
    return [tr("lundi"), tr("mardi"), tr("mercredi"), tr("jeudi"), tr("vendredi"), tr("samedi"), tr("dimanche")]


def schedule_text() -> str:
    hm = f"{settings['schedule_hour']:02d}:{settings['schedule_minute']:02d}"
    if settings["schedule_frequency"] == "daily":
        return tr("Chaque jour à {time}").format(time=hm)
    return tr("Chaque {day} à {time}").format(day=weekday_names()[settings["schedule_weekday"] % 7], time=hm)


def place_name(path: str) -> str:
    home = os.path.expanduser("~")
    if path == home:
        return tr("Dossier personnel")
    if path.startswith(home + "/"):
        return "~/" + os.path.relpath(path, home)
    return path


def row_title(row: Adw.PreferencesRow, text: str):
    """Titre en texte brut : un nom de fichier « Tom & Jerry » s'affichait vide (balisage)."""
    row.set_use_markup(False)
    row.set_title(shown(text))


def _mtime(path: str) -> float:
    try:
        return os.lstat(path).st_mtime
    except OSError:
        return 0.0


def entry_text(entry: dict) -> str:
    """« 2 menaces », « échec », « arrêtée », « aucune menace »…"""
    n = len(entry.get("threats") or [])
    if n:
        return ntr("{n} menace", "{n} menaces", n).format(n=n)
    return {"failed": tr("échec"), "cancelled": tr("arrêtée")}.get(
        entry.get("state"), tr("aucune menace") if entry.get("scanned") else tr("rien n'a été analysé"))


class ThreatRow(Adw.ActionRow):
    def __init__(self, window: "MainWindow", path: str, name: str, date: float = 0):
        super().__init__()
        self.window, self.path, self.threat = window, path, name
        row_title(self, os.path.basename(path))
        self.set_subtitle(shown(f"{name}\n{place_name(os.path.dirname(path))}"))
        self.set_subtitle_lines(3)
        self.add_prefix(Gtk.Image(icon_name="dialog-warning-symbolic", css_classes=["error"]))
        self.state = Gtk.Label(css_classes=["dim-label"], visible=False)
        self.add_suffix(self.state)
        self.isolate_btn = Gtk.Button(label=tr("Quarantaine"), valign=Gtk.Align.CENTER,
                                      tooltip_text=tr("Mettre à l'écart, sans droits ; on peut l'en ressortir"),
                                      css_classes=["pill", "moly-small-pill"])
        self.isolate_btn.connect("clicked", lambda *_: self.isolate())
        self.add_suffix(self.isolate_btn)
        self.delete_btn = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER,
                                     tooltip_text=tr("Supprimer définitivement…"), css_classes=["flat"])
        self.delete_btn.connect("clicked", lambda *_: self.ask_delete())
        self.add_suffix(self.delete_btn)
        if not os.path.lexists(path):
            self.done(tr("Plus là"))
        elif date and _mtime(path) > date + 1:
            # rouvert depuis l'historique : ce n'est plus le fichier reconnu, pas de bouton pour le supprimer
            self.done(tr("Modifié depuis"))

    def done(self, text: str):
        self.state.set_label(text)
        self.state.set_visible(True)
        self.isolate_btn.set_visible(False)
        self.delete_btn.set_visible(False)

    @property
    def pending(self) -> bool:
        return self.isolate_btn.get_visible()

    def isolate(self, quiet: bool = False) -> bool:
        try:
            quarantine.isolate(self.path, self.threat)
        except OSError as e:
            if not quiet:
                alert(self, tr("Impossible de mettre en quarantaine"), shown(str(e)))
            return False
        self.done(tr("En quarantaine"))
        self.window.refresh_quarantine_button()
        return True

    def ask_delete(self):
        def answer(r):
            if r != "delete":
                return
            try:
                os.unlink(self.path)
            except OSError as e:
                alert(self, tr("Impossible de supprimer"), shown(str(e)))
                return
            self.done(tr("Supprimé"))
        alert(self, tr("Supprimer définitivement « {name} » ?").format(name=shown(os.path.basename(self.path))),
              tr("Le fichier ne passe pas par la corbeille : il ne pourra pas être récupéré."),
              (("cancel", tr("Annuler")), ("delete", tr("Supprimer"))), default="cancel", destructive="delete",
              callback=answer)


class MainWindow(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Moly")
        self.app = app
        self.set_default_size(settings["window_width"], settings["window_height"])
        self.set_size_request(360, 420)
        if settings["window_maximized"]:
            self.maximize()
        self.connect("close-request", self._on_close)
        self.scan: Optional[Scan] = None
        self.scan_scheduled = False
        self._next: list = []             # analyses demandées pendant une autre : (chemins, programmée)
        self._updating = False
        self.toast_overlay = Adw.ToastOverlay()
        self.nav = Adw.NavigationView()
        self.toast_overlay.set_child(self.nav)
        self.set_content(self.toast_overlay)
        self._build_home()
        self._build_scan_page()
        self._build_results_page()
        self._build_quarantine_page()
        self._build_history_page()
        self.nav.add(self.home_page)
        self.nav.connect("popped", lambda *_: GLib.idle_add(self._start_next))
        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("drop", self._on_drop)
        self.add_controller(drop)
        keys = Gtk.ShortcutController()
        for accel, cb in (("<Control>o", self.choose_files), ("<Control><Shift>o", self.choose_folder)):
            keys.add_shortcut(Gtk.Shortcut(trigger=Gtk.ShortcutTrigger.parse_string(accel),
                                           action=Gtk.CallbackAction.new(lambda *_a, cb=cb: (cb(), True)[1])))
        self.add_controller(keys)
        self.refresh_home()
        self._timer = GLib.timeout_add_seconds(30, self._periodic)

    # ------------------------------------------------------------------ accueil
    def _header(self, page_title: str = "", home: bool = False) -> Adw.HeaderBar:
        hb = Adw.HeaderBar()
        if home:
            q = Gtk.Button(icon_name="moly-quarantine-symbolic", tooltip_text=tr("Quarantaine"))
            q.connect("clicked", lambda *_: self.show_quarantine())
            hb.pack_start(q)
            self.quarantine_btn = q
            h = Gtk.Button(icon_name="document-open-recent-symbolic", tooltip_text=tr("Historique"))
            h.connect("clicked", lambda *_: self.show_history())
            hb.pack_start(h)
            menu = Gio.Menu()
            menu.append(tr("Préférences"), "app.preferences")
            menu.append(tr("À propos de Moly"), "app.about")
            hb.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu,
                                       tooltip_text=tr("Menu principal")))
        return hb

    def _page(self, title: str, tag: str, content: Gtk.Widget, home: bool = False) -> Adw.NavigationPage:
        tv = Adw.ToolbarView()
        tv.add_top_bar(self._header(title, home))
        tv.set_content(content)
        return Adw.NavigationPage(title=title, tag=tag, child=tv)

    def _scrolled(self, box: Gtk.Widget) -> Gtk.ScrolledWindow:
        clamp = Adw.Clamp(maximum_size=620, child=box, margin_start=12, margin_end=12)
        return Gtk.ScrolledWindow(child=clamp, hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)

    def _build_home(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24, margin_top=18, margin_bottom=24)
        head = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, halign=Gtk.Align.CENTER)
        self.status_icon = Gtk.Image(pixel_size=96, css_classes=["moly-status"])
        head.append(self.status_icon)
        self.status_title = Gtk.Label(css_classes=["title-2"], wrap=True, justify=Gtk.Justification.CENTER)
        head.append(self.status_title)
        self.status_sub = Gtk.Label(css_classes=["dim-label"], wrap=True, justify=Gtk.Justification.CENTER)
        head.append(self.status_sub)
        self.update_btn = Gtk.Button(label=tr("Mettre à jour maintenant"), halign=Gtk.Align.CENTER,
                                     css_classes=["pill"], margin_top=6)
        self.update_btn.connect("clicked", lambda *_: self.update_database())
        head.append(self.update_btn)
        self.update_spinner = Gtk.Spinner(visible=False, halign=Gtk.Align.CENTER)
        head.append(self.update_spinner)
        box.append(head)

        group = Adw.PreferencesGroup(title=tr("Analyser"))
        for title, sub, icon, cb in (
                (tr("Des fichiers…"), tr("Ctrl+O"), "document-open-symbolic", self.choose_files),
                (tr("Un dossier…"), tr("Ctrl+Maj+O"), "folder-open-symbolic", self.choose_folder),
                (tr("Le dossier personnel"), place_name(os.path.expanduser("~")), "user-home-symbolic",
                 lambda: self.start_scan([os.path.expanduser("~")])),
                (tr("Les téléchargements"), "", "folder-download-symbolic",
                 lambda: self.start_scan([self._downloads()]))):
            row = Adw.ActionRow(title=title, activatable=True)
            row.set_use_markup(False)
            row.set_subtitle(shown(sub))
            row.add_prefix(Gtk.Image(icon_name=icon))
            row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            row.connect("activated", lambda *_a, cb=cb: cb())
            if title == tr("Les téléchargements"):
                row.set_subtitle(shown(place_name(self._downloads())))
            group.add(row)
        self.scan_group = group
        box.append(group)
        hint = Gtk.Label(label=tr("Vous pouvez aussi déposer des fichiers ou des dossiers sur cette fenêtre"),
                         css_classes=["dim-label", "caption"], wrap=True)
        box.append(hint)

        self.info_group = Adw.PreferencesGroup()
        self.last_row = Adw.ActionRow(title=tr("Dernière analyse"), activatable=True)
        self.last_row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        self.last_row.connect("activated", lambda *_: self.show_entry(history.last()))
        self.info_group.add(self.last_row)
        self.schedule_row = Adw.ActionRow(title=tr("Analyse programmée"), activatable=True)
        self.schedule_row.set_use_markup(False)             # dossier « Tom & Léa » : sous-titre vide
        self.schedule_row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        self.schedule_row.connect("activated", lambda *_: self._open_prefs("schedule"))
        self.info_group.add(self.schedule_row)
        self.updates_row = Adw.ActionRow(title=tr("Mises à jour de la base"), activatable=True)
        self.updates_row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        self.updates_row.connect("activated", lambda *_: self._open_prefs("updates"))
        self.info_group.add(self.updates_row)
        box.append(self.info_group)
        self.home_page = self._page("Moly", "home", self._scrolled(box), home=True)

    @staticmethod
    def _downloads() -> str:
        return GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD) or os.path.expanduser("~/Downloads")

    def _open_prefs(self, page: str = ""):
        from .preferences import PreferencesWindow
        w = PreferencesWindow(self)
        if page:
            w.set_visible_page_name(page)
        w.present()

    def _periodic(self):
        if self.scan is None:
            self.refresh_home()
        return True

    def refresh_home(self):
        info = clam.db_info()
        state = clam.service_state()
        have_scan = clam.clamscan() is not None
        age = info.age_days()
        if not have_scan:
            icon, title = "dialog-error-symbolic", tr("ClamAV n'est pas installé")
            sub = tr("Installez-le avec : sudo apt install clamav clamav-freshclam")
            cls = "error"
        elif not info.present and not clam.extra_database():
            icon, title = "dialog-warning-symbolic", tr("Pas encore de base de signatures")
            sub = tr("Elle se télécharge au premier démarrage du service de mise à jour ; « Mettre à jour "
                     "maintenant » le lance tout de suite")
            cls = "warning"
        elif info.present and age > OLD_DAYS and features.enabled("db_warning"):
            icon = "dialog-warning-symbolic"
            title = ntr("Base vieille de {n} jour", "Base vieille de {n} jours", int(age)).format(n=int(age))
            sub = tr("Les nouvelles menaces ne sont pas reconnues ; vérifiez votre connexion ou mettez à jour")
            cls = "warning"
        else:
            icon, title, cls = "moly-shield-symbolic", tr("Prêt à analyser"), "success"
            sub = ""
        parts = []
        if info.present:
            parts.append(tr("Base mise à jour {date}").format(date=when(info.updated)))
            parts.append(ntr("{n} signature", "{n} signatures", info.signatures).format(n=number(info.signatures)))
        if have_scan and info.present:
            parts.append(tr("mise à jour automatique active") if state == "active"
                         else tr("mise à jour automatique arrêtée") if state != "absent"
                         else tr("pas de mise à jour automatique"))
        self.status_icon.set_from_icon_name(icon)
        for c in ("success", "warning", "error"):
            self.status_icon.remove_css_class(c)
        self.status_icon.add_css_class(cls)
        self.status_title.set_label(title)
        self.status_sub.set_label(sub + ("\n" if sub and parts else "") + " · ".join(parts))
        # bouton sur l'accueil seulement quand la base pose problème (absente, vieille) ; sinon dans Préférences →
        # Mises à jour (idée de l'utilisateur allemand), l'état de la base reste ici en une ligne
        problem = cls == "warning"
        self.update_btn.set_visible(problem and have_scan and clam.update_command() is not None
                                    and not self._updating)
        auto = clam.auto_updates() if have_scan else None
        self.updates_row.set_visible(have_scan)
        self.updates_row.set_subtitle(tr("Automatiques") if auto else tr("Coupées") if auto is False
                                      else tr("Pas de service de mise à jour"))
        self.scan_group.set_sensitive(have_scan and self.scan is None)
        last = history.last()
        self.last_row.set_visible(last is not None)
        if last:
            self.last_row.set_subtitle(shown(f"{when(last.get('date', 0))} · {entry_text(last)}"))
        on = features.enabled("schedule") and not features.blocked("schedule")
        self.schedule_row.set_visible(on)
        if on:
            self.schedule_row.set_subtitle(shown(schedule_text() + " · " +
                                                 ", ".join(place_name(p) for p in self._schedule_folders())))
        self.info_group.set_visible(self.last_row.get_visible() or on or self.updates_row.get_visible())
        self.refresh_quarantine_button()

    @staticmethod
    def _schedule_folders() -> list:
        from ..app import scheduled_folders
        return scheduled_folders()

    def refresh_quarantine_button(self):
        n = len(quarantine.items())
        btn = getattr(self, "quarantine_btn", None)
        if btn is not None:
            btn.set_tooltip_text(tr("Quarantaine") + (f" ({n})" if n else ""))
            if n:
                btn.add_css_class("moly-has-items")
            else:
                btn.remove_css_class("moly-has-items")

    # ------------------------------------------------------------------ mise à jour de la base
    def update_database(self, done_cb=None, done=None):
        done_cb = done_cb or done
        if self._updating:
            return
        self._updating = True
        self.update_btn.set_visible(False)
        self.update_spinner.set_visible(True)
        self.update_spinner.start()
        before = clam.db_info().daily_version

        def work():
            ok, msg = clam.run_update()
            GLib.idle_add(done, ok, msg)

        def done(ok, msg):
            self._updating = False
            self.update_spinner.stop()
            self.update_spinner.set_visible(False)
            self.refresh_home()
            after = clam.db_info().daily_version
            if ok:
                toast(self, tr("Base à jour") if after == before else tr("Base mise à jour"))
            elif msg != "cancelled":
                alert(self, tr("La mise à jour a échoué"), shown(msg))
            if done_cb is not None:
                done_cb()
            return False
        import threading
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------ choisir
    def choose_files(self):
        if self.scan is not None:
            return
        d = Gtk.FileDialog(title=tr("Fichiers à analyser"))
        d.open_multiple(self, None, lambda dlg, res: self._picked(dlg.open_multiple_finish, res))

    def choose_folder(self):
        if self.scan is not None:
            return
        d = Gtk.FileDialog(title=tr("Dossier à analyser"))
        d.select_folder(self, None, lambda dlg, res: self._picked(dlg.select_folder_finish, res))

    def _picked(self, finish, res):
        try:
            got = finish(res)
        except GLib.Error:
            return
        files = [got] if isinstance(got, Gio.File) else [got.get_item(i) for i in range(got.get_n_items())]
        paths = [f.get_path() for f in files if f is not None and f.get_path()]
        if paths:
            self.start_scan(paths)

    def _on_drop(self, _target, value, *_):
        paths = [f.get_path() for f in value.get_files() if f.get_path()]
        if paths and self.scan is None:
            self.start_scan(paths)
            return True
        return False

    # ------------------------------------------------------------------ analyse
    def _build_scan_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=48, margin_bottom=24,
                      valign=Gtk.Align.CENTER, vexpand=True)
        self.scan_spinner = Gtk.Spinner(width_request=48, height_request=48, halign=Gtk.Align.CENTER)
        box.append(self.scan_spinner)
        self.scan_title = Gtk.Label(css_classes=["title-2"], wrap=True, justify=Gtk.Justification.CENTER)
        box.append(self.scan_title)
        self.scan_targets = Gtk.Label(css_classes=["dim-label"], wrap=True, justify=Gtk.Justification.CENTER)
        box.append(self.scan_targets)
        self.progress = Gtk.ProgressBar(margin_top=12)
        box.append(self.progress)
        self.scan_count = Gtk.Label(css_classes=["numeric"])
        box.append(self.scan_count)
        self.scan_file = Gtk.Label(css_classes=["dim-label", "caption"], ellipsize=3, max_width_chars=60)
        box.append(self.scan_file)
        self.scan_found = Gtk.Label(css_classes=["error", "heading"], visible=False)
        box.append(self.scan_found)
        self.stop_btn = Gtk.Button(label=tr("Arrêter"), halign=Gtk.Align.CENTER, css_classes=["pill"],
                                   margin_top=12)
        self.stop_btn.connect("clicked", lambda *_: self.stop_scan())
        box.append(self.stop_btn)
        self.scan_page = self._page(tr("Analyse"), "scan", self._scrolled(box))
        self.scan_page.set_can_pop(False)

    def _start_next(self):
        """Analyse mise en attente : lancée quand les menaces de la précédente ne sont plus à l'écran."""
        if self._next and self.scan is None and not (
                self.nav.get_visible_page() is self.results_page and any(r.pending for r in self.threat_rows)):
            self.start_scan(*self._next.pop(0))
        return False

    def start_scan(self, paths: list, scheduled: bool = False):
        if self.scan is not None:
            # « Analyser avec Moly » ou l'analyse programmée pendant une autre : elle était perdue sans un mot
            if (paths, scheduled) not in self._next:
                self._next.append((paths, scheduled))
            toast(self, tr("Une analyse est en cours : celle-ci suivra"))
            return
        from ..app import scan_options
        self.scan_scheduled = scheduled
        self.scan = Scan(paths, scan_options(),
                         on_progress=lambda s: GLib.idle_add(self._progress, s),
                         on_done=lambda s: GLib.idle_add(self._done, s))
        self.scan_title.set_label(tr("Analyse programmée") if scheduled else tr("Analyse en cours"))
        self.scan_targets.set_label(shown(", ".join(place_name(p) for p in self.scan.targets)))
        self.progress.set_fraction(0)
        self.scan_count.set_label(tr("Chargement des signatures…"))
        self.scan_file.set_label("")
        self.scan_found.set_visible(False)
        self.stop_btn.set_sensitive(True)
        self.scan_spinner.start()
        self.nav.pop_to_tag("home")
        self.nav.push(self.scan_page)
        self.scan_group.set_sensitive(False)
        self.scan.start()

    def _progress(self, s):
        if s is not self.scan:
            return False
        r = s.result
        if s.loading:
            self.scan_count.set_label(tr("Chargement des signatures…"))
            self.progress.pulse()
        else:
            if s.total:
                self.progress.set_fraction(s.fraction)
                self.scan_count.set_label(tr("{done} sur {total} fichiers").format(done=number(r.scanned),
                                                                                    total=number(s.total)))
            else:
                self.progress.pulse()
                self.scan_count.set_label(ntr("{n} fichier", "{n} fichiers", r.scanned).format(n=number(r.scanned)))
            self.scan_file.set_label(shown(s.current))
        n = len(r.threats)
        self.scan_found.set_visible(bool(n))
        self.scan_found.set_label(ntr("{n} menace trouvée", "{n} menaces trouvées", n).format(n=n))
        return False

    def stop_scan(self):
        if self.scan is not None:
            self.stop_btn.set_sensitive(False)
            self.scan.cancel()

    def _done(self, s):
        if s is not self.scan:
            return False
        self.scan = None
        self.scan_spinner.stop()
        self.scan_group.set_sensitive(True)
        entry = self.app.finish_scan(s, scheduled=self.scan_scheduled, window_active=self.is_active())
        self.scan_page.set_can_pop(True)          # sinon la page de l'analyse ne se laisse pas retirer
        self.show_entry(entry, result=s.result)
        self.scan_page.set_can_pop(False)
        self.refresh_home()
        self._start_next()
        return False

    # ------------------------------------------------------------------ résultats
    def _build_results_page(self):
        self.results_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18, margin_top=12,
                                   margin_bottom=24)
        head = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, halign=Gtk.Align.CENTER, margin_top=12)
        self.results_icon = Gtk.Image(pixel_size=96, css_classes=["moly-status"])
        head.append(self.results_icon)
        self.results_title = Gtk.Label(css_classes=["title-2"], wrap=True, justify=Gtk.Justification.CENTER)
        head.append(self.results_title)
        self.results_desc = Gtk.Label(css_classes=["dim-label"], wrap=True, justify=Gtk.Justification.CENTER)
        head.append(self.results_desc)
        self.results_box.append(head)
        self.all_btn = Gtk.Button(label=tr("Tout mettre en quarantaine"), halign=Gtk.Align.CENTER,
                                  css_classes=["pill", "suggested-action"])
        self.all_btn.connect("clicked", lambda *_: self.isolate_all())
        self.results_box.append(self.all_btn)
        self.threats_group = Adw.PreferencesGroup(title=tr("Menaces"))
        self.results_box.append(self.threats_group)
        self.errors_group = Adw.PreferencesGroup()
        self.errors_row = Adw.ExpanderRow(title=tr("Fichiers non lus"))
        self.errors_group.add(self.errors_row)
        self.results_box.append(self.errors_group)
        self.results_page = self._page(tr("Résultat"), "results", self._scrolled(self.results_box))
        self.threat_rows: list = []
        self._error_rows: list = []

    def show_entry(self, entry: Optional[dict], result=None):
        if not entry:
            return
        for row in self.threat_rows:
            self.threats_group.remove(row)
        self.threat_rows = []
        for row in self._error_rows:
            self.errors_row.remove(row)
        self._error_rows = []
        threats = entry.get("threats") or []
        state = entry.get("state")
        n = len(threats)
        if state == "failed":
            icon, title, cls = "dialog-error-symbolic", tr("L'analyse a échoué"), "error"
        elif n:
            icon, cls = "dialog-warning-symbolic", "error"
            title = ntr("{n} menace trouvée", "{n} menaces trouvées", n).format(n=n)
        elif state == "cancelled":
            icon, title, cls = "process-stop-symbolic", tr("Analyse arrêtée"), "warning"
        elif not entry.get("scanned"):
            icon, title, cls = "dialog-warning-symbolic", tr("Rien n'a été analysé"), "warning"
        else:
            icon, title, cls = "moly-shield-symbolic", tr("Aucune menace trouvée"), "success"
        self.results_icon.set_from_icon_name(icon)
        for c in ("success", "warning", "error"):
            self.results_icon.remove_css_class(c)
        self.results_icon.add_css_class(cls)
        self.results_title.set_label(title)
        desc = [ntr("{n} fichier analysé", "{n} fichiers analysés", entry.get("scanned", 0))
                .format(n=number(entry.get("scanned", 0))), when(entry.get("date", 0))]
        if entry.get("isolated"):
            desc.append(ntr("{n} mis en quarantaine automatiquement", "{n} mis en quarantaine automatiquement",
                            entry["isolated"]).format(n=entry["isolated"]))
        if state == "failed" and entry.get("message"):
            from ..app import failure_text
            desc.append(failure_text(entry["message"]))
        self.results_desc.set_label(shown(" · ".join(desc)))
        for t in threats:
            row = ThreatRow(self, t.get("path", ""), t.get("name", ""), entry.get("date", 0))
            self.threats_group.add(row)
            self.threat_rows.append(row)
        self.threats_group.set_visible(bool(threats))
        self.all_btn.set_visible(sum(1 for r in self.threat_rows if r.pending) > 1)
        if result is not None:
            errors = list(result.errors)
        else:                                   # liste gardée dans l'historique (avant 0.1.1 : rien)
            errors = [tuple(e) for e in entry.get("error_list") or []
                      if isinstance(e, (list, tuple)) and len(e) == 2]
        count = entry.get("errors", 0) or len(errors)
        self.errors_group.set_visible(bool(count))
        sub = ntr("{n} fichier illisible ou absent", "{n} fichiers illisibles ou absents", count).format(n=count)
        if count and not errors:
            sub += " · " + tr("liste non gardée pour cette analyse")
        self.errors_row.set_subtitle(sub)
        self.errors_row.set_enable_expansion(bool(errors))
        self.errors_row.set_expanded(False)
        shown_errors = errors[:history.ERRORS_KEPT]
        for path, msg in shown_errors:
            if msg == "toobig":
                msg = tr("Plus de 2 Go : ClamAV ne sait pas lire un fichier aussi gros")
            r = Adw.ActionRow()
            row_title(r, path)
            r.set_subtitle(shown(msg))
            self.errors_row.add_row(r)
            self._error_rows.append(r)
        if count > len(shown_errors) and shown_errors:
            more = count - len(shown_errors)
            r = Adw.ActionRow(title=ntr("… et {n} autre", "… et {n} autres", more).format(n=number(more)))
            r.add_css_class("dim-label")
            self.errors_row.add_row(r)
            self._error_rows.append(r)
        if self.nav.get_visible_page() is not self.results_page:
            self.nav.pop_to_tag("home")
            self.nav.push(self.results_page)

    def isolate_all(self):
        failed = [r for r in self.threat_rows if r.pending and not r.isolate(quiet=True)]
        self.all_btn.set_visible(False)
        if failed:
            alert(self, ntr("{n} fichier n'a pas pu être mis en quarantaine",
                            "{n} fichiers n'ont pas pu être mis en quarantaine", len(failed)).format(n=len(failed)),
                  "\n".join(shown(r.path) for r in failed[:10]))
        else:
            toast(self, tr("Menaces mises en quarantaine"))

    # ------------------------------------------------------------------ quarantaine
    def _build_quarantine_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18, margin_top=12, margin_bottom=24)
        self.q_empty = Adw.StatusPage(icon_name="moly-quarantine-symbolic", title=tr("Quarantaine vide"),
                                      description=tr("Les fichiers dangereux mis à l'écart apparaîtront ici"),
                                      css_classes=["compact"])
        box.append(self.q_empty)
        self.q_group = Adw.PreferencesGroup(
            description=tr("Ces fichiers sont rangés sans aucun droit : ils ne peuvent ni s'ouvrir ni s'exécuter"))
        box.append(self.q_group)
        self.q_rows: list = []
        self.quarantine_page = self._page(tr("Quarantaine"), "quarantine", self._scrolled(box))

    def show_quarantine(self):
        self.fill_quarantine()
        if self.nav.get_visible_page() is not self.quarantine_page:
            self.nav.pop_to_tag("home")
            self.nav.push(self.quarantine_page)

    def fill_quarantine(self):
        for r in self.q_rows:
            self.q_group.remove(r)
        self.q_rows = []
        items = quarantine.items()
        for item in items:
            row = Adw.ActionRow(subtitle_lines=3)
            row_title(row, item.name)
            row.set_subtitle(shown(f"{item.threat}\n{place_name(os.path.dirname(item.original))} · {when(item.date)}"))
            restore = Gtk.Button(label=tr("Remettre"), valign=Gtk.Align.CENTER, css_classes=["pill", "moly-small-pill"],
                                 tooltip_text=tr("Remettre le fichier à sa place d'origine"))
            restore.connect("clicked", lambda *_a, it=item: self._ask_restore(it))
            row.add_suffix(restore)
            delete = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                                tooltip_text=tr("Supprimer définitivement…"))
            delete.connect("clicked", lambda *_a, it=item: self._ask_delete_item(it))
            row.add_suffix(delete)
            self.q_group.add(row)
            self.q_rows.append(row)
        self.q_group.set_visible(bool(items))
        self.q_empty.set_visible(not items)
        self.refresh_quarantine_button()

    def _ask_restore(self, item):
        def answer(r):
            if r != "restore":
                return
            try:
                where = quarantine.restore(item)
            except OSError as e:
                alert(self, tr("Impossible de remettre le fichier"), shown(str(e)))
                return
            toast(self, tr("Remis : {path}").format(path=shown(where)))
            self.fill_quarantine()
        alert(self, tr("Remettre « {name} » ?").format(name=shown(item.name)),
              tr("ClamAV l'a reconnu comme « {threat} ». Ne le remettez que si vous êtes sûr qu'il est "
                 "inoffensif (fausse alerte).").format(threat=shown(item.threat)),
              (("cancel", tr("Annuler")), ("restore", tr("Remettre"))), default="cancel", destructive="restore",
              callback=answer)

    def _ask_delete_item(self, item):
        def answer(r):
            if r == "delete":
                try:
                    quarantine.delete(item)
                except OSError as e:
                    alert(self, tr("Impossible de supprimer"), shown(str(e)))
                self.fill_quarantine()
        alert(self, tr("Supprimer définitivement « {name} » ?").format(name=shown(item.name)),
              tr("Le fichier ne pourra pas être récupéré."),
              (("cancel", tr("Annuler")), ("delete", tr("Supprimer"))), default="cancel", destructive="delete",
              callback=answer)

    # ------------------------------------------------------------------ historique
    def _build_history_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18, margin_top=12, margin_bottom=24)
        self.h_empty = Adw.StatusPage(icon_name="document-open-recent-symbolic", title=tr("Aucune analyse"),
                                      css_classes=["compact"])
        box.append(self.h_empty)
        self.h_group = Adw.PreferencesGroup()
        box.append(self.h_group)
        clear = Gtk.Button(label=tr("Effacer l'historique"), halign=Gtk.Align.CENTER, css_classes=["pill"])
        clear.connect("clicked", lambda *_: (history.clear(), self.fill_history(), self.refresh_home()))
        self.h_clear = clear
        box.append(clear)
        self.h_rows: list = []
        self.history_page = self._page(tr("Historique"), "history", self._scrolled(box))

    def show_history(self):
        self.fill_history()
        if self.nav.get_visible_page() is not self.history_page:
            self.nav.pop_to_tag("home")
            self.nav.push(self.history_page)

    def fill_history(self):
        for r in self.h_rows:
            self.h_group.remove(r)
        self.h_rows = []
        entries = history.load()
        for e in entries[:100]:
            n = len(e.get("threats") or [])
            row = Adw.ActionRow(activatable=True)
            row_title(row, when(e.get("date", 0)) + (" · " + tr("programmée") if e.get("scheduled") else ""))
            row.set_subtitle(shown(", ".join(place_name(t) for t in e.get("targets", []))))
            badge = Gtk.Label(label=entry_text(e), css_classes=["error"] if n else ["dim-label"])
            row.add_suffix(badge)
            row.connect("activated", lambda *_a, e=e: self.show_entry(e))
            self.h_group.add(row)
            self.h_rows.append(row)
        self.h_group.set_visible(bool(entries))
        self.h_clear.set_visible(bool(entries))
        self.h_empty.set_visible(not entries)

    # ------------------------------------------------------------------
    def _on_close(self, *_):
        s, self.scan = self.scan, None
        if s is not None and self.scan_scheduled:
            self.app.adopt_scan(s)              # l'analyse de la semaine continue sans fenêtre
        elif s is not None:
            s.cancel()
            if s.result.threats:                # menaces déjà trouvées : retrouvées dans l'historique
                s.wait(3)
                history.add(s.result)
        if not self.is_maximized():
            w, h = self.get_default_size()
            settings.data["window_width"], settings.data["window_height"] = w, h
        settings["window_maximized"] = self.is_maximized()
        settings.save()
        if self._timer:
            GLib.source_remove(self._timer)
            self._timer = 0
        return False
