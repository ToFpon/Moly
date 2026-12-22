"""Préférences (Adw.PreferencesWindow : vraie fenêtre, le thème du système s'y applique) : Général, Analyse (les
réglages de ClamTK), Analyse programmée, Fonctionnalités. Ossature reprise d'Éos."""

from __future__ import annotations


import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from .. import features  # noqa: E402
from ..i18n import LANGUAGE_NAMES, ntr, tr  # noqa: E402
from ..settings import settings  # noqa: E402
from .common import combo_row, shown  # noqa: E402


def apply_theme():
    Adw.StyleManager.get_default().set_color_scheme({
        "light": Adw.ColorScheme.FORCE_LIGHT,
        "dark": Adw.ColorScheme.FORCE_DARK,
    }.get(settings["theme"], Adw.ColorScheme.DEFAULT))


def _choice(title: str, key: str, labels: list[str], values: list, subtitle: str = "") -> Adw.ComboRow:
    cur = settings[key]
    row = combo_row(title, labels, values.index(cur) if cur in values else 0, subtitle)
    row.connect("notify::selected", lambda r, *_: settings.__setitem__(key, values[r.get_selected()]))
    return row


def _switch(title: str, key: str, subtitle: str = "") -> Adw.SwitchRow:
    row = Adw.SwitchRow(title=title, subtitle=subtitle, active=settings[key])
    row.connect("notify::active", lambda r, *_: settings.__setitem__(key, r.get_active()))
    return row


class PreferencesWindow(Adw.PreferencesWindow):
    def __init__(self, parent=None):
        super().__init__(title=tr("Préférences"), search_enabled=False, default_width=860, default_height=640,
                         transient_for=parent)
        self.parent = parent
        self.add(self._general())
        self.add(self._updates())
        self.add(self._scan())
        self.add(self._schedule())
        self.add(self._features())
        settings.connect(self._follow)
        self.connect("close-request", lambda *_: (settings.disconnect(self._follow), False)[1])
        self.connect("map", lambda *_: GLib.timeout_add(60, self._fit_tabs))

    def _fit_tabs(self, tries: int = 0) -> bool:
        """Onglets EN HAUT (retour de l'utilisateur allemand : avec un 5e onglet, libadwaita les descendait en bas,
        petits) : tant qu'ils n'y tiennent pas, la fenêtre s'élargit (police agrandie, langue aux mots longs), sans
        dépasser 90 % de l'écran."""
        bar = self._switcher_bar()
        if bar is None or not bar.get_reveal() or tries >= 12:
            return False
        limit = 1400
        mon = self.get_display().get_monitor_at_surface(self.get_surface()) if self.get_surface() else None
        if mon is not None:
            limit = int(mon.get_geometry().width * 0.9)
        width = self.get_width()
        if width >= limit:
            return False
        self.set_default_size(min(limit, width + 60), self.get_height())
        GLib.timeout_add(40, lambda: (self._fit_tabs(tries + 1), False)[1])
        return False

    def _switcher_bar(self):
        stack = [self]
        while stack:
            w = stack.pop()
            if isinstance(w, Adw.ViewSwitcherBar):
                return w
            c = w.get_first_child()
            while c is not None:
                stack.append(c)
                c = c.get_next_sibling()
        return None

    def _general(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=tr("Général"), icon_name="preferences-system-symbolic", name="general")
        look = Adw.PreferencesGroup(title=tr("Apparence"))
        theme = _choice(tr("Style"), "theme", [tr("Comme le système"), tr("Clair"), tr("Sombre")],
                        ["system", "light", "dark"])
        theme.connect("notify::selected", lambda *_: apply_theme())
        look.add(theme)
        codes = list(LANGUAGE_NAMES)
        look.add(_choice(tr("Langue"), "language", [tr("Comme le système")] + [LANGUAGE_NAMES[c] for c in codes[1:]],
                         codes, tr("Appliquée au prochain démarrage")))
        page.add(look)
        return page

    def _scan(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=tr("Analyse"), icon_name="system-search-symbolic", name="scan")
        g = Adw.PreferencesGroup(title=tr("Ce que l'analyse regarde"),
                                 description=tr("Valent pour toutes les analyses, programmées comprises"))
        g.add(_switch(tr("Programmes potentiellement indésirables"), "scan_pua",
                      tr("Logiciels publicitaires, outils de piratage, mineurs de cryptomonnaie… (PUA)")))
        g.add(_switch(tr("Analyse heuristique"), "scan_heuristic",
                      tr("Repère aussi les fichiers suspects d'après leur forme, pas seulement les menaces connues")))
        g.add(_switch(tr("Fichiers et dossiers cachés"), "scan_hidden",
                      tr("Ceux dont le nom commence par un point (.config, .cache…)")))
        g.add(_switch(tr("Fichiers de plus de 20 Mo"), "scan_big",
                      tr("Plus long ; ClamAV ne sait pas lire les fichiers de plus de 2 Go")))
        g.add(_switch(tr("Sous-dossiers"), "scan_recursive",
                      tr("Sinon, seul le premier niveau d'un dossier est analysé")))
        page.add(g)
        return page

    # ------------------------------------------------------------------ programmation
    def _schedule(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=tr("Programmée"), icon_name="alarm-symbolic", name="schedule")
        g = Adw.PreferencesGroup(title=tr("Analyse programmée"),
                                 description=tr("Faite sans ouvrir Moly, par un minuteur de votre session ; rattrapée "
                                                "au démarrage si le PC était éteint à l'heure prévue"))
        self.sched_switch = Adw.SwitchRow(title=tr("Activer"), active=features.enabled("schedule"))
        if features.blocked("schedule"):
            self.sched_switch.set_sensitive(False)
            self.sched_switch.set_subtitle(features.BY_ID["schedule"].missing)
        self.sched_switch.connect("notify::active", lambda r, *_: features.set_enabled("schedule", r.get_active()))
        g.add(self.sched_switch)
        self.sched_rows: list = []
        freq = _choice(tr("Fréquence"), "schedule_frequency", [tr("Chaque jour"), tr("Chaque semaine")],
                       ["daily", "weekly"])
        g.add(freq)
        from .window import weekday_names
        self.day_row = combo_row(tr("Jour"), [d.capitalize() for d in weekday_names()], settings["schedule_weekday"])
        self.day_row.connect("notify::selected", lambda r, *_: settings.__setitem__("schedule_weekday",
                                                                                   r.get_selected()))
        g.add(self.day_row)
        self.hour_row = Adw.SpinRow.new_with_range(0, 23, 1)
        self.hour_row.set_title(tr("Heure"))
        self.hour_row.set_value(settings["schedule_hour"])
        self.hour_row.connect("notify::value", lambda r, *_: settings.__setitem__("schedule_hour", int(r.get_value())))
        g.add(self.hour_row)
        self.minute_row = Adw.SpinRow.new_with_range(0, 59, 5)
        self.minute_row.set_title(tr("Minute"))
        self.minute_row.set_value(settings["schedule_minute"])
        self.minute_row.connect("notify::value",
                                lambda r, *_: settings.__setitem__("schedule_minute", int(r.get_value())))
        g.add(self.minute_row)
        g.add(_choice(tr("En cas de menace"), "schedule_action",
                      [tr("Prévenir seulement"), tr("Mettre en quarantaine")], ["notify", "quarantine"]))
        self.sched_rows = [freq, self.day_row, self.hour_row, self.minute_row]
        page.add(g)

        self.folders_group = Adw.PreferencesGroup(title=tr("Dossiers analysés"))
        add = Gtk.Button(icon_name="list-add-symbolic", tooltip_text=tr("Ajouter un dossier…"), css_classes=["flat"])
        add.connect("clicked", lambda *_: self._add_folder())
        self.folders_group.set_header_suffix(add)
        self.folder_rows: list = []
        page.add(self.folders_group)
        self._fill_folders()
        self._sync_schedule()
        return page

    def _fill_folders(self):
        for r in self.folder_rows:
            self.folders_group.remove(r)
        self.folder_rows = []
        from ..app import scheduled_folders
        chosen = [f for f in settings["schedule_folders"] if isinstance(f, str)]
        for path in scheduled_folders():
            row = Adw.ActionRow()
            row.set_use_markup(False)
            row.set_subtitle(shown(path) if chosen else tr("Par défaut"))
            from .window import place_name
            row.set_title(shown(place_name(path)))
            row.add_prefix(Gtk.Image(icon_name="folder-symbolic"))
            if chosen:
                rm = Gtk.Button(icon_name="list-remove-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                                tooltip_text=tr("Retirer"))
                rm.connect("clicked", lambda *_a, p=path: self._remove_folder(p))
                row.add_suffix(rm)
            self.folders_group.add(row)
            self.folder_rows.append(row)

    def _add_folder(self):
        d = Gtk.FileDialog(title=tr("Dossier à analyser"))

        def picked(dlg, res):
            try:
                f = dlg.select_folder_finish(res)
            except GLib.Error:
                return
            path = f.get_path() if f is not None else None
            if path:
                cur = [p for p in settings["schedule_folders"] if isinstance(p, str)]
                if path not in cur:
                    settings["schedule_folders"] = cur + [path]
                self._fill_folders()
        d.select_folder(self, None, picked)

    def _remove_folder(self, path: str):
        settings["schedule_folders"] = [p for p in settings["schedule_folders"] if p != path]
        self._fill_folders()

    def _sync_schedule(self):
        on = features.enabled("schedule") and not features.blocked("schedule")
        for r in self.sched_rows:
            r.set_sensitive(on)
        self.folders_group.set_sensitive(on)
        self.day_row.set_visible(settings["schedule_frequency"] == "weekly")

    def _follow(self, key, value):
        if key == "features":
            on = features.enabled("schedule")
            if self.sched_switch.get_active() != on:
                self.sched_switch.set_active(on)
            row = self.feature_rows.get("schedule")
            if row is not None and row.get_active() != on and not features.blocked("schedule"):
                row.set_active(on)
        if key == "features" or key.startswith("schedule_"):
            self._sync_schedule()

    # ------------------------------------------------ mises à jour de la base (idée de l'utilisateur allemand)
    def _updates(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=tr("Mises à jour"), icon_name="software-update-available-symbolic",
                                   name="updates")
        base = Adw.PreferencesGroup()
        self.db_row = Adw.ActionRow(title=tr("Base de signatures"))
        self.db_now = Gtk.Button(label=tr("Mettre à jour maintenant"), valign=Gtk.Align.CENTER)
        self.db_now.connect("clicked", lambda *_: self._update_now())
        self.db_spinner = Gtk.Spinner(valign=Gtk.Align.CENTER, visible=False)
        self.db_row.add_suffix(self.db_spinner)
        self.db_row.add_suffix(self.db_now)
        base.add(self.db_row)
        page.add(base)
        auto = Adw.PreferencesGroup(
            title=tr("Mises à jour automatiques"),
            description=tr("Le service de mise à jour de ClamAV (clamav-freshclam) appartient au système : le "
                           "changer vaut pour tous les utilisateurs et demande le mot de passe administrateur."))
        self.auto_row = Adw.SwitchRow(title=tr("Mettre à jour automatiquement"))
        self.auto_row.connect("notify::active", self._auto_toggled)
        auto.add(self.auto_row)
        self.checks_row = Adw.ActionRow(title=tr("Fréquence"))
        self.checks_row.set_subtitle_lines(3)
        auto.add(self.checks_row)
        page.add(auto)
        self._auto_quiet = False
        self._auto_busy = False
        self._fill_updates()
        return page

    def _fill_updates(self):
        from ..backend import clam
        from .window import number, when
        info = clam.db_info()
        if info.present:
            self.db_row.set_subtitle(shown(tr("Mise à jour {date}").format(date=when(info.updated)) + " · " +
                                           ntr("{n} signature", "{n} signatures", info.signatures).format(n=number(info.signatures))))
        else:
            self.db_row.set_subtitle(tr("Pas encore de base de signatures"))
        updating = bool(getattr(self.parent, "_updating", False))
        self.db_now.set_visible(not updating and clam.update_command() is not None)
        self.db_spinner.set_visible(updating)
        self.db_spinner.set_spinning(updating)
        auto = clam.auto_updates()
        self._auto_quiet = True
        self.auto_row.set_active(bool(auto))
        self._auto_quiet = False
        self.auto_row.set_sensitive(auto is not None and not self._auto_busy and clam.auto_command(True) is not None)
        if auto is None:
            self.auto_row.set_subtitle(tr("Service absent : sudo apt install clamav-freshclam"))
        else:
            self.auto_row.set_subtitle(tr("La base est vérifiée et téléchargée en arrière-plan") if auto
                                       else tr("Coupées : la base ne se met plus à jour d'elle-même"))
        n = clam.checks_per_day()
        self.checks_row.set_subtitle(
            tr("{n} vérifications par jour").format(n=n) + "\n" +
            tr("Réglée par ClamAV (« Checks » de freshclam.conf) : Debian et Ubuntu réécrivent ce fichier à chaque mise "
               "à jour de ClamAV, Moly ne la change donc pas. Pour la changer : sudo dpkg-reconfigure "
               "clamav-freshclam"))
        self.checks_row.set_visible(auto is not None)

    def _update_now(self):
        if self.parent is not None and hasattr(self.parent, "update_database"):
            self.parent.update_database(done=self._fill_updates)
            self._fill_updates()

    def _auto_toggled(self, row, *_):
        if self._auto_quiet or self._auto_busy:
            return
        from ..backend import clam
        from .common import alert
        on = row.get_active()
        self._auto_busy = True
        row.set_sensitive(False)

        def work():
            ok, msg = clam.set_auto_updates(on)
            GLib.idle_add(done, ok, msg)

        def done(ok, msg):
            self._auto_busy = False
            self._fill_updates()                     # l'interrupteur montre l'état RÉEL du service
            if self.parent is not None and hasattr(self.parent, "refresh_home"):
                self.parent.refresh_home()
            if not ok and msg != "cancelled":
                alert(self, tr("Le service de mise à jour n'a pas pu être changé"), shown(msg))
            return False
        import threading
        threading.Thread(target=work, daemon=True).start()

    def _features(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=tr("Fonctionnalités"), icon_name="application-x-addon-symbolic",
                                   name="features")
        group = Adw.PreferencesGroup(description=tr("Chaque fonctionnalité s'active ou se coupe tout de "
                                                    "suite, sans redémarrer Moly"))
        self.feature_rows = {}
        for f in features.FEATURES:
            row = Adw.SwitchRow(title=f.title, subtitle=f.description, active=features.enabled(f.id))
            row.add_prefix(Gtk.Image(icon_name=f.icon))
            if features.blocked(f.id):                  # composant absent : grisée, la raison reste lisible
                row.set_active(False)
                row.set_subtitle(f.description + "\n⚠ " + f.missing)
                row.set_sensitive(False)
            row.connect("notify::active", lambda r, *_, fid=f.id: features.set_enabled(fid, r.get_active()))
            self.feature_rows[f.id] = row
            group.add(row)
        page.add(group)
        return page
