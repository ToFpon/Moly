"""Préférences (Adw.PreferencesWindow : vraie fenêtre, le thème du système s'y applique) : Général, Analyse (les
réglages de ClamTK), Analyse programmée, Fonctionnalités. Ossature reprise d'Éos."""

from __future__ import annotations


import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from .. import features  # noqa: E402
from ..i18n import LANGUAGE_NAMES, tr  # noqa: E402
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
        super().__init__(title=tr("Préférences"), search_enabled=False, default_width=700, default_height=640,
                         transient_for=parent)
        self.add(self._general())
        self.add(self._scan())
        self.add(self._schedule())
        self.add(self._features())
        settings.connect(self._follow)
        self.connect("close-request", lambda *_: (settings.disconnect(self._follow), False)[1])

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
            row = Adw.ActionRow(subtitle=shown(path) if chosen else tr("Par défaut"))
            row.set_use_markup(False)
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
