#!/usr/bin/env python3
"""Capture de la fenêtre de Moly (à lancer sous xvfb-run), sur une session jetable : base de test, arbre
d'essai avec le faux virus EICAR.

    LANGUAGE=fr xvfb-run -a -s "-screen 0 1400x1000x24" python3.12 tools/screenshot.py SORTIE.png [options]

Options : --dark --size=LxH --page=home|scan|results|quarantine|history --prefs=general|scan|schedule|features
          --schedule (analyse programmée activée) --delay=ms
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

out = sys.argv[1]
opts = {}
for a in sys.argv[2:]:
    k, _, v = a[2:].partition("=")
    opts[k] = v

import demo  # noqa: E402

env = demo.setup(tempfile.mkdtemp(prefix="moly-shot-"))

import gi  # noqa: E402

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import GLib, Graphene, Gtk  # noqa: E402

from moly.app import MolyApp  # noqa: E402
from moly.settings import settings  # noqa: E402

if "dark" in opts:
    settings.data["theme"] = "dark"
if "schedule" in opts:
    settings.data["features"] = {"schedule": True}
w, _, h = opts.get("size", "560x700").partition("x")
settings.data["window_width"], settings.data["window_height"] = int(w), int(h)
page = opts.get("page", "home")
delay = int(opts.get("delay", 1500))
app = MolyApp()


def snap(win):
    target = getattr(app, "_target", None) or win
    paint = Gtk.WidgetPaintable.new(target)
    tw, th = target.get_width(), target.get_height()
    snapshot = Gtk.Snapshot()
    paint.snapshot(snapshot, tw, th)
    tex = target.get_renderer().render_texture(snapshot.to_node(), Graphene.Rect().init(0, 0, tw, th))
    tex.save_to_png(out)
    print("capture", out, tw, th)
    app.quit()
    return False


def ready(win):
    if page == "results" or page == "scan":
        win.start_scan([env["tree"]])
        if page == "scan":
            win.scan.cancel = lambda: None
    elif page == "quarantine":
        demo.fill_quarantine(env)
        win.show_quarantine()
    elif page == "history":
        win.show_history()
    if "prefs" in opts:
        from moly.ui.preferences import PreferencesWindow
        p = PreferencesWindow(win)
        p.set_visible_page_name(opts["prefs"] or "scan")
        p.set_default_size(int(w), int(h))
        p.present()
        app._target = p
    GLib.timeout_add(delay, snap, win)
    return False


app.connect("window-added", lambda _a, win: GLib.timeout_add(300, ready, win) if not hasattr(app, "_r") and not setattr(app, "_r", 1) else None)
sys.exit(app.run([sys.argv[0]]))
