"""Chasse de décembre 2026 : chaque cas échouait sur la 0.2.2. Les noms piégés et les fichiers illisibles passent par
le vrai clamscan (faux virus EICAR, base de test)."""

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TMP = tempfile.mkdtemp(prefix="moly-hunt-")
os.environ.setdefault("XDG_DATA_HOME", os.path.join(TMP, "data"))
os.environ.setdefault("XDG_CONFIG_HOME", os.path.join(TMP, "config"))

import samples  # noqa: E402
from moly.backend import quarantine, scan  # noqa: E402

HAVE_CLAM = shutil.which("clamscan") is not None


def run(targets, **opts):
    s = scan.Scan(targets, scan.Options(**opts))
    s.start()
    assert s.wait(60)
    return s


class HuntTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir=TMP)
        os.environ["MOLY_CLAM_DB"] = samples.make_db(TMP)

    def put(self, rel, data=samples.EICAR):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    @unittest.skipUnless(HAVE_CLAM, "clamscan absent")
    def test_hidden_target_is_scanned(self):
        """« Fichiers cachés » coupé, mais ~/.config choisi exprès : « Aucune menace » sans rien lire."""
        inside = self.put(".config/v.txt")
        self.put(".config/.profond/v.txt")
        alone = self.put(".seul")
        s = run([os.path.join(self.d, ".config"), alone], hidden=False)
        self.assertEqual(sorted(t.path for t in s.result.threats), sorted([inside, alone]))
        self.assertEqual(s.result.scanned, s.total)

    @unittest.skipUnless(HAVE_CLAM, "clamscan absent")
    def test_hidden_excluded_in_folder_with_special_name(self):
        seen = self.put("a[b]+(c) {1}/v")
        self.put("a[b]+(c) {1}/.h/v")
        s = run([os.path.dirname(seen)], hidden=False)
        self.assertEqual([t.path for t in s.result.threats], [seen])

    @unittest.skipUnless(HAVE_CLAM, "clamscan absent")
    def test_newline_never_designates_another_file(self):
        victim = self.put("victime.odt", "précieux".encode())
        trap = self.put("piège\n" + victim)
        plain = self.put("a: OK\nb.txt")
        s = run([self.d])
        self.assertEqual(sorted(t.path for t in s.result.threats), sorted([trap, plain]))

    @unittest.skipUnless(HAVE_CLAM, "clamscan absent")
    def test_too_big_is_reported(self):
        p = os.path.join(self.d, "gros.iso")
        with open(p, "wb") as fh:
            fh.truncate(scan.BIG_BYTES + 1)
        self.assertEqual(run([p]).result.errors, [(p, "toobig")])
        self.assertEqual(run([p], big=False).result.errors, [], "écarté par choix : pas une erreur")

    @unittest.skipUnless(HAVE_CLAM, "clamscan absent")
    def test_quarantine_not_scanned(self):
        with mock.patch.dict(os.environ, XDG_DATA_HOME=os.path.join(self.d, "data")):
            quarantine.isolate(self.put("v"), "x")
            self.put("w", b"ok")
            s = run([self.d])
        self.assertEqual((s.result.threats, s.result.scanned, s.total), ([], 1, 1))

    def test_unreadable_folder_reported(self):
        self.assertEqual(scan.parse_line("/x/prive: Can't open directory."),
                         ("error", "/x/prive", "Can't open directory."))

    def test_stop_just_before_start(self):
        fake = os.path.join(self.d, "clamscan")
        with open(fake, "w") as fh:
            fh.write("#!/bin/sh\nexec sleep 20\n")
        os.chmod(fake, 0o755)
        real = scan.subprocess.Popen
        s = scan.Scan([self.d], scan.Options())

        def popen(*a, **k):
            s.cancel()                       # clic sur « Arrêter » pendant le lancement
            return real(*a, **k)
        with mock.patch.dict(os.environ, MOLY_CLAMSCAN=fake), mock.patch.object(scan.subprocess, "Popen", popen):
            s.start()
            self.assertTrue(s.wait(5), "l'analyse continuait jusqu'au bout")
        self.assertEqual(s.result.state, "cancelled")

    def test_disk_full_keeps_file_in_place(self):
        p = self.put("v.exe")
        with mock.patch.object(quarantine, "_write_json", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                quarantine.isolate(p, "x")
        self.assertTrue(os.path.exists(p), "parti dans une quarantaine sans fiche : introuvable")

    def test_restore_where_chmod_is_refused(self):
        p = self.put("v.exe")
        item = quarantine.isolate(p, "x")
        real = os.chmod

        def chmod(path, mode, **k):
            if path == p:
                raise PermissionError(1, "Operation not permitted")
            real(path, mode, **k)
        with mock.patch.object(quarantine.os, "chmod", chmod):
            self.assertEqual(quarantine.restore(item), p)
        self.assertNotIn(item.id, [i.id for i in quarantine.items()])


if __name__ == "__main__":
    unittest.main()
