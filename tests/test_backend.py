"""Moteur de Moly : vrai clamscan sur une base de test (EICAR), quarantaine, historique, programmation."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TMP = tempfile.mkdtemp(prefix="moly-test-")
os.environ["XDG_DATA_HOME"] = os.path.join(TMP, "data")
os.environ["XDG_CONFIG_HOME"] = os.path.join(TMP, "config")

import samples  # noqa: E402
from moly.backend import clam, history, quarantine, scan, schedule  # noqa: E402

HAVE_CLAM = shutil.which("clamscan") is not None


def run(targets, **opts):
    s = scan.Scan(targets, scan.Options(**opts))
    s.start()
    assert s.wait(60)
    return s


@unittest.skipUnless(HAVE_CLAM, "clamscan absent")
class ScanTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=TMP)
        os.environ["MOLY_CLAM_DB"] = samples.make_db(TMP)
        self.f = samples.tree(self.dir)

    def found(self, s):
        return sorted(os.path.relpath(t.path, self.dir) for t in s.result.threats)

    def test_everything(self):
        s = run([self.dir])
        self.assertEqual(s.result.state, "done")
        self.assertEqual(self.found(s), sorted(os.path.relpath(self.f[k], self.dir)
                                               for k in ("virus", "deep", "hidden", "hidden_file", "big")))
        self.assertTrue(all(t.name.startswith(samples.SIGNATURE) for t in s.result.threats))
        self.assertEqual(s.result.scanned, s.total, "avancement : chaque fichier compté")

    def test_no_hidden(self):
        s = run([self.dir], hidden=False)
        self.assertNotIn(".cache/x", self.found(s))
        self.assertNotIn(".config.sh", self.found(s))
        self.assertIn("facture.pdf.exe", self.found(s))
        self.assertEqual(s.result.scanned, s.total)

    def test_no_big(self):
        self.assertNotIn("gros.iso", self.found(run([self.dir], big=False)))

    def test_not_recursive(self):
        found = self.found(run([self.dir], recursive=False))
        self.assertIn("facture.pdf.exe", found)
        self.assertNotIn(os.path.join("sous", "profond", "pièce jointe.doc"), found)

    def test_single_file_and_odd_names(self):
        odd = os.path.join(self.dir, "a: b FOUND.txt")
        with open(odd, "wb") as fh:
            fh.write(samples.EICAR)
        s = run([odd, self.f["clean"]])
        self.assertEqual([t.path for t in s.result.threats], [odd])
        self.assertEqual(s.result.scanned, 2)

    def test_unreadable_and_missing(self):
        s = run([self.f["clean"], os.path.join(self.dir, "absent")])
        self.assertEqual(s.result.state, "done")
        self.assertTrue(s.result.errors)

    def test_cancel(self):
        big = os.path.join(self.dir, "beaucoup")
        os.makedirs(big)
        for i in range(3000):
            with open(os.path.join(big, f"f{i}"), "w") as fh:
                fh.write("x" * 100)
        s = scan.Scan([big], scan.Options())
        s.start()
        s.cancel()
        self.assertTrue(s.wait(20))
        self.assertEqual(s.result.state, "cancelled")

    def test_no_database(self):
        os.environ["MOLY_CLAM_DB"] = tempfile.mkdtemp(dir=TMP)          # dossier de base vide
        s = run([self.f["clean"]])
        self.assertEqual((s.result.state, s.result.message), ("failed", "nodb"))

    def test_options(self):
        a = scan.arguments(scan.Options(pua=False, heuristic=False, hidden=False, big=False, recursive=False), ["/usr"])
        self.assertIn("--detect-pua=no", a)
        self.assertIn("--heuristic-alerts=no", a)
        self.assertIn("--max-filesize=20M", a)
        self.assertNotIn("-r", a)
        self.assertTrue(any(x.startswith("--exclude-dir=") for x in a))


class ParseTest(unittest.TestCase):
    def test_lines(self):
        self.assertEqual(scan.parse_line("/a/b: Eicar-Sig FOUND"), ("found", "/a/b", "Eicar-Sig"))
        self.assertEqual(scan.parse_line("/x: y: OK"), ("ok", "/x: y", ""))
        self.assertEqual(scan.parse_line("/x/.cache: Excluded")[0], "skip")
        self.assertEqual(scan.parse_line("WARNING: /nope: Can't access file")[0:2], ("error", "/nope"))
        self.assertEqual(scan.parse_line("LibClamAV Warning: something")[0], "other")


class DbTest(unittest.TestCase):
    def test_headers(self):
        d = tempfile.mkdtemp(dir=TMP)
        samples.make_cvd_header(os.path.join(d, "main.cvd"), "main", 62, 6647427, 1700000000)
        samples.make_cvd_header(os.path.join(d, "daily.cvd"), "daily", 27000, 2000000, 1765000000)
        samples.make_cvd_header(os.path.join(d, "daily.cld"), "daily", 27100, 2001000, 1765100000)
        info = clam.db_info(d)
        self.assertTrue(info.present)
        self.assertEqual(info.daily_version, 27100, "le .cld plus récent l'emporte")
        self.assertEqual(info.signatures, 6647427 + 2001000)
        self.assertEqual(info.updated, 1765100000)
        self.assertAlmostEqual(info.age_days(1765100000 + 86400 * 2), 2.0)

    def test_empty(self):
        info = clam.db_info(tempfile.mkdtemp(dir=TMP))
        self.assertFalse(info.present)
        self.assertEqual(info.age_days(), float("inf"))

    def test_garbage(self):
        d = tempfile.mkdtemp(dir=TMP)
        with open(os.path.join(d, "main.cvd"), "wb") as fh:
            fh.write(b"\x00garbage")
        self.assertFalse(clam.db_info(d).present)


class QuarantineTest(unittest.TestCase):
    def test_isolate_restore_delete(self):
        d = tempfile.mkdtemp(dir=TMP)
        p = os.path.join(d, "virus.exe")
        with open(p, "wb") as fh:
            fh.write(samples.EICAR)
        os.chmod(p, 0o750)
        item = quarantine.isolate(p, "Moly.Test.EICAR")
        self.assertFalse(os.path.exists(p))
        stored = os.path.join(quarantine.root(), item.id, "file")
        self.assertEqual(os.stat(stored).st_mode & 0o777, 0, "sans aucun droit en quarantaine")
        self.assertEqual([i.id for i in quarantine.items()], [item.id])
        with open(p, "w") as fh:
            fh.write("un autre fichier a pris le nom")
        back = quarantine.restore(quarantine.items()[0])
        self.assertEqual(back, os.path.join(d, "virus (2).exe"), "jamais par-dessus un fichier")
        self.assertEqual(open(back, "rb").read(), samples.EICAR)
        self.assertEqual(os.stat(back).st_mode & 0o777, 0o750, "droits d'origine rendus")
        self.assertEqual(quarantine.items(), [])
        item = quarantine.isolate(back, "x")
        quarantine.delete(item)
        self.assertEqual(quarantine.items(), [])
        self.assertFalse(os.path.exists(os.path.join(quarantine.root(), item.id)))

    def test_not_a_file(self):
        with self.assertRaises(OSError):
            quarantine.isolate(tempfile.mkdtemp(dir=TMP), "x")


class HistoryTest(unittest.TestCase):
    def test_add_and_last(self):
        history.clear()
        r = scan.Result(["/home"], started=1.0, finished=2.0, scanned=5,
                        threats=[scan.Threat("/home/x", "Sig")], state="done")
        history.add(r)
        history.add(scan.Result(["/tmp"], started=3.0, finished=4.0, state="done"), scheduled=True)
        self.assertEqual(history.last()["targets"], ["/tmp"])
        self.assertEqual(history.last(scheduled=False)["threats"], [{"path": "/home/x", "name": "Sig"}])


class ScheduleTest(unittest.TestCase):
    def test_calendar_and_units(self):
        self.assertEqual(schedule.on_calendar("daily", 0, 9, 5), "*-*-* 09:05:00")
        self.assertEqual(schedule.on_calendar("weekly", 6, 20, 30), "Sun *-*-* 20:30:00")
        service, timer = schedule.unit_texts("weekly", 2, 12, 0)
        self.assertIn("--scheduled", service)
        self.assertIn("Persistent=true", timer)
        self.assertIn("OnCalendar=Wed *-*-* 12:00:00", timer)

    def test_enable_disable_with_fake_systemctl(self):
        log = os.path.join(TMP, "systemctl.log")
        fake = os.path.join(TMP, "fake-systemctl")
        with open(fake, "w") as fh:
            fh.write(f'#!/bin/sh\necho "$@" >> {log}\n')
        os.chmod(fake, 0o755)
        os.environ["MOLY_SYSTEMCTL"] = fake
        try:
            self.assertIsNone(schedule.enable("daily", 0, 8, 15))
            self.assertTrue(schedule.installed())
            self.assertIn("--user enable --now moly-scan.timer", open(log).read())
            self.assertIsNone(schedule.disable())
            self.assertFalse(schedule.installed())
            self.assertIn("--user disable --now moly-scan.timer", open(log).read())
        finally:
            del os.environ["MOLY_SYSTEMCTL"]


if __name__ == "__main__":
    unittest.main()
