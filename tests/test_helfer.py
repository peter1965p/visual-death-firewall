import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vdfw"))
import helfer  # noqa: E402
import regeln  # noqa: E402


class Helfer(unittest.TestCase):
    """Reihenfolge und Rückweg, ohne Root: alle Befehle werden nur aufgezeichnet."""

    def setUp(self):
        d = Path(tempfile.mkdtemp())
        self.befehle, self.timer_laeuft, self.enabled = [], True, False

        def run(*a, eingabe=None, muss=True):
            self.befehle.append(" ".join(a))
            code = 0
            if "is-active" in a:
                code = 0 if self.timer_laeuft else 3
            if "is-enabled" in a:
                code = 0 if self.enabled else 1
            return subprocess.CompletedProcess(a, code, "Status: active" if a[-1] == "status" else "", "")

        for name, wert in (("run", run), ("KONFIG", d / "c.json"), ("REGELN", d / "r.nft"), ("UFW_MERKER", d / "ufw"), ("PROBE", d / "run")):
            p = mock.patch.object(helfer, name, wert)
            p.start()
            self.addCleanup(p.stop)

    def nr(self, teil):
        return next(i for i, b in enumerate(self.befehle) if teil in b)

    def test_rueckweg_steht_vor_den_regeln(self):
        helfer.anwenden(json.dumps(regeln.standard()))
        self.assertLess(self.nr("systemd-run"), self.nr("nft -f -"))
        self.assertFalse(helfer.REGELN.exists())      # noch nichts dauerhaft

    def test_behalten_nach_ablauf_wird_abgelehnt(self):
        helfer.anwenden(json.dumps(regeln.standard()))
        self.timer_laeuft = False
        with self.assertRaises(RuntimeError):
            helfer.behalten()

    def test_behalten_und_aus(self):
        helfer.anwenden(json.dumps(regeln.standard()))
        helfer.behalten()
        self.assertTrue(helfer.REGELN.exists() and helfer.UFW_MERKER.exists())
        self.befehle.clear()
        helfer.aus()
        self.assertLess(self.nr("ufw --force enable"), self.nr("nft delete table"))

    def test_zurueck_ohne_stand_entfernt_nur_die_eigene_tabelle(self):
        helfer.zurueck()
        self.assertEqual([b for b in self.befehle if "nft" in b], ["/usr/bin/nft delete table inet vdfw"])


if __name__ == "__main__":
    unittest.main()
