import unittest

from vdfw import netz, regeln


class Regeln(unittest.TestCase):
    def test_alltag_bleibt_frei(self):
        t = regeln.nft(regeln.standard())
        self.assertIn("ct state established,related accept", t)
        self.assertIn("hook output priority -5; policy accept", t)
        self.assertLess(t.index("established,related"), t.index("@angreifer4 drop"))

    def test_tailscale_ist_kein_freibrief(self):
        t = regeln.nft(regeln.standard())
        self.assertNotIn('iifname "tailscale0"', t)
        self.assertIn("100.64.0.0/10", t)      # Dienste bleiben über Tailscale erreichbar, nach denselben Regeln

    def test_nur_eigene_tabelle(self):
        self.assertNotIn("flush ruleset", regeln.nft(regeln.standard()))

    def test_nichts_ungeprueftes(self):
        for boese in ("22 accept; flush ruleset", "0", "70000", "90-80", ""):
            with self.assertRaises(ValueError):
                regeln.nft(dict(regeln.standard(), regeln=[regeln.regel("x", "tcp", boese)]))
        for k in (dict(regeln.standard(), ziele=["1.1.1.1 } ; flush"]), dict(regeln.standard(), ziele=["127.0.0.1"]), {"profil": "x"}):
            with self.assertRaises(ValueError):
                regeln.nft(k)
        self.assertNotIn("boese", regeln.nft(dict(regeln.standard(), regeln=[regeln.regel('boese"; }', "tcp", "80")])))

    def test_ziele_und_abwehr(self):
        t = regeln.nft(dict(regeln.standard(), ziele=["203.0.113.5", "2001:db8::1"], abwehr=False))
        self.assertIn("elements = { 203.0.113.5 }", t)
        self.assertIn("elements = { 2001:db8::1 }", t)
        self.assertNotIn("add @angreifer", t)

    def test_verbindungen(self):
        aus = netz.verbindungen('tcp ESTAB 0 0 192.168.1.2:4000 142.250.1.1:443 users:(("chrome",pid=1,fd=2))\n'
                                "udp ESTAB 0 0 127.0.0.1:1 127.0.0.1:2\n"
                                "tcp ESTAB 0 0 [::1]:5 [2001:db8::7]:22\n")
        self.assertEqual(aus, [("chrome", "142.250.1.1", 443), ("System", "2001:db8::7", 22)])


if __name__ == "__main__":
    unittest.main()
