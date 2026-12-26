# Visual Death Firewall

Firewall für Linux auf nftables-Basis: **eingehend alles zu, ausgehend frei.** Surfen, Streamen und Musik bleiben unberührt.

- Profile Heimnetz, Arbeitsplatz, Server; eigene Regeln; nur Heimnetz oder von überall
- Tailscale zählt wie das Heimnetz (gleiche Regeln, gleiche Abwehr), kein pauschales Vertrauen
- **Abwehr:** Port-Scan und SSH-Passwort-Raten sperren den Absender für eine Stunde aus, Ping wird gedrosselt
- **Sehen:** welches Programm mit wem redet; Ziele (IP) ausgehend sperren
- Läuft mit Schild in der Systemleiste (grüner Punkt scharf, roter aus), startet bei der Anmeldung mit
- **Sicherung:** ohne „Behalten“ gilt nach 60 Sekunden wieder der alte Stand
- Phishing-Schutz läuft über den DNS (z. B. AdGuard mit Phishing-Listen); das Programm zeigt, ob er filtert

## Installieren
    sudo sh install.sh
Scharf geschaltet wird erst im Programm. Entfernen: `sudo sh install.sh --entfernen`.
Benötigt: nftables, python-pyqt6, polkit, systemd.

## Grenzen
- Gegen DDoS, der die Leitung füllt, hilft keine Firewall auf dem Rechner.
- Gesperrt wird nach Zieladresse, noch nicht je Programm.
- Läuft ufw, wird es beim „Behalten“ abgeschaltet und beim Ausschalten wieder eingeschaltet.

## Tests
    python3 -m unittest discover -s tests
    sudo sh tests/netz_test.sh    # echte Pakete in weggeworfenen Netz-Namensräumen, die eigene Firewall bleibt unberührt
