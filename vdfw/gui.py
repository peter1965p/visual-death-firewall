"""Oberfläche der VD Firewall. Sie ändert selbst nichts am System: jede Änderung geht über den Helfer (pkexec)."""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from PyQt6.QtCore import QThread, QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import (QSystemTrayIcon, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QFrame, QHBoxLayout, QInputDialog,
                             QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QScrollArea, QStackedWidget, QVBoxLayout, QWidget)

from . import VERSION, ablage, netz, regeln, update_ui

HELFER = "/usr/local/lib/vd-firewall/helfer.py"
KONFIG = Path("/etc/vd-firewall/config.json")
STIL = """
* { font-size: 14px; color: #e7e8ec; } QMainWindow, QScrollArea, #flaeche, QDialog, QMessageBox { background: #1a1c23; }
QScrollArea { border: 0; } QToolTip { background: #252834; }
#leiste { background: #1a1c23; border-right: 1px solid #2a2f3c; } #marke { font-size: 19px; font-weight: 700; padding: 6px 8px 14px; }
#abschnitt { color: #8b90a0; font-size: 11px; font-weight: 700; padding: 14px 10px 4px; }
#leiste QPushButton { text-align: left; border: 0; border-radius: 10px; padding: 10px; background: transparent; color: #e7e8ec; }
#leiste QPushButton:checked { background: #262a36; color: #ff9a2e; }
#karte { background: #252834; border: 1px solid #323746; border-radius: 14px; } #titel { font-size: 15px; font-weight: 700; }
#gross { font-size: 22px; font-weight: 700; } #leise { color: #8b90a0; }
#pille { background: #30343f; color: #a5aab8; border-radius: 9px; padding: 3px 10px; font-size: 12px; }
#zustand_an, #zustand_aus, #zustand_probe { border-radius: 9px; padding: 4px 12px; font-size: 12px; font-weight: 700; color: #0b0d12; }
#zustand_an { background: #2ecc71; } #zustand_aus { background: #e5484d; color: #ffffff; } #zustand_probe { background: #e8d44d; }
#blau, #orange { background: #1d2029; border: 1px solid #323746; border-radius: 10px; }
#blau { border-left: 3px solid #5aa0e6; } #orange { border-left: 3px solid #ff9a2e; }
QPushButton { border: 1px solid #5aa0e6; color: #5aa0e6; border-radius: 8px; padding: 5px 12px; background: transparent; }
QPushButton:hover { background: #2c3140; } QPushButton#plus { border-color: #ff9a2e; color: #ff9a2e; }
QPushButton#schalter { border: 0; border-radius: 13px; padding: 5px 16px; font-weight: 700; background: #3a3f4d; color: #e7e8ec; }
QPushButton#schalter:checked { background: #ff9a2e; color: #14151a; }
QComboBox, QLineEdit { background: #30343f; border: 1px solid #3a3f4d; border-radius: 8px; padding: 4px 10px; }
QComboBox QAbstractItemView { background: #252834; }
QScrollBar:vertical { background: #1a1c23; width: 10px; } QScrollBar::handle:vertical { background: #3a3f4d; border-radius: 5px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; } QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
"""


def label(text, name="", umbruch=False):
    l = QLabel(text)
    l.setTextFormat(Qt.TextFormat.PlainText)      # Programmnamen und Regelnamen sind fremder Text
    l.setObjectName(name)
    l.setWordWrap(umbruch)
    return l


def knopf(text, tun, name=""):
    b = QPushButton(text)
    b.setObjectName(name)
    b.clicked.connect(lambda _=False: tun())
    return b


def reihe(*teile, dehnen=None):
    h = QHBoxLayout()
    h.setSpacing(10)
    for t in teile:
        if t is None:
            h.addStretch()
        else:
            h.addWidget(t)
    return h


def karte(titel, rechts=""):
    k = QFrame()
    k.setObjectName("karte")
    v = QVBoxLayout(k)
    v.setContentsMargins(18, 16, 18, 16)
    v.addLayout(reihe(label("● " + titel, "titel"), None, label(rechts, "leise")))
    return k, v


def zeile(farbe, *teile):
    f = QFrame()
    f.setObjectName(farbe)
    h = QHBoxLayout(f)
    h.setContentsMargins(14, 7, 12, 7)
    for t in teile:
        if t is None:
            h.addStretch()
        else:
            h.addWidget(t)
    return f


def leeren(layout, ab=0):
    while layout.count() > ab:
        e = layout.takeAt(ab)
        if e.widget():
            e.widget().deleteLater()
        elif e.layout():
            leeren(e.layout())


class Helfer(QThread):
    fertig = pyqtSignal(int, str, str)

    def __init__(self, args, eltern):
        super().__init__(eltern)
        self.args = args

    def run(self):
        try:
            r = subprocess.run(["pkexec", HELFER, *self.args], capture_output=True, text=True, timeout=180)
            self.fertig.emit(r.returncode, r.stdout, r.stderr.strip())
        except (OSError, subprocess.TimeoutExpired) as e:
            self.fertig.emit(1, "", str(e))


class NeueRegel(QDialog):
    def __init__(self, eltern):
        super().__init__(eltern)
        self.setWindowTitle("Neue Regel")
        f = QFormLayout(self)
        self.name, self.port = QLineEdit(), QLineEdit()
        self.port.setPlaceholderText("8080 oder 8000-8010")
        self.proto, self.von = QComboBox(), QComboBox()
        self.proto.addItems(["tcp", "udp"])
        self.von.addItems(["nur Heimnetz", "von überall"])
        for t, w in (("Name", self.name), ("Protokoll", self.proto), ("Port", self.port), ("Erlaubt", self.von)):
            f.addRow(t, w)
        b = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        b.accepted.connect(self.accept)
        b.rejected.connect(self.reject)
        f.addRow(b)

    def regel(self):
        return regeln.regel(self.name.text().strip() or "Eigene Regel", self.proto.currentText(), self.port.text().strip(), self.von.currentIndex() == 1)


class Fenster(QMainWindow):
    namen_da = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"Visual Death Firewall {VERSION}")
        self.resize(1180, 820)
        self.setStyleSheet(STIL)
        try:
            self.k = regeln.pruefen(json.loads(KONFIG.read_text()))
        except (OSError, ValueError, AttributeError, TypeError):
            self.k = regeln.standard()
        self.angreifer, self.namen, self.arbeit, self.neustart, self.beenden = None, {}, None, False, False
        self.filtert = None

        mitte = QWidget()
        mitte.setObjectName("flaeche")
        h = QHBoxLayout(mitte)
        h.setContentsMargins(0, 0, 0, 0)
        leiste = QFrame()
        leiste.setObjectName("leiste")
        leiste.setFixedWidth(220)
        lv = QVBoxLayout(leiste)
        marke = QLabel('VD <span style="color:#ff9a2e">Firewall</span>')
        marke.setObjectName("marke")
        lv.addWidget(marke)
        self.seiten = QStackedWidget()
        self.reiter, self.inhalt = [], []
        for abschnitt, name in (("ÜBERSICHT", "Firewall"), ("SEHEN", "Programme"), (None, "Gesperrte Ziele"), ("ABWEHR", "Angreifer"), (None, "Phishing-Schutz")):
            if abschnitt:
                lv.addWidget(label(abschnitt, "abschnitt"))
            b = QPushButton("●  " + name)
            b.setCheckable(True)
            b.setAutoExclusive(True)
            i = len(self.reiter)
            b.clicked.connect(lambda _=False, i=i: self.zeigen(i))
            lv.addWidget(b)
            self.reiter.append(b)
            roll = QScrollArea()
            roll.setWidgetResizable(True)
            w = QWidget()
            w.setObjectName("flaeche")
            v = QVBoxLayout(w)
            v.setContentsMargins(26, 20, 26, 20)
            v.setSpacing(14)
            roll.setWidget(w)
            self.seiten.addWidget(roll)
            self.inhalt.append(v)
        lv.addStretch()
        lv.addWidget(knopf("Nach Update suchen", lambda: update_ui.suchen(self, laut=True)))
        lv.addWidget(label("Version " + VERSION, "leise"))
        h.addWidget(leiste)
        h.addWidget(self.seiten)
        self.setCentralWidget(mitte)
        self.namen_da.connect(self.auffrischen_programme)
        self.reiter[0].setChecked(True)
        self.zeichnen()
        self.takt = QTimer(self)
        self.takt.timeout.connect(self.auffrischen_programme)
        self.takt.start(5000)
        threading.Thread(target=self._dns, daemon=True).start()

    # ----- Zustand -----
    def _dns(self):
        self.filtert = netz.dns_filtert()
        self.namen_da.emit()

    def lage(self) -> str:
        def an(*a):
            return subprocess.run(["systemctl", *a], capture_output=True, timeout=10).returncode == 0
        if an("is-active", "-q", "vdfw-rueckweg.timer"):
            return "probe"
        return "an" if an("is-active", "-q", "vd-firewall.service") else "aus"

    def hinweis(self, text):
        self.statusBar().showMessage(text, 10000)

    def helfer(self, args, danach=None):
        if not Path(HELFER).exists():
            return QMessageBox.information(self, "Noch nicht installiert", "Der Root-Teil fehlt. Einmal im Programmordner ausführen:\n\nsudo sh install.sh")
        if self.arbeit and self.arbeit.isRunning():
            return

        def fertig(code, aus, fehler):
            if code:
                self.hinweis(fehler or "Abgebrochen")
                if code not in (126, 127):
                    QMessageBox.warning(self, "Firewall", fehler or "Das hat nicht geklappt.")
            elif danach:
                danach(aus)
            self.zeichnen()
            if getattr(self, "ablage", None) and self.ablage.tray:
                self.ablage.anzeigen()

        self.arbeit = Helfer(args, self)
        self.arbeit.fertig.connect(fertig)
        self.arbeit.start()

    def scharf(self):
        """Mit Sicherung: ohne „Behalten“ innerhalb von 60 Sekunden gilt wieder der alte Stand."""
        def laeuft(_):
            box = QMessageBox(self)
            box.setWindowTitle("Läuft alles noch?")
            behalten = box.addButton("Behalten", QMessageBox.ButtonRole.AcceptRole)
            box.addButton("Zurück", QMessageBox.ButtonRole.RejectRole)
            rest = [50]
            t = QTimer(box)

            def tick():
                rest[0] -= 1
                box.setText(f"Die Regeln sind aktiv.\nPrüfe Internet, Streaming und SSH.\n\nOhne „Behalten“ geht es in {rest[0]} s zurück.")
                if rest[0] <= 0:
                    box.reject()
            tick()
            t.timeout.connect(tick)
            t.start(1000)
            box.exec()
            QTimer.singleShot(0, lambda: self.helfer(["behalten" if box.clickedButton() is behalten else "zurueck"]))

        self.helfer(["anwenden", json.dumps(self.k, ensure_ascii=False)], laeuft)

    def schalten(self):
        if self.lage() == "aus":
            self.scharf()
        elif QMessageBox.question(self, "Ausschalten?", "VD Firewall ausschalten? (ufw wird wieder aktiv, falls es vorher lief.)") == QMessageBox.StandardButton.Yes:
            self.helfer(["aus"])
        self.zeichnen()

    def geaendert(self):
        """Einstellung geändert: läuft die Firewall, wird mit Sicherung neu geladen, sonst gilt es beim Scharfschalten."""
        if self.lage() == "an":
            self.scharf()
        self.zeichnen()

    def profil(self, name):
        if name != self.k["profil"]:
            eigene = [r for r in self.k["regeln"] if r not in regeln.vorgabe(self.k["profil"])]
            self.k.update(profil=name, regeln=regeln.vorgabe(name) + eigene)
            QTimer.singleShot(0, self.geaendert)

    def neue_regel(self):
        d = NeueRegel(self)
        if d.exec():
            try:
                self.k = regeln.pruefen(dict(self.k, regeln=self.k["regeln"] + [d.regel()]))
            except ValueError as e:
                return QMessageBox.warning(self, "Neue Regel", str(e))
            self.geaendert()

    def regel_weg(self, r):
        self.k["regeln"].remove(r)
        self.geaendert()

    def setzen(self, feld, wert):
        self.k[feld] = wert
        QTimer.singleShot(0, self.geaendert)

    def sperren(self, ip):
        frage = f"Ausgehende Verbindungen zu {ip} sperren?\n\nBei großen Anbietern teilen sich viele Dienste eine Adresse."
        if QMessageBox.question(self, "Ziel sperren", frage) == QMessageBox.StandardButton.Yes:
            self.helfer(["sperren", ip], lambda _: self.k["ziele"].append(ip))

    def freigeben(self, ip):
        self.helfer(["freigeben", ip], lambda _: self.k["ziele"].remove(ip))

    def angreifer_holen(self):
        def da(aus):
            self.angreifer = json.loads(aus or "[]")
        self.helfer(["lage"], da)

    # ----- Zeichnen -----
    def zeigen(self, i):
        self.seiten.setCurrentIndex(i)
        self.zeichnen()

    def kopf(self, v, titel):
        leeren(v)
        lage = self.lage()
        zustand = {"an": "SCHARF", "aus": "AUS", "probe": "PROBE"}[lage]
        v.addLayout(reihe(label(titel, "gross"), label("SYSTEM STATE: " + zustand, "zustand_" + lage), None))

    def zeichnen(self):
        i = self.seiten.currentIndex()
        v = self.inhalt[i]
        (self.seite_firewall, self.seite_programme, self.seite_ziele, self.seite_angreifer, self.seite_phishing)[i](v)
        v.addStretch()

    def auffrischen_programme(self):
        if self.seiten.currentIndex() in (1, 4) and not QApplication.activeModalWidget():
            self.zeichnen()

    def seite_firewall(self, v):
        self.kopf(v, "Firewall")
        an = self.lage() != "aus"
        k, kv = karte(f"Dieser Rechner ({socket.gethostname()})")
        s = QPushButton("Firewall an" if an else "Firewall aus")
        s.setObjectName("schalter")
        s.setCheckable(True)
        s.setChecked(an)
        s.clicked.connect(lambda _=False: self.schalten())
        p = QComboBox()
        p.addItems(regeln.PROFILE)
        p.setCurrentText(self.k["profil"])
        p.currentTextChanged.connect(self.profil)
        log = QCheckBox("Protokollieren")
        log.setChecked(self.k["protokoll"])
        log.toggled.connect(lambda w: self.setzen("protokoll", w))
        kv.addLayout(reihe(s, label("Eingehend: alles blockiert" if an else "Eingehend: ungefiltert durch VD", "pille"), label("Ausgehend: frei", "pille"), p, None, log))
        for r in self.k["regeln"]:
            port = f"{r['proto'].upper()} {r['port']}"
            breit = label(port, "titel")
            breit.setMinimumWidth(170)
            ende = label("🔒") if r["fest"] else knopf("✕", lambda r=r: self.regel_weg(r))
            kv.addWidget(zeile("orange" if r["ueberall"] else "blau", breit, label(r["name"]), None,
                               label("von überall" if r["ueberall"] else "nur Heimnetz", "pille"), ende))
        breit = label("ICMP", "titel")
        breit.setMinimumWidth(170)
        kv.addWidget(zeile("orange", breit, label("Ping (gedrosselt)"), None, label("von überall", "pille")))
        kv.addLayout(reihe(knopf("+ Regel", self.neue_regel, "plus"), None))
        v.addWidget(k)
        k, kv = karte("Abwehr")
        a = QCheckBox("Port-Scan und Passwort-Raten aussperren (1 Stunde)")
        a.setChecked(self.k["abwehr"])
        a.toggled.connect(lambda w: self.setzen("abwehr", w))
        kv.addWidget(a)
        v.addWidget(k)

    def seite_programme(self, v):
        self.kopf(v, "Programme")
        liste = netz.jetzt()
        k, kv = karte("Wer redet mit wem", f"{len(liste)} Verbindungen")
        neu = sorted({ip for _, ip, _ in liste if ip not in self.namen})[:40]
        if neu:
            self.namen.update({ip: "" for ip in neu})

            def aufloesen():
                for ip in neu:
                    try:
                        self.namen[ip] = socket.gethostbyaddr(ip)[0]
                    except OSError:
                        pass
                self.namen_da.emit()
            threading.Thread(target=aufloesen, daemon=True).start()
        for programm, ip, port in liste[:80]:
            breit = label(programm, "titel")
            breit.setMinimumWidth(170)
            name = self.namen.get(ip)
            ende = label("gesperrt", "pille") if ip in self.k["ziele"] else knopf("Ziel sperren", lambda ip=ip: self.sperren(ip))
            kv.addWidget(zeile("blau", breit, label(f"{name}  ({ip}) :{port}" if name else f"{ip} :{port}"), None, ende))
        v.addWidget(k)

    def seite_ziele(self, v):
        self.kopf(v, "Gesperrte Ziele")
        k, kv = karte("Ausgehend gesperrt", f"{len(self.k['ziele'])}")
        for ip in self.k["ziele"]:
            kv.addWidget(zeile("orange", label(ip, "titel"), None, knopf("freigeben", lambda ip=ip: self.freigeben(ip))))

        def von_hand():
            ip, ok = QInputDialog.getText(self, "Ziel sperren", "IP-Adresse:")
            if ok and ip.strip():
                try:
                    self.sperren(str(regeln.ziel_pruefen(ip.strip())))
                except ValueError as e:
                    QMessageBox.warning(self, "Ziel sperren", str(e))
        kv.addLayout(reihe(knopf("+ Adresse", von_hand, "plus"), None))
        v.addWidget(k)

    def seite_angreifer(self, v):
        self.kopf(v, "Angreifer")
        k, kv = karte("Ausgesperrt", "" if self.angreifer is None else f"{len(self.angreifer)}")
        for a in self.angreifer or []:
            ip = str(a["ip"])
            kv.addWidget(zeile("orange", label(ip, "titel"), label(f"noch {int(a['rest']) // 60} Min"), None,
                               knopf("freigeben", lambda ip=ip: self.helfer(["entbannen", ip], lambda _: self.angreifer_holen()))))
        if self.angreifer == []:
            kv.addWidget(label("Niemand ausgesperrt.", "leise"))
        kv.addLayout(reihe(knopf("Aktualisieren", self.angreifer_holen), None))
        v.addWidget(k)

    def seite_phishing(self, v):
        self.kopf(v, "Phishing-Schutz")
        k, kv = karte("DNS-Filter")
        text = {True: "Aktiv: Dein DNS weist gesperrte Namen ab (z. B. AdGuard mit Phishing-Listen).",
                False: "Nicht aktiv: Dein DNS filtert nicht. Stell AdGuard mit Phishing-Listen als DNS ein.",
                None: "Wird geprüft … (oder gerade kein Netz)"}[self.filtert]
        kv.addWidget(zeile("blau" if self.filtert else "orange", label(text, umbruch=True)))
        kv.addWidget(label("Browser mit eigenem „sicherem DNS“ (DoH) umgehen den Filter. In Mails warnt Visual Death Mail ab 0.18.", "leise", True))
        v.addWidget(k)


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Visual Death Firewall")
    app.setDesktopFileName("visual-death-firewall")
    app.setWindowIcon(QIcon(str(ablage.ICON)))
    still = "--tray" in sys.argv      # Autostart: nur das Schild in der Leiste
    if ablage.schon_offen(zeigen=not still):
        return
    for _ in range(40 if still else 0):      # beim Anmelden ist die Systemleiste oft noch nicht da
        if QSystemTrayIcon.isSystemTrayAvailable():
            break
        time.sleep(0.5)
    f = Fenster()
    f.ablage = ablage.Ablage(f)
    if not (still and f.ablage.tray):
        f.show()
    if not Path(__file__).resolve().parent.parent.joinpath(".git").exists():
        QTimer.singleShot(3000, lambda: update_ui.suchen(f))
    app.exec()
    if f.neustart:
        f.ablage.server.close()
        os.execv(sys.executable, [sys.executable, "-m", "vdfw", *sys.argv[1:]])
