"""Schild in der Systemleiste: Fenster schließen versteckt nur. Grüner Punkt = scharf, roter = aus. Nur eine Instanz."""
from pathlib import Path

from PyQt6.QtCore import QEvent, QObject, QTimer, Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPixmap
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from . import update_ui

KANAL = "visual-death-firewall"
ICON = Path(__file__).resolve().parent / "assets" / "visual-death-firewall.svg"
PUNKT = {"an": "#2ecc71", "probe": "#e8d44d", "aus": "#e5484d"}
TEXT = {"an": "scharf", "probe": "Probe läuft", "aus": "AUS"}


def schon_offen(zeigen: bool = True) -> bool:
    """Läuft das Programm bereits, wird (außer beim Autostart) dessen Fenster nach vorn geholt."""
    s = QLocalSocket()
    s.connectToServer(KANAL)
    if not s.waitForConnected(300):
        return False
    s.write(b"zeigen\n" if zeigen else b"-\n")
    s.waitForBytesWritten(300)
    s.disconnectFromServer()
    return True


class Ablage(QObject):
    def __init__(self, fenster):
        super().__init__(fenster)
        self.f = fenster
        self.server = QLocalServer(self)
        QLocalServer.removeServer(KANAL)
        self.server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self.server.listen(KANAL)
        self.server.newConnection.connect(self._anklopfen)
        self.tray, self.stand = None, None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return      # ohne Systemleiste bleibt Schließen = Beenden
        self.tray = QSystemTrayIcon(QIcon(str(ICON)), self)
        self.menue = QMenu()
        self.menue.addAction("Öffnen").triggered.connect(lambda _=False: self.zeigen())
        self.menue.addAction("Nach Updates suchen").triggered.connect(lambda _=False: (self.zeigen(), update_ui.suchen(self.f, laut=True)))
        self.menue.addSeparator()
        self.menue.addAction("Beenden (Firewall bleibt wie sie ist)").triggered.connect(lambda _=False: self.beenden())
        self.tray.setContextMenu(self.menue)
        self.tray.activated.connect(self._klick)
        QApplication.instance().setQuitOnLastWindowClosed(False)
        fenster.installEventFilter(self)
        self.takt = QTimer(self, interval=10_000)
        self.takt.timeout.connect(self.anzeigen)
        self.takt.start()
        self.anzeigen()
        self.tray.show()

    def anzeigen(self):
        stand = self.f.lage()
        if stand == self.stand:
            return
        self.stand = stand
        bild = QPixmap(QIcon(str(ICON)).pixmap(64, 64))
        if not bild.isNull():
            p = QPainter(bild)
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.setPen(QColor("#0b0d12"))
            p.setBrush(QColor(PUNKT[stand]))
            w = bild.width()
            p.drawEllipse(int(w * .6), int(w * .6), int(w * .38), int(w * .38))
            p.end()
            self.tray.setIcon(QIcon(bild))
        self.tray.setToolTip(f"Visual Death Firewall · {TEXT[stand]}")

    def _anklopfen(self):
        c = self.server.nextPendingConnection()
        c.waitForReadyRead(500)
        c.disconnected.connect(c.deleteLater)
        if bytes(c.readLine()).strip() == b"zeigen":
            self.zeigen()

    def zeigen(self):
        self.f.setWindowState(self.f.windowState() & ~Qt.WindowState.WindowMinimized)
        self.f.show()
        self.f.raise_()
        self.f.activateWindow()
        self.f.zeichnen()

    def beenden(self):
        self.f.beenden = True
        self.tray.hide()
        QApplication.instance().quit()

    def _klick(self, grund):
        if grund == QSystemTrayIcon.ActivationReason.Trigger:
            self.f.hide() if self.f.isVisible() and not self.f.isMinimized() else self.zeigen()

    def eventFilter(self, obj, ereignis):
        if obj is self.f and ereignis.type() == QEvent.Type.Close and not self.f.beenden and not QApplication.instance().isSavingSession():
            ereignis.ignore()
            self.f.hide()
            return True
        return False
