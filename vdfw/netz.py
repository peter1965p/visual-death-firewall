"""Was gerade im Netz passiert, ohne Root: welches Programm mit wem redet und ob der DNS filtert."""
import ipaddress
import re
import socket
import subprocess


def verbindungen(ausgabe: str) -> list[tuple[str, str, int]]:
    """Ausgabe von `ss -tunpH` → (Programm, Gegenstelle, Port), ohne Doppel und ohne Verbindungen zu sich selbst."""
    aus = set()
    for z in ausgabe.splitlines():
        t = z.split()
        if len(t) < 6:
            continue
        adresse, _, port = t[5].rpartition(":")
        try:
            a = ipaddress.ip_address(adresse.strip("[]").split("%")[0])
        except ValueError:
            continue
        a = getattr(a, "ipv4_mapped", None) or a
        if a.is_loopback or a.is_unspecified or not port.isdigit():
            continue
        m = re.search(r'\(\("([^"]+)"', z)
        aus.add((m[1] if m else "System", str(a), int(port)))
    return sorted(aus, key=lambda v: (v[0] == "System", v[0].lower(), v[1], v[2]))


def jetzt() -> list[tuple[str, str, int]]:
    try:
        return verbindungen(subprocess.run(["ss", "-tunpH"], capture_output=True, text=True, timeout=5).stdout)
    except (OSError, subprocess.TimeoutExpired):
        return []


def dns_filtert() -> bool | None:
    """True, wenn der eingestellte DNS bekannte Werbe-/Verfolger-Namen nicht auflöst (z. B. AdGuard). None: kein Netz."""
    def auf(name):
        try:
            return {i[4][0] for i in socket.getaddrinfo(name, 443)} - {"0.0.0.0", "::"}
        except OSError:
            return set()
    if not auf("example.org"):
        return None
    return not auf("doubleclick.net")
