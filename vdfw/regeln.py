"""Aus der Konfiguration wird das nftables-Regelwerk. Reine Funktionen, ohne Root und ohne Qt.

Grundsatz: Der Alltag bleibt unangetastet. Ausgehend ist alles frei (bis auf selbst gesperrte Ziele), und Antworten auf eigene
Verbindungen gehen als Erstes durch. Gefiltert wird nur, was von außen neu anklopft."""
import ipaddress
import re

HEIM4 = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16"
HEIM6 = "fe80::/10, fc00::/7"
PROFILE = ("heimnetz", "arbeitsplatz", "server")


def regel(name, proto, port, ueberall=False, fest=False):
    return {"name": name, "proto": proto, "port": port, "ueberall": ueberall, "fest": fest}


def vorgabe(profil: str) -> list[dict]:
    mdns = regel("Geräte finden (mDNS)", "udp", "5353")
    if profil == "arbeitsplatz":
        return [mdns]
    ssh = regel("SSH", "tcp", "22", fest=True)
    if profil == "server":
        return [ssh, regel("Web", "tcp", "80", True), regel("Web (HTTPS)", "tcp", "443", True)]
    return [ssh, regel("KDE Connect", "tcp", "1714-1764"), regel("KDE Connect", "udp", "1714-1764"), regel("Paket-Cache (pacoloco)", "tcp", "9129"),
            mdns, regel("Tailscale", "udp", "41641", True)]


def standard(profil: str = "heimnetz") -> dict:
    return {"profil": profil, "regeln": vorgabe(profil), "abwehr": True, "protokoll": False, "ziele": []}


def pruefen(k: dict) -> dict:
    """Streng prüfen und neu zusammensetzen: Der Helfer läuft als root und übernimmt nichts Ungeprüftes in das Regelwerk."""
    if not isinstance(k, dict) or k.get("profil") not in PROFILE:
        raise ValueError("Unbekanntes Profil")
    regeln = []
    for r in list(k.get("regeln", []))[:100]:
        port = str(r.get("port", ""))
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", port)
        if not m or not 0 < int(m[1]) <= int(m[2] or m[1]) <= 65535:
            raise ValueError(f"Ungültiger Port: {port[:20]}")
        if r.get("proto") not in ("tcp", "udp"):
            raise ValueError("Protokoll muss tcp oder udp sein")
        regeln.append(regel(str(r.get("name", ""))[:60], r["proto"], port, bool(r.get("ueberall")), bool(r.get("fest"))))
    ziele = [str(ziel_pruefen(z)) for z in list(k.get("ziele", []))[:500]]
    return {"profil": k["profil"], "regeln": regeln, "abwehr": bool(k.get("abwehr", True)), "protokoll": bool(k.get("protokoll")), "ziele": ziele}


def ziel_pruefen(text) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    a = ipaddress.ip_address(str(text))
    if a.is_loopback or a.is_unspecified or a.is_multicast:
        raise ValueError("Diese Adresse lässt sich nicht sperren")
    return a


def nft(k: dict) -> str:
    k = pruefen(k)
    ziele = [ipaddress.ip_address(z) for z in k["ziele"]]
    mengen = []
    for v, typ in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        inhalt = ", ".join(str(z) for z in ziele if z.version == v)
        mengen += [f"  set angreifer{v} {{ type {typ}; flags dynamic,timeout; timeout 1h; size 65535; }}",
                   f"  set scan{v} {{ type {typ}; flags dynamic,timeout; timeout 2m; size 65535; }}",
                   f"  set raten{v} {{ type {typ}; flags dynamic,timeout; timeout 5m; size 65535; }}",
                   f"  set ziele{v} {{ type {typ};{f' elements = {{ {inhalt} }}' if inhalt else ''} }}"]
    log = lambda was: f'    limit rate 6/minute log prefix "vdfw {was}: "' if k["protokoll"] else ""   # noqa: E731
    e = ["    type filter hook input priority -5; policy drop;",
         "    iif lo accept",
         "    ct state established,related accept",       # Surfen, Streamen, Musik: alles, was du selbst angefangen hast
         "    ct state invalid drop",
         "    icmp type echo-request limit rate over 10/second drop",
         "    icmpv6 type echo-request limit rate over 10/second drop",
         "    meta l4proto { icmp, ipv6-icmp } accept"]
    e += [f'    iifname "{n}" accept' for n in ("virbr*", "docker0", "br-*")]      # eigene virtuelle Netze auf diesem Rechner; Tailscale zählt wie das Heimnetz
    if k["abwehr"]:
        e += ["    ip saddr @angreifer4 drop", "    ip6 saddr @angreifer6 drop"]
    e += ["    udp sport 67 udp dport 68 accept",
          "    udp dport 546 ip6 saddr fe80::/10 accept",
          f"    ip saddr {{ {HEIM4} }} udp sport 1900 accept"]      # Fernseher und Lautsprecher antworten auf die Suche
    for r in k["regeln"]:
        treffer = f"{r['proto']} dport {r['port']}"
        quellen = [""] if r["ueberall"] else [f"ip saddr {{ {HEIM4} }} ", f"ip6 saddr {{ {HEIM6} }} "]
        if k["abwehr"] and r["proto"] == "tcp" and r["port"] == "22":      # Passwort-Raten
            for v, ip in ((4, "ip"), (6, "ip6")):
                e.append(f"    tcp dport 22 ct state new add @raten{v} {{ {ip} saddr limit rate over 6/minute burst 8 packets }} add @angreifer{v} {{ {ip} saddr }} drop")
        e += [f"    {q}{treffer} accept" for q in quellen]
    if k["abwehr"]:      # Port-Scan: nur TCP-Verbindungsversuche auf geschlossene Ports zählen, kein Rundruf-Rauschen
        for v, ip in ((4, "ip"), (6, "ip6")):
            e.append(f"    fib daddr type local tcp flags & (fin|syn|rst|ack) == syn add @scan{v} {{ {ip} saddr limit rate over 10/minute burst 15 packets }} "
                     f"add @angreifer{v} {{ {ip} saddr }}{' log prefix \"vdfw Angreifer: \"' if k['protokoll'] else ''} drop")
    if k["protokoll"]:
        e.append("    fib daddr type local" + log("verworfen")[3:])
    a = ["    type filter hook output priority -5; policy accept;",
         "    ip daddr @ziele4 reject", "    ip6 daddr @ziele6 reject"]
    return "\n".join(["table inet vdfw", "delete table inet vdfw", "table inet vdfw {", *mengen,
                      "  chain eingang {", *e, "  }", "  chain ausgang {", *a, "  }", "}", ""])
