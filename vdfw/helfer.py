#!/usr/bin/python3 -I
"""Root-Teil der VD Firewall (liegt in /usr/local/lib/vd-firewall, Aufruf über pkexec).

  anwenden <json>   Regeln laden; ohne „behalten“ nimmt sie ein Zeitschalter nach 60 s zurück
  behalten          dauerhaft machen (auch nach dem Neustart), ufw ablösen
  zurueck           letzten behaltenen Stand laden bzw. alles entfernen
  aus               Firewall ausschalten; war ufw vorher an, wieder einschalten
  sperren|freigeben <ip>   Ziel ausgehend sperren
  entbannen <ip>    Angreifer freilassen
  lage              gesperrte Angreifer als JSON"""
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import regeln  # noqa: E402

ORT = Path("/etc/vd-firewall")
KONFIG, REGELN, UFW_MERKER = ORT / "config.json", ORT / "regeln.nft", ORT / "ufw-war-an"
PROBE = Path("/run/vd-firewall")
ENV = {"PATH": "/usr/bin", "LANG": "C"}


def run(*a, eingabe=None, muss=True):
    r = subprocess.run(a, input=eingabe, capture_output=True, text=True, env=ENV, timeout=60)
    if muss and r.returncode:
        raise RuntimeError(f"{a[0]}: {(r.stderr or r.stdout).strip()[:400]}")
    return r


def schreiben(pfad: Path, text: str):
    pfad.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = pfad.with_suffix(".neu")
    tmp.write_text(text)
    os.chmod(tmp, 0o644)
    tmp.replace(pfad)


def timer_weg():
    run("/usr/bin/systemctl", "stop", "vdfw-rueckweg.timer", muss=False)
    run("/usr/bin/systemctl", "reset-failed", "vdfw-rueckweg.service", "vdfw-rueckweg.timer", muss=False)


def anwenden(text: str):
    k = regeln.pruefen(json.loads(text))
    programm = regeln.nft(k)
    run("/usr/bin/nft", "-c", "-f", "-", eingabe=programm)
    timer_weg()
    schreiben(PROBE / "probe.json", json.dumps(k, ensure_ascii=False))
    # erst der Rückweg, dann die Regeln: scheitert der Zeitschalter, wird nichts geladen
    run("/usr/bin/systemd-run", "--unit=vdfw-rueckweg", "--on-active=60", "--timer-property=AccuracySec=1s",
        "/usr/bin/python3", "-I", str(Path(__file__).resolve()), "zurueck")
    run("/usr/bin/nft", "-f", "-", eingabe=programm)


def speichern(k: dict):
    schreiben(KONFIG, json.dumps(k, ensure_ascii=False, indent=1))
    schreiben(REGELN, regeln.nft(k))


def behalten():
    probe = PROBE / "probe.json"
    if not probe.exists() or run("/usr/bin/systemctl", "is-active", "-q", "vdfw-rueckweg.timer", muss=False).returncode:
        raise RuntimeError("Die 60 Sekunden sind abgelaufen, der alte Stand gilt wieder.")
    speichern(regeln.pruefen(json.loads(probe.read_text())))
    timer_weg()
    probe.unlink()
    run("/usr/bin/systemctl", "enable", "vd-firewall.service")
    run("/usr/bin/systemctl", "restart", "vd-firewall.service")
    if Path("/usr/bin/ufw").exists() and "Status: active" in run("/usr/bin/ufw", "status", muss=False).stdout:
        # zwei Firewalls nebeneinander: ufw würde die hier erlaubten Ports weiter sperren
        schreiben(UFW_MERKER, "1\n")
        run("/usr/bin/ufw", "disable")


def zurueck():
    (PROBE / "probe.json").unlink(missing_ok=True)
    if REGELN.exists() and not run("/usr/bin/systemctl", "is-enabled", "-q", "vd-firewall.service", muss=False).returncode:
        run("/usr/bin/nft", "-f", str(REGELN))
    else:
        run("/usr/bin/nft", "delete", "table", "inet", "vdfw", muss=False)


def aus():
    timer_weg()
    (PROBE / "probe.json").unlink(missing_ok=True)
    if UFW_MERKER.exists():      # erst die alte wieder hoch, dann unsere weg: nie ungeschützt
        run("/usr/bin/ufw", "--force", "enable")
        run("/usr/bin/systemctl", "enable", "ufw.service")
        UFW_MERKER.unlink()
    run("/usr/bin/systemctl", "disable", "vd-firewall.service", muss=False)
    run("/usr/bin/systemctl", "stop", "vd-firewall.service", muss=False)
    run("/usr/bin/nft", "delete", "table", "inet", "vdfw", muss=False)


def ziel(befehl: str, adresse: str):
    a = regeln.ziel_pruefen(adresse)
    k = regeln.pruefen(json.loads(KONFIG.read_text()) if KONFIG.exists() else regeln.standard())
    ziele = [z for z in k["ziele"] if z != str(a)] + ([str(a)] if befehl == "sperren" else [])
    k["ziele"] = ziele
    speichern(k)
    element = ("inet", "vdfw", f"ziele{a.version}", "{", str(a), "}")
    run("/usr/bin/nft", "add" if befehl == "sperren" else "delete", "element", *element, muss=False)


def lage() -> list[dict]:
    aus_ = []
    for v in (4, 6):
        r = run("/usr/bin/nft", "-j", "list", "set", "inet", "vdfw", f"angreifer{v}", muss=False)
        if r.returncode:
            continue
        for o in json.loads(r.stdout).get("nftables", []):
            for el in o.get("set", {}).get("elem", []):
                el = el.get("elem", el) if isinstance(el, dict) else {"val": el}
                aus_.append({"ip": el.get("val"), "rest": el.get("expires", 0)})
    return aus_


def main(argv: list[str]) -> int:
    try:
        match argv:
            case ["anwenden", text]:
                anwenden(text)
            case ["behalten"]:
                behalten()
            case ["zurueck"]:
                zurueck()
            case ["aus"]:
                aus()
            case [("sperren" | "freigeben") as b, adresse]:
                ziel(b, adresse)
            case ["entbannen", adresse]:
                a = regeln.ziel_pruefen(adresse)
                run("/usr/bin/nft", "delete", "element", "inet", "vdfw", f"angreifer{a.version}", "{", str(a), "}")
            case ["lage"]:
                print(json.dumps(lage()))
            case _:
                print(__doc__, file=sys.stderr)
                return 2
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
