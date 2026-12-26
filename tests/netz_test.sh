#!/bin/sh
# Echter Test mit Paketen: zwei weggeworfene Netz-Namensräume, verbunden per veth. Die Firewall des Rechners bleibt unberührt.
set -eu
[ "$(id -u)" = 0 ] || { echo "sudo sh tests/netz_test.sh" >&2; exit 1; }
cd "$(dirname "$0")/.."
S=vdfwt-s$$ C=vdfwt-c$$
ende() { for n in $S $C; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del $n 2>/dev/null || true; done; }
trap ende EXIT
ip netns add $S; ip netns add $C
ip link add vs$$ netns $S type veth peer name vc$$ netns $C
ip -n $S addr add 10.199.0.1/24 dev vs$$; ip -n $C addr add 10.199.0.2/24 dev vc$$
for n in "$S vs$$" "$C vc$$"; do set -- $n; ip -n $1 link set $2 up; ip -n $1 link set lo up; done
PYTHONDONTWRITEBYTECODE=1 python3 -c 'from vdfw import regeln; print(regeln.nft(regeln.standard()))' | ip netns exec $S nft -f -
horchen() { ip netns exec $1 python3 -I -c 'import socket,sys,time
s=[]
for p in sys.argv[1:]:
    x=socket.socket(); x.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); x.bind(("0.0.0.0",int(p))); x.listen(100); s.append(x)
time.sleep(60)' $2 $3 & }
horchen $S 22 8080; horchen $C 9000 9001; sleep 1
geht() { ip netns exec $1 timeout 3 python3 -I -c 'import socket,sys; socket.create_connection((sys.argv[1],int(sys.argv[2])),1).close()' $2 $3 2>/dev/null; }
F=0
pruefe() { if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FEHL $3"; F=1; fi; }
erg() { if geht "$@"; then echo ja; else echo nein; fi; }
pruefe "$(erg $C 10.199.0.1 22)" ja   "erlaubter Port (SSH) aus dem Heimnetz offen"
pruefe "$(erg $C 10.199.0.1 8080)" nein "nicht erlaubter Port zu"
pruefe "$(erg $S 10.199.0.2 9000)" ja  "eigene Verbindung nach außen geht"
ip netns exec $C python3 -I -c 'import socket
for p in range(2000,2040):
    s=socket.socket(); s.setblocking(False); s.connect_ex(("10.199.0.1",p))
import time; time.sleep(1)'
pruefe "$(erg $C 10.199.0.1 22)" nein "nach Port-Scan ausgesperrt"
ip netns exec $S nft list set inet vdfw angreifer4 | grep -q 10.199.0.2 && G=ja || G=nein
pruefe $G ja "Angreifer steht auf der Sperrliste"
pruefe "$(erg $S 10.199.0.2 9001)" ja "eigene Verbindung zum Gesperrten geht weiter"
ip netns exec $S nft add element inet vdfw ziele4 '{ 10.199.0.2 }'
pruefe "$(erg $S 10.199.0.2 9000)" nein "gesperrtes Ziel ausgehend blockiert"
exit $F
