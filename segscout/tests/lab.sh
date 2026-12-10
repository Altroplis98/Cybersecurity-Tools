#!/usr/bin/env bash
# Builds a fake multi-subnet network on loopback (127.20.0.0/16) with iptables,
# runs segscout against it and checks the results. Needs root (for iptables)
# and Linux. Touches nothing outside 127.20.0.0/16.
#
#   sudo tests/lab.sh test     # build lab, run checks, tear down
#   sudo tests/lab.sh up       # build lab and leave it running
#   sudo tests/lab.sh down     # tear it down
#
# Lab layout
#   127.20.1.0/24   USERS    .1 ssh open, .25 smb open, .26 up (no ports, RST)
#   127.20.5.0/24   SERVERS  .10 http+https open, .254 rdp open
#   127.20.50.0/24  OT       everything dropped (canary .10 also dropped)
#   127.20.60.0/24  OT-LEAK  .20 modbus/502 open, rest dropped (no .1/.254)
#   127.20.70.0/24  RESET    firewall answers every SYN with a TCP reset
#   127.20.80.0/24  UNREACH  firewall answers with ICMP host-unreachable
#   everything else in 127.20.0.0/16 is silently dropped
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOL="${SEGSCOUT:-python3 $HERE/../segscout.py}"
CHAIN=SEGLAB
PIDFILE=/tmp/segscout-lab.pid

up() {
  iptables -N $CHAIN 2>/dev/null || iptables -F $CHAIN
  iptables -C INPUT -d 127.20.0.0/16 -j $CHAIN 2>/dev/null || \
    iptables -I INPUT -d 127.20.0.0/16 -j $CHAIN
  iptables -A $CHAIN -p tcp -d 127.20.70.0/24 -j REJECT --reject-with tcp-reset
  iptables -A $CHAIN -d 127.20.80.0/24 -j REJECT --reject-with icmp-host-unreachable
  for ip in 127.20.1.1 127.20.1.25 127.20.1.26 127.20.5.10 127.20.5.254 127.20.60.20; do
    iptables -A $CHAIN -d $ip -j ACCEPT
  done
  iptables -A $CHAIN -j DROP
  python3 - <<'EOF' &
import socket, time
binds = [("127.20.1.1", 22), ("127.20.1.25", 445), ("127.20.5.10", 80),
         ("127.20.5.10", 443), ("127.20.5.254", 3389), ("127.20.60.20", 502)]
socks = []
for ip, port in binds:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port)); s.listen(512); socks.append(s)
while True:
    time.sleep(3600)
EOF
  echo $! > $PIDFILE
  sleep 0.5
  echo "lab up (listener pid $(cat $PIDFILE))"
}

down() {
  [ -f $PIDFILE ] && kill "$(cat $PIDFILE)" 2>/dev/null || true
  rm -f $PIDFILE
  iptables -D INPUT -d 127.20.0.0/16 -j $CHAIN 2>/dev/null || true
  iptables -F $CHAIN 2>/dev/null || true
  iptables -X $CHAIN 2>/dev/null || true
  echo "lab down"
}

check() {  # check "description" python-expression-on-report  report.json
  if python3 -c "import json,sys; r=json.load(open('$3')); sys.exit(0 if ($2) else 1)"; then
    echo "  PASS  $1"
  else
    echo "  FAIL  $1"; FAILED=1
  fi
}

run_tests() {
  FAILED=0
  OUT=$(mktemp -d)
  echo "== discover, smart mode over 127.20.0.0/16 (256 /24s)"
  $TOOL discover 127.20.0.0/16 -t 0.5 -q -o "$OUT/disc"
  H="[h['ip'] for h in r['hosts']]"
  B="{b['block']: b['status'] for b in r['blocks']}"
  check "found USERS gateway .1"           "'127.20.1.1' in $H" "$OUT/disc.json"
  check "expanded USERS and found .25/.26" "'127.20.1.25' in $H and '127.20.1.26' in $H" "$OUT/disc.json"
  check "found SERVERS via .254 seed"      "'127.20.5.10' in $H" "$OUT/disc.json"
  check "OT subnet stays silent"           "'127.20.50.0/24' not in $B" "$OUT/disc.json"
  check "RESET subnet flagged"             "$B.get('127.20.70.0/24') == 'suspected-reset'" "$OUT/disc.json"
  check "UNREACH subnet seen as routed"    "$B.get('127.20.80.0/24') == 'routed-no-hosts'" "$OUT/disc.json"
  check "OT-LEAK .20 missed by smart mode (expected: no .1/.254)" "'127.20.60.20' not in $H" "$OUT/disc.json"

  echo "== discover --full on the leaky OT /24"
  $TOOL discover 127.20.60.0/24 --discovery-ports 22,502 -t 0.5 -q --json "$OUT/leak.json"
  check "full sweep finds modbus host"     "[h['open'] for h in r['hosts']] == [[502]]" "$OUT/leak.json"

  echo "== segment test from a fake USER-VLAN"
  $TOOL segment -t 0.5 -q --source USER-VLAN -o "$OUT/seg" \
    --zone "SERVERS=127.20.5.0/24:only=80,443" \
    --zone "OT=127.20.50.0/24:deny" --canary OT=127.20.50.10 \
    --zone "OT-LEAK=127.20.60.0/24:deny" \
    --zone "RESET=127.20.70.0/24:deny" \
    --zone "UNREACH=127.20.80.0/24:deny" || true
  Z="{z['zone']: (z['verdict'], z['result']) for z in r['zones']}"
  check "SERVERS: rdp is a violation"      "$Z['SERVERS'] == ('OPEN', 'FAIL')" "$OUT/seg.json"
  check "OT: silent with canary = PASS"    "$Z['OT'] == ('SILENT', 'PASS')" "$OUT/seg.json"
  check "OT-LEAK: modbus reachable = FAIL" "$Z['OT-LEAK'] == ('OPEN', 'FAIL')" "$OUT/seg.json"
  check "RESET: resets only = REVIEW"      "$Z['RESET'] == ('RST-ONLY', 'REVIEW')" "$OUT/seg.json"
  check "UNREACH: icmp reject = PASS"      "$Z['UNREACH'] == ('SILENT', 'PASS')" "$OUT/seg.json"

  echo "== merge two runs"
  $TOOL merge "$OUT/seg.json" "$OUT/seg.json" -o "$OUT/matrix" >/dev/null
  if grep -q "OT-LEAK" "$OUT/matrix.md"; then echo "  PASS  matrix written"; else echo "  FAIL  matrix"; FAILED=1; fi

  echo "outputs left in $OUT"
  return $FAILED
}

case "${1:-test}" in
  up) up ;;
  down) down ;;
  test) trap down EXIT; up; run_tests ;;
  *) echo "usage: $0 [up|down|test]"; exit 1 ;;
esac
