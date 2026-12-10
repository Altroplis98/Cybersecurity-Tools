#!/usr/bin/env bash
# segscout-lite: bare-bones host discovery for pivot hosts without Python.
# Needs only bash and coreutils "timeout". Uses bash /dev/tcp, no root.
#
#   segscout-lite.sh 172.16.5.0/24
#   segscout-lite.sh 172.16.0.0/16 22,80,445,3389,5985
#   JOBS=100 TIMEOUT=1 segscout-lite.sh 10.10.10.0/24
#
# A refused connection (RST) still proves the host is up, so it is reported.
# Only scan networks you own or are authorized to test.
set -u
CIDR="${1:-}"
PORTS="${2:-22,80,135,139,443,445,3389,5985,8080}"
JOBS="${JOBS:-64}"
TIMEOUT="${TIMEOUT:-1}"
PING="${PING:-1}"

[ -z "$CIDR" ] && { sed -n '2,10p' "$0" 2>/dev/null || echo "usage: segscout-lite CIDR [ports]"; exit 1; }
command -v timeout >/dev/null || { echo "need coreutils 'timeout'"; exit 1; }

ip2int() { local IFS=.; set -- $1; echo $(( ($1<<24) + ($2<<16) + ($3<<8) + $4 )); }
int2ip() { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }

NET="${CIDR%/*}"; BITS="${CIDR#*/}"; [ "$BITS" = "$CIDR" ] && BITS=32
if [ "$BITS" -lt 16 ]; then echo "refusing ranges larger than /16 (got /$BITS)"; exit 1; fi
SIZE=$(( 1 << (32 - BITS) ))
BASE=$(( $(ip2int "$NET") & ~(SIZE - 1) & 0xFFFFFFFF ))
FIRST=$BASE; LAST=$(( BASE + SIZE - 1 ))
if [ "$SIZE" -gt 2 ]; then FIRST=$(( BASE + 1 )); LAST=$(( BASE + SIZE - 2 )); fi
HAVE_PING=0; [ "$PING" = 1 ] && command -v ping >/dev/null && HAVE_PING=1
IFS=, read -r -a PLIST <<< "$PORTS"

probe() {
  local ip=$1 open="" up="" p rc
  if [ $HAVE_PING = 1 ] && ping -c1 -W"$TIMEOUT" "$ip" >/dev/null 2>&1; then up="icmp"; fi
  for p in "${PLIST[@]}"; do
    err=$(timeout "$TIMEOUT" bash -c "exec 3<>/dev/tcp/$ip/$p" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then open="$open $p"
    elif [ -z "$up" ] && [[ "$err" == *refused* ]]; then up="rst"; fi   # RST = alive
  done
  if [ -n "$open" ]; then echo "[+] $ip up  open:$open"
  elif [ -n "$up" ]; then echo "[+] $ip up  ($up)"; fi
}

echo "[*] $CIDR: $(( LAST - FIRST + 1 )) hosts, ports $PORTS, $JOBS parallel, ${TIMEOUT}s timeout" >&2
for (( i=FIRST; i<=LAST; i++ )); do
  probe "$(int2ip $i)" &
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.05; done
done
wait
echo "[*] done" >&2
