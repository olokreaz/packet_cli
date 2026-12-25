#!/usr/bin/env bash
# Raw-socket check inside a private network namespace: builds a whole IPv4/UDP
# datagram in payload(), injects it through SOCK_RAW + IP_HDRINCL and captures
# it back with another raw socket. No root on the host required, only unshare.
set -u
cd "$(dirname "$0")/.."
BIN=$PWD/build/packet_cli
OUT=$(mktemp)

unshare -r -n -- bash -c '
set -u
ip link set lo up
"$0" recv --proto raw --raw-proto udp --host 127.0.0.1 --count 1 --timeout 4000 > "$1" 2>&1 &
RECV=$!
sleep 0.8
"$0" send --proto raw --host 127.0.0.1 --port 9999 --script examples/raw_udp.cpp || exit 3
wait $RECV || exit 4
' "$BIN" "$OUT"
rc=$?

echo "--- captured:"
cat "$OUT"
echo

fail=0
grep -q "IPv4 127.0.0.1 -> 127.0.0.1  proto=UDP(17)" "$OUT" || { echo "FAIL: no IPv4/UDP header"; fail=1; }
grep -q "csum=.* ok" "$OUT" || { echo "FAIL: bad IPv4 checksum"; fail=1; }
grep -q "UDP  40001 -> 9999" "$OUT" || { echo "FAIL: wrong UDP ports"; fail=1; }
grep -q "payload 16B: raw udp hello #1" "$OUT" || { echo "FAIL: payload mismatch"; fail=1; }
rm -f "$OUT"

if [ "$rc" -ne 0 ]; then echo "FAIL: raw pipeline exited with $rc"; fail=1; fi
if [ "$fail" -eq 0 ]; then echo "raw mode ok"; fi

echo "--- testing capture mode ---"
CAP_OUT=$(mktemp)
unshare -r -n -- bash -c '
set -e
ip link set lo up
"$0" capture --port 2281 --proto tcp --count 1 --timeout 4000 > "$1" 2>&1 &
CAP_PID=$!
sleep 0.5
python3 -c "
import socket
s = socket.socket(); s.bind((\"127.0.0.1\", 2281)); s.listen(1)
c = socket.socket(); c.connect((\"127.0.0.1\", 2281))
c.sendall(b\"TEST_CAPTURE_DATA\")
c.close(); s.close()
"
wait $CAP_PID
' "$BIN" "$CAP_OUT"
rc=$?

grep -q "TCP  .* -> 2281" "$CAP_OUT" || { echo "FAIL: capture mode missed TCP port 2281"; fail=1; }
rm -f "$CAP_OUT"

if [ "$fail" -eq 0 ]; then echo "capture mode ok"; fi
exit "$fail"
