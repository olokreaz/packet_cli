#!/usr/bin/env bash
# Local end-to-end check for packet_cli. No external network, no root.
set -u
cd "$(dirname "$0")/.."
BIN=./build/packet_cli
TMP=$(mktemp -d)
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  rm -rf "$TMP"
}
trap cleanup EXIT

hexof() { od -An -tx1 "$1" | tr -d ' \n'; }
fail=0
check() { if [ "$2" -eq 0 ]; then echo "  ok   $1"; else echo "  FAIL $1"; fail=1; fi; }

echo "1. jit and native engines produce the same payload"
$BIN run -- examples/dns_query.cpp > "$TMP/a.txt" 2>&1
$BIN run --engine native -- examples/dns_query.cpp > "$TMP/b.txt" 2>&1
diff -q "$TMP/a.txt" "$TMP/b.txt" >/dev/null; check "jit == native" $?
$BIN run -O0 -- examples/dns_query.cpp > "$TMP/c.txt" 2>&1
diff -q "$TMP/a.txt" "$TMP/c.txt" >/dev/null; check "-O2 == -O0" $?

echo "2. script arguments become ctx->args and ctx->json"
$BIN run -- examples/json_packet.cpp name="bob" count=3 retry > "$TMP/args.txt" 2>&1
check "string+int+flag pushed as json" \
      "$(grep -q 'ascii: {"name":"bob","count":3,"retry":true}' "$TMP/args.txt" && echo 0 || echo 1)"
$BIN run --json '{"x":[1,2],"y":true}' -- examples/json_packet.cpp name="ignored" > "$TMP/json.txt" 2>&1
check "--json replaces ctx->json" \
      "$(grep -q 'ascii: {"x":\[1,2\],"y":true}' "$TMP/json.txt" && echo 0 || echo 1)"
$BIN run -- examples/json_packet.cpp cfg='{"a":1}' > "$TMP/nested.txt" 2>&1
check "json-valued argument survives quoting" \
      "$(grep -q 'ascii: {"cfg":{"a":1}}' "$TMP/nested.txt" && echo 0 || echo 1)"

echo "3. udp send + reply"
python3 - "$TMP" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 19001)); s.settimeout(10)
try:
    data, addr = s.recvfrom(65535)
    open(sys.argv[1] + "/udp_in.bin", "wb").write(data)
    s.sendto(b"ECHO:" + data, addr)
finally:
    s.close()
PY
PIDS+=($!)
sleep 0.5
$BIN -h 127.0.0.1 -port 19001 --udp -- examples/udp_echo.cpp --reply > "$TMP/udp_send.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "server got the payload" \
      "$([ "$(hexof "$TMP/udp_in.bin")" = "$(printf 'HELLO #1' | od -An -tx1 | tr -d ' \n')" ] && echo 0 || echo 1)"
check "client got the reply" "$(grep -q 'ECHO:HELLO #1' "$TMP/udp_send.txt" && echo 0 || echo 1)"

echo "4. udp recv: process_packet() answers the sender"
$BIN recv --udp -port 19002 -- examples/udp_echo.cpp > "$TMP/recv.txt" 2>&1 &
PIDS+=($!)
sleep 0.5
python3 - <<'PY' > "$TMP/client.txt" 2>&1
import socket
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.settimeout(3)
c.sendto(b"HELLO #7", ("127.0.0.1", 19002))
data, _ = c.recvfrom(65535)
print("reply:", data.decode())
PY
wait "${PIDS[-1]}" 2>/dev/null
check "client received ECHO:HELLO #7" "$(grep -q 'reply: ECHO:HELLO #7' "$TMP/client.txt" && echo 0 || echo 1)"
check "process_packet log printed" "$(grep -q 'udp_echo: 8 bytes #1' "$TMP/recv.txt" && echo 0 || echo 1)"
check "received bytes also dissected" "$(grep -q 'HELLO #7' "$TMP/recv.txt" && echo 0 || echo 1)"

echo "5. udp json round trip"
$BIN recv --udp -port 19007 -- examples/json_packet.cpp > "$TMP/jrecv.txt" 2>&1 &
PIDS+=($!)
sleep 0.5
python3 - <<'PY' > "$TMP/jclient.txt" 2>&1
import socket
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.settimeout(3)
c.sendto(b'{"name":"bob","count":3}', ("127.0.0.1", 19007))
data, _ = c.recvfrom(65535)
print("reply:", data.decode())
PY
wait "${PIDS[-1]}" 2>/dev/null
check "script parsed the json fields" "$(grep -q 'name="bob", count=3' "$TMP/jrecv.txt" && echo 0 || echo 1)"
check "script answered with json" \
      "$(grep -q 'reply: {"seen":1,"name":"bob","count":3}' "$TMP/jclient.txt" && echo 0 || echo 1)"

echo "6. tcp send + reply"
python3 - <<'PY' &
import socket
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.settimeout(10)
srv.bind(("127.0.0.1", 19003)); srv.listen(1)
c, _ = srv.accept()
open("/tmp/packet_cli_tcp_req.bin", "wb").write(c.recv(65535))
c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
c.close(); srv.close()
PY
PIDS+=($!)
sleep 0.5
$BIN -h 127.0.0.1 -port 19003 --tcp -- examples/tcp_http_get.cpp --reply > "$TMP/tcp_send.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "http request reached the server" \
      "$(grep -q 'GET / HTTP/1.0' /tmp/packet_cli_tcp_req.bin 2>/dev/null && echo 0 || echo 1)"
check "process_packet printed the status line" \
      "$(grep -q 'HTTP/1.1 200 OK' "$TMP/tcp_send.txt" && echo 0 || echo 1)"
rm -f /tmp/packet_cli_tcp_req.bin

echo "7. tcp recv --listen and --connect"
python3 -c "import socket;s=socket.create_connection(('127.0.0.1',19004));s.sendall(b'first-chunk');s.close()" &
PIDS+=($!)
$BIN recv --tcp -port 19004 --count 1 --timeout 5000 --hex > "$TMP/tcp_recv.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "listen mode received the stream" "$(grep -q 'first-chunk' "$TMP/tcp_recv.txt" && echo 0 || echo 1)"

python3 - <<'PY' &
import socket
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.settimeout(8); srv.bind(("127.0.0.1", 19006)); srv.listen(1)
try:
    c, _ = srv.accept(); c.sendall(b"220 banner ready\r\n"); c.close()
except Exception:
    pass
srv.close()
PY
PIDS+=($!)
sleep 0.5
$BIN recv --tcp --connect -h 127.0.0.1 -port 19006 --count 1 --timeout 3000 > "$TMP/banner.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "connect mode pulled the banner" "$(grep -q '220 banner ready' "$TMP/banner.txt" && echo 0 || echo 1)"

echo "8. failures are reported"
printf '#include "packet/script_api.hpp"\nextern "C" void payload(pk::Buffer&, const pk::Ctx*) { nope(); }\n' \
  > "$TMP/broken.cpp"
$BIN run -- "$TMP/broken.cpp" > "$TMP/err.txt" 2>&1; [ $? -ne 0 ]
check "compile error rejected" $?
check "clang diagnostics shown" "$(grep -q 'nope' "$TMP/err.txt" && echo 0 || echo 1)"
printf '#include "packet/script_api.hpp"\nextern "C" int other() { return 1; }\n' > "$TMP/nopayload.cpp"
$BIN run -- "$TMP/nopayload.cpp" >/dev/null 2>&1; [ $? -ne 0 ]; check "missing payload() rejected" $?
$BIN run -- "$TMP/does_not_exist.cpp" >/dev/null 2>&1; [ $? -ne 0 ]; check "missing file rejected" $?
$BIN --raw -h 127.0.0.1 -port 19005 -- examples/raw_udp.cpp >/dev/null 2>&1; [ $? -ne 0 ]
check "raw without CAP_NET_RAW fails cleanly" $?

echo "9. prebuilt shared object"
$BIN build --script examples/udp_echo.cpp --out "$TMP/udp_echo.so" >/dev/null 2>&1
check "build produced a .so" "$([ -f "$TMP/udp_echo.so" ] && echo 0 || echo 1)"
$BIN run --engine native -- "$TMP/udp_echo.so" > "$TMP/so_run.txt" 2>&1
check "prebuilt .so runs" "$(grep -q 'HELLO #1' "$TMP/so_run.txt" && echo 0 || echo 1)"
$BIN run --engine jit -- "$TMP/udp_echo.so" >/dev/null 2>&1; [ $? -ne 0 ]
check "jit refuses a .so" $?

echo "10. clang ir command"
$BIN ir --script examples/udp_echo.cpp 2>/dev/null | grep -q 'define.*@payload'
check "ir emits payload()" $?

echo
if [ "$fail" -eq 0 ]; then echo "all checks passed"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
