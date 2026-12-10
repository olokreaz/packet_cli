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

echo "2b. typed config struct + wire header (magic/code/cmd/crc)"
$BIN run -- examples/wire_echo.cpp cmd=0x22 note="hi there" > "$TMP/wire.txt" 2>&1
check "struct fields became the header" \
      "$(grep -q '57 52 49 54 00 00 00 01  00 00 00 22' "$TMP/wire.txt" && echo 0 || echo 1)"
crc_bytes=$(python3 - <<'PY'
import struct, zlib
hdr = struct.pack(">III", 0x57524954, 1, 0x22) + b"\0\0\0\0"
crc = zlib.crc32(hdr + b"hi there") & 0xffffffff
print(" ".join("%02x" % b for b in struct.pack(">I", crc)))
PY
)
check "crc matches an independent crc32-ieee ($crc_bytes)" \
      "$(grep -q "$crc_bytes" "$TMP/wire.txt" && echo 0 || echo 1)"
$BIN run --json '{"metric":"mem","samples":9}' -- examples/wire_metrics.cpp > "$TMP/metric.txt" 2>&1
check "--json document fills the same struct" \
      "$(grep -q '"metric":"mem","samples":9' "$TMP/metric.txt" && echo 0 || echo 1)"
$BIN run -- examples/wire_echo.cpp bogus=1 > "$TMP/bogus.txt" 2>&1
check "unknown config key is reported" \
      "$(grep -q "no config field 'bogus'" "$TMP/bogus.txt" && echo 0 || echo 1)"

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

echo "5b. wire ping/pong over udp"
$BIN recv --udp -port 19311 --timeout 5000 -- examples/wire_echo.cpp > "$TMP/w_srv.txt" 2>&1 &
PIDS+=($!)
sleep 0.6
$BIN -h 127.0.0.1 -port 19311 --udp -- examples/wire_echo.cpp code=7 --reply > "$TMP/w_cli.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "server verified the frame (crc)" \
      "$(grep -q 'wire: #1 ok magic=0x57524954 code=7 cmd=0x10(ping)' "$TMP/w_srv.txt" && echo 0 || echo 1)"
check "client got pong back" "$(grep -q 'cmd=0x90(pong)' "$TMP/w_cli.txt" && echo 0 || echo 1)"

echo "5c. a frame with a broken crc is dropped"
$BIN recv --udp -port 19312 --timeout 3000 -- examples/wire_echo.cpp > "$TMP/w_bad.txt" 2>&1 &
PIDS+=($!)
sleep 0.6
python3 - <<'PY' > "$TMP/w_bad_cli.txt" 2>&1
import socket, struct
frame = struct.pack(">IIII", 0x57524954, 1, 0x10, 0xdeadbeef) + b"bad crc"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
s.sendto(frame, ("127.0.0.1", 19312))
try:
    s.recvfrom(65535); print("reply")
except socket.timeout:
    print("no reply")
PY
wait "${PIDS[-1]}" 2>/dev/null
check "server logged the rejection" \
      "$(grep -q 'rejected (magic or crc)' "$TMP/w_bad.txt" && echo 0 || echo 1)"
check "nothing was sent back" "$(grep -q 'no reply' "$TMP/w_bad_cli.txt" && echo 0 || echo 1)"

echo "5d. --follow: send one packet, then keep listening"
python3 - <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 19313)); s.settimeout(6)
data, addr = s.recvfrom(65535)
for body in (b"pong", b"second answer II"):
    s.sendto(body, addr)
s.close()
PY
PIDS+=($!)
sleep 0.5
$BIN -h 127.0.0.1 -port 19313 --udp -- examples/xxd_probe.cpp text="HELLO" \
     --follow --count 2 --timeout 1500 > "$TMP/follow.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "every answer was printed" \
      "$(grep -q 'second answer II' "$TMP/follow.txt" && echo 0 || echo 1)"
check "pk::xxd printed the dump" \
      "$(grep -q '^00000000  70 6f 6e 67' "$TMP/follow.txt" && echo 0 || echo 1)"
check "text is not mistaken for an IPv4 header" \
      "$(grep -q 'IPv4' "$TMP/follow.txt" && echo 1 || echo 0)"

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

echo "11. compiled-script cache"
export PK_CACHE_DIR="$TMP/cache"
cp examples/udp_echo.cpp "$TMP/cached.cpp"
$BIN run -v -- "$TMP/cached.cpp" > "$TMP/c1.txt" 2>&1
$BIN run -v -- "$TMP/cached.cpp" > "$TMP/c2.txt" 2>&1
check "first run compiles" "$(grep -q 'cache 0/1' "$TMP/c1.txt" && echo 0 || echo 1)"
check "same source is a cache hit" "$(grep -q 'cache 1/1' "$TMP/c2.txt" && echo 0 || echo 1)"
printf '\n// one more byte of source\n' >> "$TMP/cached.cpp"
$BIN run -v -- "$TMP/cached.cpp" > "$TMP/c3.txt" 2>&1
check "edited source recompiles" "$(grep -q 'cache 0/1' "$TMP/c3.txt" && echo 0 || echo 1)"
touch "$TMP/cached.cpp"
$BIN run -v -- "$TMP/cached.cpp" > "$TMP/c4.txt" 2>&1
check "touch alone stays cached" "$(grep -q 'cache 1/1' "$TMP/c4.txt" && echo 0 || echo 1)"
$BIN run -v -O0 -- "$TMP/cached.cpp" > "$TMP/c5.txt" 2>&1
check "-O0 has its own entry" "$(grep -q 'cache 0/1' "$TMP/c5.txt" && echo 0 || echo 1)"
$BIN run -v --no-cache -- "$TMP/cached.cpp" > "$TMP/c6.txt" 2>&1
check "--no-cache always compiles" "$(grep -q 'cache off' "$TMP/c6.txt" && echo 0 || echo 1)"

echo "12. payload without a script"
$BIN run --payload "abc" > "$TMP/p1.txt" 2>&1
check "--payload sends the text" "$(grep -q '61 62 63' "$TMP/p1.txt" && echo 0 || echo 1)"
$BIN run --payload-hex "de ad 0xbe 0xef" > "$TMP/p2.txt" 2>&1
check "--payload-hex sends bytes" "$(grep -q 'de ad be ef' "$TMP/p2.txt" && echo 0 || echo 1)"
printf 'from-file' > "$TMP/body.bin"
$BIN run --payload "@$TMP/body.bin" > "$TMP/p3.txt" 2>&1
check "--payload @FILE reads the file" "$(grep -q '66 72 6f 6d' "$TMP/p3.txt" && echo 0 || echo 1)"
printf 'from-stdin' | $BIN run --payload - > "$TMP/p4.txt" 2>&1
check "--payload - reads stdin" "$(grep -q '66 72 6f 6d' "$TMP/p4.txt" && echo 0 || echo 1)"
$BIN run --expr 'out.push_16b(0x4d4b).push("expr")' > "$TMP/p5.txt" 2>&1
check "--expr compiles a one-liner" \
      "$(grep -q '4d 4b 65 78 70 72' "$TMP/p5.txt" && echo 0 || echo 1)"

echo "13. --stats and idle exit codes"
$BIN -h 127.0.0.1 -port 19320 --udp --payload "x" --stats > "$TMP/stats.txt" 2>&1
check "--stats prints a summary" "$(grep -q 'stats: tx 1 packets/1 bytes' "$TMP/stats.txt" && echo 0 || echo 1)"
$BIN recv --udp -port 19321 --timeout 300 > "$TMP/idle.txt" 2>&1
check "idle recv exits 0" $?
check "idle recv says so" "$(grep -q 'idle for 300 ms, 0 packet' "$TMP/idle.txt" && echo 0 || echo 1)"
timeout 2 $BIN recv --udp -port 19322 --timeout 0 --count 0 >/dev/null 2>&1
check "--timeout 0 waits forever" "$([ $? -eq 124 ] && echo 0 || echo 1)"

echo '14. C++20 module (import pk;)'
$BIN run -v -- examples/module_echo.cpp > "$TMP/mod.txt" 2>&1
check "module script compiles and runs" "$(grep -q '4d 4b 6d 6f 64 75 6c 65' "$TMP/mod.txt" && echo 0 || echo 1)"
check "engine reports the module" "$(grep -q 'import pk' "$TMP/mod.txt" && echo 0 || echo 1)"
$BIN run -v -- examples/module_echo.cpp > "$TMP/mod2.txt" 2>&1
check "module script is cached" "$(grep -q 'cache 1/1' "$TMP/mod2.txt" && echo 0 || echo 1)"
$BIN build --script examples/module_echo.cpp --out "$TMP/module_echo.so" >/dev/null 2>&1
$BIN run --engine native -- "$TMP/module_echo.so" > "$TMP/mod_so.txt" 2>&1
check "module builds into a .so too" "$(grep -q '4d 4b 6d 6f 64 75 6c 65' "$TMP/mod_so.txt" && echo 0 || echo 1)"

echo "15. a script split across two translation units"
$BIN run -- examples/split_main.cpp --with examples/split_helpers.cpp > "$TMP/split.txt" 2>&1
check "both units are linked" "$(grep -q 'SP..split' "$TMP/split.txt" && echo 0 || echo 1)"

echo "16. udp payload/send flags"
python3 - <<'PY' > "$TMP/p_srv.txt" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 19323)); s.settimeout(8)
data, addr = s.recvfrom(65535)
print("got:", data.decode())
s.sendto(b"ACK", addr)
PY
PIDS+=($!)
sleep 0.4
$BIN -h 127.0.0.1 -port 19323 --udp --payload "raw text" --reply --stats > "$TMP/p_send.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "--payload reaches the peer" "$(grep -q 'got: raw text' "$TMP/p_srv.txt" && echo 0 || echo 1)"
check "reply counted in --stats" "$(grep -q 'rx 1 packets/3 bytes' "$TMP/p_send.txt" && echo 0 || echo 1)"

echo "17. --watch-script reloads on edit, keeps serving on a broken edit"
cat > "$TMP/live.cpp" <<'CPP'
#include "packet/script_api.hpp"
extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) { out.push("PROBE"); }
extern "C" void process_packet(const pk::u8* d, pk::usize n, pk::Buffer& out, const pk::Ctx* ctx) {
  out.push("reply-v1:");
}
CPP
$BIN recv --udp -port 19324 --count 0 --timeout 4000 --watch-script -- "$TMP/live.cpp" \
     > "$TMP/live_srv.txt" 2>&1 &
PIDS+=($!)
sleep 1.2
$BIN -h 127.0.0.1 -port 19324 --udp --payload ping --reply --timeout 1500 > "$TMP/live1.txt" 2>&1
sed -i 's/reply-v1/reply-v2/' "$TMP/live.cpp"
$BIN -h 127.0.0.1 -port 19324 --udp --payload ping --reply --timeout 1500 > "$TMP/live2.txt" 2>&1
printf '\nbroken tokens here\n' >> "$TMP/live.cpp"
$BIN -h 127.0.0.1 -port 19324 --udp --payload ping --reply --timeout 1500 > "$TMP/live3.txt" 2>&1
wait "${PIDS[-1]}" 2>/dev/null
check "first reply came from v1" "$(grep -q 'reply-v1' "$TMP/live1.txt" && echo 0 || echo 1)"
check "edit was picked up (v2)" "$(grep -q 'reply-v2' "$TMP/live2.txt" && echo 0 || echo 1)"
check "broken edit kept the old code alive" "$(grep -q 'reply-v2' "$TMP/live3.txt" && echo 0 || echo 1)"
check "reload failure was reported" \
      "$(grep -q 'reload failed, still running the old script' "$TMP/live_srv.txt" && echo 0 || echo 1)"

echo
if [ "$fail" -eq 0 ]; then echo "all checks passed"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
