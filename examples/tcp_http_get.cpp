// Minimal HTTP/1.0 request: payload() builds the request line by line from the
// CLI context and arguments, process_packet() prints the reply's status line
// and the first headers.
//
//   packet_cli -h example.com -port 80 --tcp -- examples/tcp_http_get.cpp --reply
//   packet_cli -h 1.1.1.1 -port 80 --tcp -- examples/tcp_http_get.cpp path="/robots.txt" --reply
#include <cstdio>
#include <cstring>

#include "packet/script_api.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  const char* host = ctx->name && *ctx->name ? ctx->name : "localhost";
  const char* path = ctx->arg_str("path", "/");
  out.push("GET ").push(path).push(" HTTP/1.0\r\n");
  out.push("Host: ").push(host).push("\r\n");
  out.push("User-Agent: packet_cli\r\n");
  if (ctx->has_arg("accept")) out.push("Accept: ").push(ctx->arg_str("accept")).push("\r\n");
  out.push("Connection: close\r\n\r\n");
}

extern "C" void process_packet(const pk::u8* buf, pk::usize len, pk::Buffer& /*out*/,
                               const pk::Ctx* ctx) {
  std::printf("  http reply #%u, %llu bytes:\n", ctx->seq, static_cast<unsigned long long>(len));
  pk::usize off = 0;
  for (int line = 0; line < 5 && off < len; ++line) {
    const pk::usize start = off;
    while (off + 1 < len && !(buf[off] == '\r' && buf[off + 1] == '\n')) ++off;
    if (off == start) break;
    pk::usize n = off - start;
    if (n > 120) n = 120;
    std::printf("    %.*s\n", int(n), reinterpret_cast<const char*>(buf + start));
    off += 2;
  }
}
