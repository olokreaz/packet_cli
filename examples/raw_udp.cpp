// Raw IPv4 datagram: payload() builds the IP header, the UDP header and the
// body, so the CLI hands the whole thing to a SOCK_RAW socket with IP_HDRINCL.
// Needs root or CAP_NET_RAW.
//
//   sudo packet_cli --raw -h 127.0.0.1 -port 9999 -- examples/raw_udp.cpp
//   sudo packet_cli recv --raw --raw-proto udp -h 127.0.0.1 -- examples/raw_udp.cpp
#include <cstdio>

#include "packet/script_api.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  // Change these if you actually want the datagram to leave the box.
  pk::u8 src[4], dst[4];
  pk::ip4(src, 127, 0, 0, 1);
  pk::ip4(dst, 127, 0, 0, 1);

  char body[64];
  const int n = std::snprintf(body, sizeof body, "raw udp hello #%u", ctx->seq);
  if (n <= 0) return;

  // A whole datagram is easiest to build in a stack Writer, then push at once.
  pk::u8 frame[1500];
  pk::Writer w(frame, sizeof frame);
  const pk::usize len = pk::build_ipv4_udp(w, src, static_cast<pk::u16>(40000 + (ctx->seq % 1000)),
                                           dst, ctx->port, body, pk::usize(n));
  if (!w.ok()) return;
  out.push(frame, len);
}

extern "C" void process_packet(const pk::u8* /*data*/, pk::usize len, pk::Buffer& /*out*/,
                               const pk::Ctx* ctx) {
  // Raw captures carry the IP header, which the built-in dissector prints.
  std::printf("  raw capture #%u: %llu bytes\n", ctx->seq, static_cast<unsigned long long>(len));
}
