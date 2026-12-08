// One-shot probe: send one packet, then just listen. Every answer that comes
// back is dumped xxd-style from process_packet().
//
//   packet_cli -h 127.0.0.1 -port 5009 --udp -- examples/xxd_probe.cpp text="PING" --follow
//   packet_cli -h 1.1.1.1 -port 53 --udp -- examples/xxd_probe.cpp \
//               hex="123401000001000000000000 076578616d706c6503636f6d00 00010001" --follow
//
// --follow sends a single packet and keeps printing whatever arrives until the
// peer goes quiet (--timeout) or --count packets were seen.
#include <cstdio>
#include <string>

#include "packet/script_api.hpp"

struct Config {
  std::string text = "PING";  // body to send
  std::string hex;            // if set: hex bytes to send instead, "12 34" or "1234"
  bool quiet = false;         // skip the dump of the first packet

  void bind(const pk::Ctx* ctx) { pk::apply(ctx, {PKF(text), PKF(hex), PKF(quiet)}); }
};

namespace {

pk::usize parse_hex(const char* s, pk::u8* out, pk::usize cap) {
  pk::usize n = 0;
  int hi = -1;
  for (; s && *s; ++s) {
    if (*s == ' ' || *s == ':' || *s == ',' || *s == '\t' || *s == '\n') continue;
    int v;
    if (*s >= '0' && *s <= '9') v = *s - '0';
    else if (*s >= 'a' && *s <= 'f') v = *s - 'a' + 10;
    else if (*s >= 'A' && *s <= 'F') v = *s - 'A' + 10;
    else return 0;
    if (hi < 0) {
      hi = v;
    } else {
      if (n >= cap) return 0;
      out[n++] = pk::u8((hi << 4) | v);
      hi = -1;
    }
  }
  return hi < 0 ? n : 0;
}

}  // namespace

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  Config cfg;
  cfg.bind(ctx);

  if (!cfg.hex.empty()) {
    pk::u8 bytes[4096];
    const pk::usize n = parse_hex(cfg.hex.c_str(), bytes, sizeof bytes);
    if (n == 0) {
      std::printf("  xxd: bad hex string\n");
      return;
    }
    out.push(bytes, n);
    return;
  }
  out.push(cfg.text);
}

extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& /*out*/,
                               const pk::Ctx* ctx) {
  Config cfg;
  cfg.bind(ctx);
  if (cfg.quiet && ctx->seq == 1) return;

  std::printf("  reply #%u, %llu bytes\n", ctx->seq, static_cast<unsigned long long>(len));
  pk::xxd(data, len);  // 00000000  57 52 49 54 ...  |WRIT...|
}
