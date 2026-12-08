// Ping/pong over the 16-byte wire header (magic/code/cmd/crc) — the config is a
// struct, and the program fills it from the command line itself.
//
//   packet_cli recv --udp -port 5006 -- examples/wire_echo.cpp
//   packet_cli -h localhost -port 5006 --udp -- examples/wire_echo.cpp code=7 note="hi" --reply
//   packet_cli -h localhost -port 5006 --udp -- examples/wire_echo.cpp --json '{"cmd":16}'
//
// Any of these can be overridden: cmd=, code=, magic=, note=, verbose.
#include <cstdio>

#include "packet/script_api.hpp"
#include "wire_format.hpp"

struct Config {
  pk::u32 magic = wire::kMagic;
  pk::u32 code = 1;
  pk::u32 cmd = wire::kPing;
  std::string note = "hello";
  bool verbose = false;

  // The struct says what it has; pk::apply() lays the values out by name and
  // converts them to the field types (CLI argument first, then ctx->json).
  void bind(const pk::Ctx* ctx) {
    pk::apply(ctx, {PKF(magic), PKF(code), PKF(cmd), PKF(note), PKF(verbose)});
  }
};

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  Config cfg;
  cfg.bind(ctx);

  pk::u8 frame[1024];
  pk::Writer w(frame, sizeof frame);
  wire::put_frame(w, cfg.magic, cfg.code, cfg.cmd, cfg.note.data(), cfg.note.size());
  if (!w.ok()) {
    std::printf("  wire: frame does not fit (%zu bytes needed)\n", static_cast<size_t>(w.size()));
    return;
  }
  if (cfg.verbose)
    std::printf("  wire: tx magic=0x%08x code=%u cmd=0x%x(%s) body=%zuB \"%s\"\n", cfg.magic,
                cfg.code, cfg.cmd, wire::cmd_name(cfg.cmd),
                static_cast<size_t>(cfg.note.size()), cfg.note.c_str());
  out.push(frame, w.size());
}

extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& out,
                               const pk::Ctx* ctx) {
  wire::Header h;
  if (!wire::verify(data, len, h)) {
    std::printf("  wire: #%u %llu bytes rejected (magic or crc)\n", ctx->seq,
                static_cast<unsigned long long>(len));
    return;
  }
  const pk::usize body_len = len - wire::kHeader;
  std::printf("  wire: #%u ok magic=0x%08x code=%u cmd=0x%x(%s) crc=0x%08x body=%lluB\n", ctx->seq,
              h.magic, h.code, h.cmd, wire::cmd_name(h.cmd), h.crc,
              static_cast<unsigned long long>(body_len));

  if (h.cmd != wire::kPing) return;  // only ping gets an answer

  pk::u8 reply[1024];
  pk::Writer w(reply, sizeof reply);
  const char* pong = "pong";
  wire::put_frame(w, wire::kMagic, h.code, wire::kPong, pong, 4);
  if (w.ok()) out.push(reply, w.size());
}
