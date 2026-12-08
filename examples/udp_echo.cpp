// UDP echo: payload() builds "HELLO #<seq>", process_packet() answers with
// "ECHO:<request>" and prints what it saw.
//
//   packet_cli recv --udp -port 5006 -- examples/udp_echo.cpp
//   packet_cli -h 127.0.0.1 -port 5006 --udp -- examples/udp_echo.cpp --reply
//   packet_cli -h 127.0.0.1 -port 5006 --udp -- examples/udp_echo.cpp name="bob"
#include <cstdio>
#include <cstring>

#include "packet/script_api.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  char text[96];
  const char* who = ctx->arg_str("name", "");
  const int n = (*who) ? std::snprintf(text, sizeof text, "HELLO %s #%u", who, ctx->seq)
                       : std::snprintf(text, sizeof text, "HELLO #%u", ctx->seq);
  if (n > 0) out.push(text, pk::usize(n));
}

extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& out,
                               const pk::Ctx* ctx) {
  std::printf("  udp_echo: %llu bytes #%u from %s\n", static_cast<unsigned long long>(len),
              ctx->seq, ctx->host);
  if (ctx->arg_bool("echo", true) && len >= 5 && std::memcmp(data, "HELLO", 5) == 0)
    out.push("ECHO:").push(data, len);  // what you push here is sent back to the sender
}
