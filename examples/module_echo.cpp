// The echo script again, but with the API as a C++20 module.
//
//   packet_cli run -v -- examples/module_echo.cpp
//
// `import pk;` is detected automatically: the script is compiled as C++20 and
// against a precompiled `pk.pcm`, which packet_cli builds once and keeps in its
// cache. Parsing the header plus libstdc++ takes ~0.5-1.3 s; deserialising the
// module takes ~0.06 s, so module scripts start noticeably faster.
//
// One difference from the #include form: macros do not cross a module boundary,
// so instead of PKF(name) write pk::field("name", name).
#include <cstdio>

import pk;

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  out.push_16b(0x4d4b).push("module ").push(ctx->arg_str("name", "world")).push_8b(0);
}

extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& out,
                               const pk::Ctx* ctx) {
  pk::Reader r(data, len);
  std::printf("  module echo #%u: %llu bytes, magic=0x%04x\n", ctx->seq,
              static_cast<unsigned long long>(len), r.be16());
  // reply with the same body, tagged
  out.push("pong:").push(data, len);
}
