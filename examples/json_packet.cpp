// JSON in, JSON out: payload() pushes ctx->json (the command line arguments as
// one object, or --json '@file'/'{...}') and process_packet() reads a JSON
// reply with pk::Json and answers with a small document of its own.
//
//   packet_cli -h 127.0.0.1 -port 5006 --udp -- examples/json_packet.cpp name="bob" count=3
//   packet_cli -h 127.0.0.1 -port 5006 --udp -- examples/json_packet.cpp --json '{"name":"ann"}'
#include <cstdio>
#include <cstring>
#include <string_view>

#include "packet/script_api.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  const char* doc = ctx->json && *ctx->json ? ctx->json : "[]";
  if (std::strcmp(doc, "{}") != 0) {
    out.push_json(doc);  // JSON is bytes on the wire
    return;
  }
  out.push_json("{\"name\":\"world\",\"count\":1}");
}

extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& out,
                               const pk::Ctx* ctx) {
  pk::Json j(reinterpret_cast<const char*>(data), len);
  if (!j.valid() || (j.kind() != pk::Json::Object && j.kind() != pk::Json::Array)) {
    std::printf("  not a json document (%llu bytes)\n", static_cast<unsigned long long>(len));
    return;
  }
  std::printf("  json #%u: %s with %llu member(s), name=\"%s\", count=%lld\n", ctx->seq,
              j.kind_name(), static_cast<unsigned long long>(j.size()), j["name"].str().c_str(),
              static_cast<long long>(j["count"].integer()));

  char reply[160];
  const int n = std::snprintf(reply, sizeof reply, "{\"seen\":%u,\"name\":\"%s\",\"count\":%lld}",
                              ctx->seq, j["name"].str("?").c_str(),
                              static_cast<long long>(j["count"].integer(-1)));
  if (n > 0) out.push_json(std::string_view(reply, static_cast<pk::usize>(n)));
}
