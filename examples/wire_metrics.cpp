// Same 16-byte header, JSON body: the config struct is filled from the command
// line (or from --json @file), the body is JSON, and the reply is JSON too.
//
//   packet_cli recv --udp -port 5007 -- examples/wire_metrics.cpp
//   packet_cli -h 127.0.0.1 -port 5007 --udp -- examples/wire_metrics.cpp metric="mem" samples=9 --reply
//   packet_cli -h 127.0.0.1 -port 5007 --udp -- examples/wire_metrics.cpp --json '{"metric":"io","samples":4}' --reply
#include <cstdio>
#include <string>

#include "packet/script_api.hpp"
#include "wire_format.hpp"

struct Config {
  pk::u32 magic = wire::kMagic;
  pk::u32 code = 2;
  pk::u32 cmd = wire::kMetric;
  std::string metric = "cpu";
  pk::u32 samples = 3;
  bool verbose = false;

  // metric/samples can come from `metric=mem samples=9` or from
  // `--json '{"metric":"mem","samples":9}'` — same struct, same code.
  void bind(const pk::Ctx* ctx) {
    pk::apply(ctx, {PKF(magic), PKF(code), PKF(cmd), PKF(metric), PKF(samples), PKF(verbose)});
  }
};

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  Config cfg;
  cfg.bind(ctx);

  char body[256];
  const int n = std::snprintf(body, sizeof body, "{\"metric\":\"%s\",\"samples\":%u}",
                              cfg.metric.c_str(), cfg.samples);
  if (n <= 0) return;

  pk::u8 frame[1024];
  pk::Writer w(frame, sizeof frame);
  wire::put_frame(w, cfg.magic, cfg.code, cfg.cmd, body, pk::usize(n));
  if (!w.ok()) return;
  if (cfg.verbose) std::printf("  wire: tx %s (%d bytes body)\n", body, n);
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
  const pk::Json body(reinterpret_cast<const char*>(data + wire::kHeader), body_len);
  if (!body.valid()) {
    std::printf("  wire: #%u ok (crc=0x%08x) but the body is not JSON\n", ctx->seq, h.crc);
    return;
  }

  const std::string metric = body["metric"].str("?");
  const long long samples = body["samples"].integer(0);
  std::printf("  wire: #%u ok code=%u cmd=0x%x(%s) crc=0x%08x metric=\"%s\" samples=%lld\n",
              ctx->seq, h.code, h.cmd, wire::cmd_name(h.cmd), h.crc, metric.c_str(), samples);

  char reply_body[256];
  const int n = std::snprintf(reply_body, sizeof reply_body,
                              "{\"ack\":true,\"metric\":\"%s\",\"samples\":%lld,\"sum\":%lld}",
                              metric.c_str(), samples, samples * (samples + 1) / 2);
  if (n <= 0) return;

  pk::u8 reply[1024];
  pk::Writer w(reply, sizeof reply);
  wire::put_frame(w, wire::kMagic, h.code, wire::kAck, reply_body, pk::usize(n));
  if (w.ok()) out.push(reply, w.size());
}
