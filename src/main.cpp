// packet_cli — send/receive TCP, UDP and raw packets built by a .cpp script.
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "packet/engine.hpp"
#include "packet/format.hpp"
#include "packet/net.hpp"

namespace {

// ---------------------------------------------------------------- options ---

struct Options {
  std::string command = "send";  // send | recv | run | ir | build
  std::string script;
  std::string out;
  std::string name;
  std::string json;  // --json TEXT|@FILE

  pk::Proto proto = pk::Proto::Udp;
  pk::Endpoint peer;
  bool listen = false;
  bool connect_mode = false;

  pk::BuildOptions build;
  int count = 1;
  int timeout_ms = 2000;
  int repeat = 1;
  int delay_ms = 0;
  int raw_ip_proto = 6;

  bool wait_reply = false;
  bool follow = false;       // send once, then keep printing what comes back
  bool count_set = false;
  int follow_count = 0;      // 0 = until the peer goes quiet
  bool half_close = false;
  bool no_reply = false;
  bool hex = false;
  bool quiet = false;

  std::vector<std::string> script_args;
};

void print_usage() {
  std::puts(
      "packet_cli — send and receive TCP/UDP/raw packets built by a .cpp script\n"
      "\n"
      "usage:\n"
      "  packet_cli [options] -- SCRIPT.cpp [arg]...\n"
      "  packet_cli send|recv|run|ir|build [options] SCRIPT.cpp [arg]...\n"
      "\n"
      "examples:\n"
      "  packet_cli -h localhost -port 5006 --udp -- file.cpp retry count=3 name=\"foo\"\n"
      "  packet_cli -h 1.1.1.1 -port 53 --udp -- examples/dns_query.cpp name=\"example.com\" --reply\n"
      "  packet_cli recv --udp -port 5006 --script examples/echo.cpp\n"
      "  packet_cli run --json '{\"n\":4}' -- script.cpp cfg='{\"n\":2}'\n"
      "\n"
      "script ABI (include/packet/script_api.hpp):\n"
      "  extern \"C\" void payload(pk::Buffer& out, const pk::Ctx* ctx);\n"
      "  extern \"C\" void process_packet(const pk::u8* data, pk::usize len,\n"
      "                                  pk::Buffer& out, const pk::Ctx* ctx);  // optional\n"
      "\n"
      "  out.push_8b/16b/24b/32b/64b(v)     integers, big endian (network order)\n"
      "  out.push_16l/32l/64l(v)            integers, little endian\n"
      "  out.push(ptr, n) | push(vector) | push(string) | push_json(\"{...}\")\n"
      "\n"
      "script arguments (everything after the script path):\n"
      "  flag            -> bool true     ctx->arg_bool(\"flag\")\n"
      "  key=42          -> int           ctx->arg_int(\"key\")\n"
      "  key=0.5         -> float         ctx->arg_str(\"key\") / ctx->json\n"
      "  key=true|false  -> bool          ctx->arg_bool(\"key\")\n"
      "  key=\"text\"      -> string        ctx->arg_str(\"key\")\n"
      "  key='{\"a\":1}'  -> json          ctx->json[\"key\"][\"a\"]\n"
      "  all of them are also visible as one object in ctx->json (pk::Json)\n"
      "\n"
      "network:\n"
      "  -h, --host H          peer/local address (default 127.0.0.1)\n"
      "  -p, -port, --port P   peer/local port\n"
      "  --udp | --tcp | --raw transport (default udp); raw builds the whole IP datagram\n"
      "  --name NAME           hint for the script (Host: header, DNS qname, ...)\n"
      "  --json TEXT|@FILE     replaces ctx->json with this document\n"
      "  --listen              recv: bind and accept (default for tcp)\n"
      "  --connect             recv/tcp: connect to the peer and read what it sends\n"
      "  --reply               send: wait for the reply and print it\n"
      "  --follow, --watch     send once, then keep printing every packet that\n"
      "                        arrives (stops after --count packets or --timeout ms\n"
      "                        of silence)\n"
      "  --half-close          send/tcp: shutdown(SHUT_WR) before reading the reply\n"
      "  --no-reply            recv: run process_packet but send nothing back\n"
      "  --count N             recv: stop after N packets, 0 = forever (default 1)\n"
      "  --timeout MS          recv/reply timeout (default 2000)\n"
      "  --repeat N            send: send the payload N times (default 1)\n"
      "  --delay MS            send: sleep between repeats\n"
      "  --raw-proto tcp|udp   recv --raw: which IP protocol to capture (default tcp)\n"
      "\n"
      "engine:\n"
      "  --engine jit|native   jit = in-process clang -> LLVM IR -> ORC JIT (default)\n"
      "                        native = clang++ -shared + dlopen\n"
      "  -O0..-O3, -Os, -Oz    optimization for the script (default -O2)\n"
      "  --cc-arg ARG          extra clang argument, repeatable\n"
      "  --include DIR, -I DIR extra include directory, repeatable\n"
      "\n"
      "output:\n"
      "  --hex                 dump raw bytes\n"
      "  --quiet               only errors\n"
      "  --out FILE            recv: append received payload bytes to FILE\n"
      "  -v, --verbose         show which engine was used\n"
      "  --help                this text\n");
}

int fail(const std::string& msg) {
  std::fprintf(stderr, "packet_cli: %s\n", msg.c_str());
  return 1;
}

bool read_text_file(const std::string& path, std::string& out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return true;
}

// ------------------------------------------------------------ script args ---

struct ScriptArg {
  std::string key;
  std::string value;
  pk::ArgKind kind = pk::ArgString;
};

bool parse_number(const std::string& v, bool& is_float) {
  if (v.empty()) return false;
  char* end = nullptr;
  errno = 0;
  std::strtod(v.c_str(), &end);
  if (!end || *end != '\0' || end == v.c_str()) return false;
  is_float = v.find_first_of(".eE") != std::string::npos;
  return true;
}

bool parse_script_arg(const std::string& token, ScriptArg& out) {
  const auto eq = token.find('=');
  if (eq == std::string::npos) {
    if (token.empty()) return false;
    out.key = token;
    out.value = "true";
    out.kind = pk::ArgFlag;
    return true;
  }
  out.key = token.substr(0, eq);
  if (out.key.empty()) return false;

  const std::string v = token.substr(eq + 1);
  const bool quoted = v.size() >= 2 && ((v.front() == '"' && v.back() == '"') ||
                                        (v.front() == '\'' && v.back() == '\''));
  if (quoted) {
    out.value = v.substr(1, v.size() - 2);
    out.kind = pk::ArgString;
  } else if (v == "true" || v == "false") {
    out.value = v;
    out.kind = pk::ArgBool;
  } else if (!v.empty() && (v.front() == '{' || v.front() == '[')) {
    out.value = v;
    out.kind = pk::ArgJson;
  } else {
    bool is_float = false;
    out.value = v;
    out.kind = parse_number(v, is_float) ? (is_float ? pk::ArgFloat : pk::ArgInt) : pk::ArgString;
  }
  return true;
}

void json_quote(std::string& out, const std::string& s) {
  out += '"';
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out += char(c);
        }
        break;
    }
  }
  out += '"';
}

struct ScriptArgs {
  std::vector<ScriptArg> items;  // owns the strings that raw points into
  std::vector<pk::Arg> raw;
  std::string json = "{}";

  void parse(const std::vector<std::string>& tokens, const std::string& json_override) {
    for (const auto& tok : tokens) {
      ScriptArg a;
      if (!parse_script_arg(tok, a)) {
        std::fprintf(stderr, "packet_cli: ignoring malformed script argument '%s'\n", tok.c_str());
        continue;
      }
      items.push_back(a);
    }
    // Built after items is final: pk::Arg stores pointers into it.
    raw.clear();
    raw.reserve(items.size());
    for (const auto& a : items)
      raw.push_back(pk::Arg{a.key.c_str(), a.value.c_str(), static_cast<pk::u8>(a.kind)});

    if (!json_override.empty()) {
      json = json_override;
      return;
    }
    json.clear();
    json += '{';
    for (std::size_t i = 0; i < items.size(); ++i) {
      if (i) json += ',';
      json_quote(json, items[i].key);
      json += ':';
      switch (items[i].kind) {
        case pk::ArgFlag:
        case pk::ArgBool:
        case pk::ArgJson:
          json += items[i].value;  // already valid JSON text
          break;
        case pk::ArgInt: {
          // `cmd=0x22` is fine on the command line but not in JSON: emit decimal.
          char buf[32];
          std::snprintf(buf, sizeof buf, "%lld",
                        std::strtoll(items[i].value.c_str(), nullptr, 0));
          json += buf;
          break;
        }
        case pk::ArgFloat: {
          char buf[64];
          std::snprintf(buf, sizeof buf, "%.17g",
                        std::strtod(items[i].value.c_str(), nullptr));
          json += buf;
          break;
        }
        default:
          json_quote(json, items[i].value);
          break;
      }
    }
    json += '}';
  }
};

// ------------------------------------------------------- host-side buffer ---

struct DynBuf {
  std::vector<pk::u8> v;
};

void dyn_push(void* self, const void* data, pk::usize n) {
  auto* b = static_cast<DynBuf*>(self);
  const auto* p = static_cast<const pk::u8*>(data);
  b->v.insert(b->v.end(), p, p + n);
}
pk::usize dyn_size(const void* self) {
  return static_cast<pk::usize>(static_cast<const DynBuf*>(self)->v.size());
}
void dyn_clear(void* self) { static_cast<DynBuf*>(self)->v.clear(); }

const pk::BufferVtbl kBufVtbl{dyn_push, dyn_size, dyn_clear};

// ---------------------------------------------------------------- session ---

struct Session {
  Options o;
  ScriptArgs args;
  std::unique_ptr<pk::Script> script;
  DynBuf buf;   // what payload() builds (and what gets sent)
  DynBuf rbuf;  // what process_packet() writes for a received packet
  pk::Buffer out{&buf, &kBufVtbl};
  pk::Buffer rout{&rbuf, &kBufVtbl};

  pk::Ctx ctx(std::uint32_t seq, std::uint32_t proto) const {
    pk::Ctx c{};
    c.host = o.peer.host.c_str();
    c.name = o.name.empty() ? o.peer.host.c_str() : o.name.c_str();
    c.port = o.peer.port;
    c.seq = seq;
    c.protocol = proto;
    c.now_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    c.args = args.raw.empty() ? nullptr : args.raw.data();
    c.arg_count = static_cast<pk::u32>(args.raw.size());
    c.json = args.json.c_str();
    return c;
  }
};

bool prepare_args(Session& s, std::string& err) {
  std::string json = s.o.json;
  if (!json.empty() && json[0] == '@') {
    const std::string path = json.substr(1);
    if (!read_text_file(path, json)) {
      err = "cannot read --json file: " + path;
      return false;
    }
  }
  s.args.parse(s.o.script_args, json);
  return true;
}

// compiles the script (no-op when none was given: recv works without one)
bool load_script(Session& s, std::string& err) {
  if (s.o.script.empty()) return true;
  s.script = pk::Script::load(s.o.script, s.o.build, err);
  if (!s.script) return false;
  if (s.o.build.verbose) std::fprintf(stderr, "# engine: %s\n", s.script->describe().c_str());
  return true;
}

std::string clock_stamp() {
  using namespace std::chrono;
  const auto now = system_clock::now();
  const std::time_t t = system_clock::to_time_t(now);
  const auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
  std::tm tm{};
  localtime_r(&t, &tm);
  char buf[32];
  std::snprintf(buf, sizeof buf, "%02d:%02d:%02d.%03d", tm.tm_hour, tm.tm_min, tm.tm_sec,
                static_cast<int>(ms.count()));
  return buf;
}

std::string rx_text(const pk::u8* data, std::size_t len, bool trusted_ip = false) {
  std::string text = pk::dissect(data, len, trusted_ip);
  if (text.empty()) text = "payload: " + pk::preview(data, len, 96);
  return text;
}

// One incoming packet: the script's process_packet() first, then the built-in
// view, then --hex. Used by the follow loop and by recv.
void show_packet(Session& s, const pk::u8* data, std::size_t len, const std::string& from,
                 std::uint32_t seq, std::uint32_t proto, bool discard_note) {
  if (s.o.quiet) return;
  std::printf("[%s] #%u %zu bytes from %s\n", clock_stamp().c_str(), seq, len, from.c_str());
  if (s.script && s.script->has_process()) {
    pk::Ctx rctx = s.ctx(seq, proto);
    s.rbuf.v.clear();
    s.script->process()(data, len, s.rout, &rctx);
    if (discard_note && !s.rbuf.v.empty())
      std::printf("  (process_packet wrote %zu bytes; only recv sends replies)\n", s.rbuf.v.size());
  }
  // raw captures carry a real IP datagram; sockets hand over bare payload
  std::printf("%s\n", rx_text(data, len, proto == 0).c_str());
  if (s.o.hex) std::fputs(pk::hexdump(data, len).c_str(), stdout);
  std::fflush(stdout);
}

// ------------------------------------------------------------------ verbs ---

int cmd_run(Session& s) {
  pk::Ctx ctx = s.ctx(1, static_cast<std::uint32_t>(pk::proto_number(s.o.proto)));
  s.buf.v.clear();
  s.script->payload()(s.out, &ctx);

  if (s.buf.v.empty()) {
    std::puts("payload() produced nothing (empty buffer)");
    return 0;
  }
  std::printf("%zu bytes from payload()\n", s.buf.v.size());
  std::fputs(pk::hexdump(s.buf.v.data(), s.buf.v.size()).c_str(), stdout);
  std::printf("ascii: %s\n", pk::preview(s.buf.v.data(), s.buf.v.size(), 256).c_str());
  if (!s.args.json.empty()) std::printf("args json: %s\n", s.args.json.c_str());
  return 0;
}

int cmd_send(Session& s) {
  if (s.o.proto != pk::Proto::Raw && s.o.peer.port == 0)
    return fail("-port/--port is required for tcp/udp");

  for (int i = 0; i < s.o.repeat; ++i) {
    pk::Ctx ctx = s.ctx(static_cast<std::uint32_t>(i + 1),
                        static_cast<std::uint32_t>(pk::proto_number(s.o.proto)));
    s.buf.v.clear();
    s.script->payload()(s.out, &ctx);
    if (s.buf.v.empty()) {
      if (!s.o.quiet) std::printf("#%d payload() produced nothing\n", i + 1);
      continue;
    }

    const bool following = s.o.follow && s.o.proto != pk::Proto::Raw;
    if (s.o.follow && !following && !s.o.quiet)
      std::puts("note: --follow is not supported for raw sends, ignored");

    // Follow mode: every packet that arrives goes through the same pipeline as
    // recv — the script's process_packet() plus the built-in view.
    std::uint32_t rx_seq = 0;
    pk::FollowSink sink;
    sink.count = s.o.follow_count;
    sink.idle_timeout_ms = s.o.timeout_ms;
    sink.on_packet = [&](const std::vector<pk::u8>& data) {
      ++rx_seq;
      show_packet(s, data.data(), data.size(), s.o.peer.text(), rx_seq, ctx.protocol, true);
    };

    // In follow mode the send line has to come first: the call below does not
    // return until the peer goes quiet.
    if (!s.o.quiet && following) {
      std::printf("#%d %zu bytes -> %s (%s), following...\n", i + 1, s.buf.v.size(),
                  s.o.peer.text().c_str(), pk::proto_name(s.o.proto));
      std::fflush(stdout);
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<pk::u8> reply;
    std::string used;
    std::string err;
    const bool ok = pk::send_packet(s.o.proto, s.o.peer, s.buf.v,
                                    (s.o.wait_reply && !following) ? &reply : nullptr,
                                    s.o.timeout_ms, s.o.half_close, err, &used,
                                    following ? &sink : nullptr);
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    if (!ok) return fail(err);

    if (!s.o.quiet && !following) {
      const std::string where =
          (used.empty() || used == s.o.peer.text()) ? s.o.peer.text() : used + " via " + s.o.peer.text();
      std::printf("#%d %zu bytes -> %s (%s) in %lld us\n", i + 1, s.buf.v.size(), where.c_str(),
                  pk::proto_name(s.o.proto), static_cast<long long>(us));
      if (s.o.hex) std::fputs(pk::hexdump(s.buf.v.data(), s.buf.v.size()).c_str(), stdout);
    }

    if (s.o.wait_reply && !following) {
      if (reply.empty()) {
        if (!s.o.quiet) std::puts("no reply");
      } else {
        show_packet(s, reply.data(), reply.size(), s.o.peer.text(), ctx.seq, ctx.protocol, true);
      }
    }

    if (s.o.delay_ms > 0 && i + 1 < s.o.repeat) {
      timespec ts{};
      ts.tv_sec = s.o.delay_ms / 1000;
      ts.tv_nsec = (s.o.delay_ms % 1000) * 1000000L;
      nanosleep(&ts, nullptr);
    }
  }
  return 0;
}

pk::RecvSpec recv_spec(const Options& o) {
  pk::RecvSpec spec;
  spec.proto = o.proto;
  spec.local = o.peer;
  // TCP "recv" listens by default; --connect pulls from a service instead.
  spec.listen = !o.connect_mode && (o.listen || o.proto == pk::Proto::Tcp);
  spec.count = o.count;
  spec.timeout_ms = o.timeout_ms;
  spec.raw_ip_proto = o.raw_ip_proto;
  return spec;
}

int cmd_recv(Session& s, pk::RecvSocket& sock) {
  const pk::RecvSpec& spec = recv_spec(s.o);

  std::FILE* out = nullptr;
  if (!s.o.out.empty()) {
    out = std::fopen(s.o.out.c_str(), "ab");
    if (!out) return fail("cannot open " + s.o.out);
  }

  std::uint32_t seq = 0;
  const bool process = s.script && s.script->has_process();
  if (s.script && !process && s.o.build.verbose)
    std::fprintf(stderr, "# note: %s has no process_packet(), showing built-in dissection only\n",
                 s.o.script.c_str());

  std::string err;
  const bool ok = sock.run(
      [&](const pk::RxPacket& pkt) -> std::vector<pk::u8> {
        ++seq;
        show_packet(s, pkt.data.data(), pkt.data.size(), pkt.from, seq,
                    static_cast<std::uint32_t>(pk::proto_number(s.o.proto)), false);
        if (out) std::fwrite(pkt.data.data(), 1, pkt.data.size(), out);

        if (!process || s.rbuf.v.empty() || s.o.no_reply) return {};
        if (!s.o.quiet) {
          std::printf("-> reply %zu bytes\n", s.rbuf.v.size());
          if (s.o.hex) std::fputs(pk::hexdump(s.rbuf.v.data(), s.rbuf.v.size()).c_str(), stdout);
        }
        return s.rbuf.v;  // copy: the buffer is reused for the next packet
      },
      err);

  if (out) std::fclose(out);
  if (!ok) return fail(err);
  return 0;
}

int cmd_ir(const Options& o) {
  std::string ir, err;
  pk::BuildOptions build = o.build;
  if (!pk::emit_ir(o.script, build, ir, err)) return fail(err);
  std::fputs(ir.c_str(), stdout);
  return 0;
}

int cmd_build(const Options& o) {
  std::string out = o.out;
  if (out.empty()) {
    const auto slash = o.script.find_last_of('/');
    std::string base = slash == std::string::npos ? o.script : o.script.substr(slash + 1);
    const auto dot = base.find_last_of('.');
    if (dot != std::string::npos) base = base.substr(0, dot);
    out = base + ".so";
  }
  std::string err;
  if (!pk::build_shared(o.script, o.build, out, err)) return fail(err);
  std::printf("built %s\n", out.c_str());
  return 0;
}

bool is_command(const std::string& s) {
  return s == "send" || s == "recv" || s == "run" || s == "ir" || s == "build" || s == "help";
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    print_usage();
    return 2;
  }

  Options o;
  int i = 1;
  if (is_command(argv[1])) {
    o.command = argv[1];
    if (o.command == "help") {
      print_usage();
      return 0;
    }
    i = 2;
  }

  std::vector<std::string> positional;
  bool next_is_positional = false;

  auto need = [&](const char* what) {
    if (i + 1 >= argc) {
      std::fprintf(stderr, "packet_cli: %s needs a value\n", what);
      return false;
    }
    return true;
  };

  for (; i < argc; ++i) {
    const std::string a = argv[i];
    if (next_is_positional) {
      // right after "--": force this token to be a path/argument, even if it
      // starts with a dash
      next_is_positional = false;
      positional.push_back(a);
      continue;
    }
    if (a == "-" || a.empty() || a[0] != '-') {
      positional.push_back(a);
      continue;
    }
    if (a == "--") {
      next_is_positional = true;
    } else if (a == "--help") {
      print_usage();
      return 0;
    } else if (a == "-h" || a == "--host") {
      if (!need("--host")) return 2;
      o.peer.host = argv[++i];
    } else if (a == "-p" || a == "-port" || a == "--port") {
      if (!need("--port")) return 2;
      o.peer.port = static_cast<std::uint16_t>(std::strtoul(argv[++i], nullptr, 10));
    } else if (a == "--udp") {
      o.proto = pk::Proto::Udp;
    } else if (a == "--tcp") {
      o.proto = pk::Proto::Tcp;
    } else if (a == "--raw") {
      o.proto = pk::Proto::Raw;
    } else if (a == "--proto") {
      if (!need("--proto")) return 2;
      if (!pk::parse_proto(argv[++i], o.proto)) return fail("unknown protocol");
    } else if (a == "--script") {
      if (!need("--script")) return 2;
      o.script = argv[++i];
    } else if (a == "--out") {
      if (!need("--out")) return 2;
      o.out = argv[++i];
    } else if (a == "--name") {
      if (!need("--name")) return 2;
      o.name = argv[++i];
    } else if (a == "--json") {
      if (!need("--json")) return 2;
      o.json = argv[++i];
    } else if (a == "--raw-proto") {
      if (!need("--raw-proto")) return 2;
      o.raw_ip_proto = std::string(argv[++i]) == "udp" ? 17 : 6;
    } else if (a == "--engine") {
      if (!need("--engine")) return 2;
      const std::string v = argv[++i];
      if (v == "jit") o.build.engine = pk::EngineKind::Jit;
      else if (v == "native") o.build.engine = pk::EngineKind::Native;
      else return fail("--engine expects jit or native");
    } else if (a.size() >= 2 && a[0] == '-' && a[1] == 'O') {
      o.build.opt = a;
    } else if (a == "--cc-arg" || a == "--arg") {
      if (!need("--cc-arg")) return 2;
      o.build.cc_args.push_back(argv[++i]);
    } else if (a == "--include" || a == "-I") {
      if (!need("--include")) return 2;
      o.build.include_dirs.push_back(argv[++i]);
    } else if (a == "--count") {
      if (!need("--count")) return 2;
      o.count = static_cast<int>(std::strtol(argv[++i], nullptr, 10));
      o.count_set = true;
    } else if (a == "--timeout") {
      if (!need("--timeout")) return 2;
      o.timeout_ms = static_cast<int>(std::strtol(argv[++i], nullptr, 10));
    } else if (a == "--repeat") {
      if (!need("--repeat")) return 2;
      o.repeat = static_cast<int>(std::strtol(argv[++i], nullptr, 10));
    } else if (a == "--delay") {
      if (!need("--delay")) return 2;
      o.delay_ms = static_cast<int>(std::strtol(argv[++i], nullptr, 10));
    } else if (a == "--listen") {
      o.listen = true;
    } else if (a == "--connect") {
      o.connect_mode = true;
    } else if (a == "--reply") {
      o.wait_reply = true;
    } else if (a == "--follow" || a == "--watch") {
      o.follow = true;
    } else if (a == "--half-close") {
      o.half_close = true;
    } else if (a == "--no-reply") {
      o.no_reply = true;
    } else if (a == "--hex") {
      o.hex = true;
    } else if (a == "--quiet") {
      o.quiet = true;
    } else if (a == "--verbose" || a == "-v") {
      o.build.verbose = true;
    } else {
      std::fprintf(stderr, "packet_cli: unknown option %s\n", a.c_str());
      return 2;
    }
  }

  // Positional form: first free token is the script, the rest are its arguments.
  std::size_t pos = 0;
  if (o.script.empty() && pos < positional.size()) o.script = positional[pos++];
  for (; pos < positional.size(); ++pos) o.script_args.push_back(positional[pos]);

  // --follow listens until the peer goes quiet unless --count was given.
  o.follow_count = (o.follow && !o.count_set) ? 0 : o.count;

  if (o.script.empty() && o.command != "recv")
    return fail("a script is required: packet_cli [options] -- SCRIPT.cpp");
  if (o.command == "recv" && o.peer.port == 0 && o.proto != pk::Proto::Raw)
    return fail("recv needs -port for tcp/udp");

  Session s;
  s.o = o;

  std::string err;
  if (!prepare_args(s, err)) return fail(err);

  if (o.command == "recv") {
    // Bind before clang runs: compiling a script takes a moment and a packet
    // that arrives during it must not be dropped.
    pk::RecvSocket sock;
    if (!sock.open(recv_spec(o), err)) return fail(err);
    if (!load_script(s, err)) return fail(err);
    return cmd_recv(s, sock);
  }

  if (!load_script(s, err)) return fail(err);
  if (o.command == "send") return cmd_send(s);
  if (o.command == "run") return cmd_run(s);
  if (o.command == "ir") return cmd_ir(s.o);
  if (o.command == "build") return cmd_build(s.o);

  print_usage();
  return 2;
}
