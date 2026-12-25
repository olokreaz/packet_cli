// packet_cli — send/receive TCP, UDP and raw packets built by a .cpp script.
#include <unistd.h>
#if defined(__linux__)
#include <sys/capability.h>
#endif
#include <sys/stat.h>

#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "packet/engine.hpp"
#include "packet/format.hpp"
#include "packet/net.hpp"

namespace {

// ---------------------------------------------------------------- options ---

struct Options {
  std::string command = "send";  // send | recv | capture | run | ir | build
  std::string script;
  std::vector<std::string> extra_sources;  // --with: more translation units
  std::string out;
  std::string name;
  std::string json;  // --json TEXT|@FILE
  std::string iface; // -i / --interface for capture mode

  // Built-in payload: send these bytes without compiling anything.
  std::string payload_text;
  bool payload_from_stdin = false;
  bool payload_hex = false;
  bool payload_set = false;

  std::string expr;  // --expr: payload() body compiled on the fly

  pk::Proto proto = pk::Proto::Udp;
  pk::Endpoint peer;
  bool listen = false;
  bool connect_mode = false;
  bool no_cache = false;
  bool clear_cache = false;
  bool watch_script = false;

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
  bool stats = false;
  bool bind_set = false;
  pk::Endpoint local;  // --local: source address for sends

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
      "  --local ADDR[:PORT]   send from this source address (multicast, multi-homed)\n"
      "  --listen              recv: bind and accept (default for tcp)\n"
      "  --connect             recv/tcp: connect to the peer and read what it sends\n"
      "  --reply               send: wait for the reply and print it\n"
      "  --follow, --watch     send once, then keep printing every packet that\n"
      "                        arrives (stops after --count packets or --timeout ms\n"
      "                        of silence)\n"
      "  --half-close          send/tcp: shutdown(SHUT_WR) before reading the reply\n"
      "  --no-reply            recv: run process_packet but send nothing back\n"
      "  --watch-script        recv: recompile the script when it (or a header it\n"
      "                        includes) changes, keeping the socket open\n"
      "  --count N             recv: stop after N packets, 0 = forever (default 1)\n"
      "  --timeout MS          recv/reply idle timeout, 0 = wait forever (default 2000)\n"
      "  --repeat N            send: send the payload N times (default 1)\n"
      "  --delay MS            send: sleep between repeats\n"
      "  --raw-proto tcp|udp   recv --raw: which IP protocol to capture (default tcp)\n"
      "\n"
      "payload without a script (send/run; --expr is the one-liner):\n"
      "  --payload TEXT        send these bytes as-is\n"
      "  --payload @FILE       ... read from FILE, or from stdin with `--payload -`\n"
      "  --payload-hex 00ff    ... the same, given as hex (spaces and 0x are allowed)\n"
      "  --expr 'EXPR'         compile EXPR as the body of payload(out, ctx)\n"
      "                        e.g. --expr 'out.push_32b(0xdeadbeef).push(ctx->host)'\n"
      "\n"
      "script sources:\n"
      "  --with FILE           compile FILE as another translation unit of the same\n"
      "                        script: helpers can live in their own .cpp\n"
      "  --std c++17|c++20|c++23 language standard for the script (default c++20).\n"
      "                        `import pk;` in a script selects c++20 by itself\n"
      "  --engine jit|native   jit = in-process clang -> LLVM IR -> ORC JIT (default)\n"
      "                        native = clang++ -shared + dlopen\n"
      "  -O0..-O3, -Os, -Oz    optimization for the script (default -O2)\n"
      "  --cc-arg ARG          extra clang argument, repeatable\n"
      "  --include DIR, -I DIR extra include directory, repeatable\n"
      "\n"
      "cache:\n"
      "  --no-cache            always compile from source\n"
      "  --clear-cache         remove every cached script and exit\n"
      "  --cache-dir DIR       override the cache location\n"
      "\n"
      "output:\n"
      "  --hex                 dump raw bytes\n"
      "  --stats               print a summary (packets, bytes, rtt) at the end\n"
      "  --quiet               only errors\n"
      "  --out FILE            recv: append received payload bytes to FILE\n"
      "  -v, --verbose         show which engine was used, cache hits included\n"
      "  --help                this text\n");
}

int fail(const std::string& msg) {
  std::fprintf(stderr, "packet_cli: %s\n", msg.c_str());
  return 1;
}

bool ensure_raw_privileges(std::string& err) {
  if (::geteuid() == 0) return true;
#if defined(__linux__)
  cap_t caps = cap_get_proc();
  if (caps) {
    cap_flag_value_t val = CAP_CLEAR;
    cap_get_flag(caps, CAP_NET_RAW, CAP_EFFECTIVE, &val);
    cap_free(caps);
    if (val == CAP_SET) return true;
  }
#endif

  std::fprintf(stderr, "packet_cli: operation requires CAP_NET_RAW or root.\\n");
  if (!::isatty(STDIN_FILENO)) {
    err = "raw/capture mode requires root or CAP_NET_RAW (run: sudo setcap cap_net_raw+eip <binary>)";
    return false;
  }

  std::fprintf(stderr, "Set capability automatically via sudo setcap? [Y/n] ");
  std::fflush(stderr);

  char ans[32] = {0};
  if (!std::fgets(ans, sizeof ans, stdin) || (ans[0] != 'y' && ans[0] != 'Y' && ans[0] != '\n')) {
    err = "cancelled by user; run 'sudo setcap cap_net_raw+eip <binary>' manually";
    return false;
  }

  char self_path[1024] = {0};
  ssize_t len = ::readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
  if (len <= 0) {
    err = "cannot resolve binary path via /proc/self/exe";
    return false;
  }
  self_path[len] = '\0';

  std::string cmd = "sudo setcap cap_net_raw+eip " + std::string(self_path);
  std::fprintf(stderr, "running: %s\n", cmd.c_str());
  int rc = ::system(cmd.c_str());
  if (rc != 0) {
    err = "sudo setcap failed";
    return false;
  }

  std::fprintf(stderr, "capability set, retrying...\n");
  return true;
}

bool read_text_file(const std::string& path, std::string& out) {
  std::ifstream in(path, std::ios::binary);
  out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return true;
}

std::string make_temp_path(const char* suffix) {
  std::error_code ec;
  auto dir = std::filesystem::temp_directory_path(ec);
  if (ec) dir = ".";
  std::string tmpl = (dir / (std::string("packet_cli_XXXXXX") + suffix)).string();
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  const int fd = mkstemps(buf.data(), static_cast<int>(std::strlen(suffix)));
  if (fd >= 0) ::close(fd);
  return std::string(buf.data());
}

// "00ff 10 0x20" -> bytes. Spaces, tabs, ':' and 0x prefixes are skipped.
bool parse_hex(const std::string& text, std::vector<pk::u8>& out) {
  std::string digits;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '0' && i + 1 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X')) {
      ++i;
      continue;
    }
    if (std::isspace(static_cast<unsigned char>(c)) || c == ':' || c == '-') continue;
    if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    digits += c;
  }
  if (digits.size() % 2 != 0) return false;
  out.clear();
  for (std::size_t i = 0; i < digits.size(); i += 2)
    out.push_back(static_cast<pk::u8>(std::strtoul(digits.substr(i, 2).c_str(), nullptr, 16)));
  return true;
}

// ADDR or ADDR:PORT or [v6]:PORT
void parse_local(const std::string& text, pk::Endpoint& out) {
  out.host = text;
  out.port = 0;
  if (!text.empty() && text[0] == '[') {
    const auto close = text.find(']');
    if (close != std::string::npos) {
      out.host = text.substr(1, close - 1);
      if (close + 1 < text.size() && text[close + 1] == ':')
        out.port = static_cast<std::uint16_t>(std::strtoul(text.c_str() + close + 2, nullptr, 10));
    }
    return;
  }
  const auto colon = text.rfind(':');
  if (colon != std::string::npos && text.find(':') == colon) {  // exactly one colon: v4
    out.host = text.substr(0, colon);
    out.port = static_cast<std::uint16_t>(std::strtoul(text.c_str() + colon + 1, nullptr, 10));
  }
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

  std::vector<pk::u8> payload_bytes;  // --payload / --payload-hex
  std::string scratch_source;         // --expr: temp .cpp, removed on exit

  // --stats
  std::uint64_t tx_packets = 0, tx_bytes = 0;
  std::uint64_t rx_packets = 0, rx_bytes = 0;
  double rtt_sum_us = 0;
  std::int64_t rtt_min_us = -1, rtt_max_us = 0;
  int rtt_samples = 0;

  ~Session() {
    if (!scratch_source.empty()) ::unlink(scratch_source.c_str());
  }

  void add_rtt(std::int64_t us) {
    ++rtt_samples;
    rtt_sum_us += static_cast<double>(us);
    if (rtt_min_us < 0 || us < rtt_min_us) rtt_min_us = us;
    if (us > rtt_max_us) rtt_max_us = us;
  }

  void print_stats() const {
    if (!o.stats) return;
    std::printf("stats: tx %llu packets/%llu bytes, rx %llu packets/%llu bytes",
                (unsigned long long)tx_packets, (unsigned long long)tx_bytes,
                (unsigned long long)rx_packets, (unsigned long long)rx_bytes);
    if (rtt_samples)
      std::printf(", rtt min/avg/max %.0f/%.0f/%.0f us", (double)rtt_min_us,
                  rtt_sum_us / rtt_samples, (double)rtt_max_us);
    std::printf("\n");
  }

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

// compiles the script (no-op when none was given: recv and --payload work
// without one)
bool load_script(Session& s, std::string& err) {
  if (s.o.script.empty()) return true;
  std::vector<std::string> sources{s.o.script};
  for (const auto& extra : s.o.extra_sources) sources.push_back(extra);
  s.script = pk::Script::load(sources, s.o.build, err);
  if (!s.script) return false;
  if (s.o.build.verbose) std::fprintf(stderr, "# engine: %s\n", s.script->describe().c_str());
  return true;
}

// --expr: the expression becomes the body of payload(), compiled like any other
// script (and cached like one, since the generated source is content-hashed).
bool make_expr_source(Session& s, std::string& err) {
  const std::string tmpl =
      "#include \"packet/script_api.hpp\"\n"
      "extern \"C\" void payload(pk::Buffer& out, const pk::Ctx* ctx) {\n"
      "  (void)ctx;\n"
      "  " + s.o.expr + ";\n"
      "}\n";

  // A stable path keyed by the expression text, so repeated runs of the same
  // --expr hit the script cache instead of compiling a new temp file each time.
  std::uint64_t h = 1469598103934665603ULL;
  for (unsigned char c : tmpl) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  char hex[24];
  std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(h));
  std::error_code ec;
  const std::string dir = pk::cache_root(s.o.build) + "/expr";
  std::filesystem::create_directories(dir, ec);
  const std::string path = ec ? make_temp_path(".cpp") : dir + "/" + hex + ".cpp";
  if (path.empty()) {
    err = "cannot create a file for --expr";
    return false;
  }
  std::FILE* f = std::fopen(path.c_str(), "wb");
  if (!f) {
    err = "cannot write " + path;
    return false;
  }
  const bool ok = std::fwrite(tmpl.data(), 1, tmpl.size(), f) == tmpl.size();
  std::fclose(f);
  if (!ok) {
    ::unlink(path.c_str());
    err = "cannot write " + path;
    return false;
  }
  s.scratch_source = ec ? path : std::string();  // only temp files are removed
  s.o.script = path;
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
  std::printf("%s\n", rx_text(data, len, proto == 0 || s.o.command == "capture").c_str());
  if (s.o.hex) std::fputs(pk::hexdump(data, len).c_str(), stdout);
  std::fflush(stdout);
}

// ------------------------------------------------------------------ verbs ---

int cmd_run(Session& s) {
  pk::Ctx ctx = s.ctx(1, static_cast<std::uint32_t>(pk::proto_number(s.o.proto)));
  if (s.o.payload_set) {
    s.buf.v = s.payload_bytes;
  } else {
    s.buf.v.clear();
    s.script->payload()(s.out, &ctx);
  }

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
    if (s.o.payload_set) {
      s.buf.v = s.payload_bytes;
    } else {
      s.buf.v.clear();
      s.script->payload()(s.out, &ctx);
    }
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
      ++s.rx_packets;
      s.rx_bytes += data.size();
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
                                    following ? &sink : nullptr,
                                    s.o.bind_set ? &s.o.local : nullptr);
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    if (!ok) return fail(err);
    ++s.tx_packets;
    s.tx_bytes += s.buf.v.size();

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
        ++s.rx_packets;
        s.rx_bytes += reply.size();
        s.add_rtt(us);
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
  s.print_stats();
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
  spec.capture = (o.command == "capture");
  spec.iface = o.iface;
  return spec;
}

// --------------------------------------------------------- --watch-script ---

struct Stamp {
  std::string path;
  long long mtime_ns = 0;
  long long size = 0;
};

bool stat_stamp(const std::string& path, Stamp& out) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) return false;
  out.path = path;
  out.mtime_ns = static_cast<long long>(st.st_mtim.tv_sec) * 1000000000LL +
                 static_cast<long long>(st.st_mtim.tv_nsec);
  out.size = static_cast<long long>(st.st_size);
  return true;
}

std::vector<Stamp> snapshot(const pk::Script& script) {
  std::vector<Stamp> stamps;
  auto add = [&](const std::string& p) {
    Stamp s;
    if (stat_stamp(p, s)) stamps.push_back(s);
  };
  for (const auto& p : script.sources()) add(p);
  for (const auto& p : script.dependencies()) add(p);
  return stamps;
}

bool stamps_changed(const std::vector<Stamp>& a, const std::vector<Stamp>& b) {
  if (a.size() != b.size()) return true;
  for (std::size_t i = 0; i < a.size(); ++i)
    if (a[i].path != b[i].path || a[i].mtime_ns != b[i].mtime_ns || a[i].size != b[i].size)
      return true;
  return false;
}

// Recompiles the script in place when the source or any header it read changed.
// A failed reload keeps the previous code running, so a half-typed edit does not
// take the listener down.
void reload_if_changed(Session& s, std::vector<Stamp>& stamps) {
  if (!s.script) return;
  auto now = snapshot(*s.script);
  if (!stamps_changed(stamps, now)) return;

  std::string err;
  auto fresh = pk::Script::load(s.script->sources(), s.o.build, err);
  if (!fresh) {
    std::fprintf(stderr, "packet_cli: reload failed, still running the old script: %s\n",
                 err.c_str());
    stamps = now;  // do not retry until the files change again
    return;
  }
  s.script = std::move(fresh);
  stamps = snapshot(*s.script);
  if (!s.o.quiet)
    std::fprintf(stderr, "# reloaded (%s)\n", s.script->describe().c_str());
}

int cmd_recv(Session& s, pk::RecvSocket& sock) {
  const pk::RecvSpec& spec = recv_spec(s.o);

  std::FILE* out = nullptr;
  if (!s.o.out.empty()) {
    out = std::fopen(s.o.out.c_str(), "ab");
    if (!out) return fail("cannot open " + s.o.out);
  }

  std::uint32_t seq = 0;
  if (s.script && !s.script->has_process() && s.o.build.verbose)
    std::fprintf(stderr, "# note: %s has no process_packet(), showing built-in dissection only\n",
                 s.o.script.c_str());

  std::vector<Stamp> stamps;
  if (s.o.watch_script && s.script) stamps = snapshot(*s.script);

  std::string err;
  bool idle = false;
  const bool ok = sock.run(
      [&](const pk::RxPacket& pkt) -> std::vector<pk::u8> {
        ++seq;
        ++s.rx_packets;
        s.rx_bytes += pkt.data.size();
        if (s.o.watch_script) reload_if_changed(s, stamps);
        show_packet(s, pkt.data.data(), pkt.data.size(), pkt.from, seq,
                    static_cast<std::uint32_t>(pk::proto_number(s.o.proto)), false);
        if (out) std::fwrite(pkt.data.data(), 1, pkt.data.size(), out);

        const bool process = s.script && s.script->has_process();
        if (!process || s.rbuf.v.empty() || s.o.no_reply) return {};
        if (!s.o.quiet) {
          std::printf("-> reply %zu bytes\n", s.rbuf.v.size());
          if (s.o.hex) std::fputs(pk::hexdump(s.rbuf.v.data(), s.rbuf.v.size()).c_str(), stdout);
        }
        return s.rbuf.v;  // copy: the buffer is reused for the next packet
      },
      err, &idle);

  if (out) std::fclose(out);
  if (!ok) return fail(err);
  if (!s.o.quiet)
    std::printf(idle ? "idle for %d ms, %u packet(s) received\n" : "%u packet(s) received\n",
                idle ? spec.timeout_ms : static_cast<int>(seq),
                static_cast<unsigned>(seq));
  s.print_stats();
  return 0;
}

int cmd_ir(const Options& o) {
  std::string ir, err;
  std::vector<std::string> sources{o.script};
  for (const auto& extra : o.extra_sources) sources.push_back(extra);
  if (!pk::emit_ir(sources, o.build, ir, err)) return fail(err);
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
  std::vector<std::string> sources{o.script};
  for (const auto& extra : o.extra_sources) sources.push_back(extra);
  std::string err;
  if (!pk::build_shared(sources, o.build, out, err)) return fail(err);
  std::printf("built %s\n", out.c_str());
  return 0;
}

bool is_command(const std::string& s) {
  return s == "send" || s == "recv" || s == "capture" || s == "run" || s == "ir" || s == "build" || s == "help";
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
  bool has_script_arg_help = false;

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
      has_script_arg_help = true;
    } else if (a == "-h") {
      // Check if -h is host or help
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        o.peer.host = argv[++i];
      } else {
        has_script_arg_help = true;
      }
    } else if (a == "--host") {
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
    } else if (a == "--with" || a == "--tu") {
      if (!need("--with")) return 2;
      o.extra_sources.push_back(argv[++i]);
    } else if (a == "--payload") {
      if (!need("--payload")) return 2;
      o.payload_text = argv[++i];
      o.payload_set = true;
      o.payload_from_stdin = o.payload_text == "-";
    } else if (a == "--payload-hex") {
      if (!need("--payload-hex")) return 2;
      o.payload_text = argv[++i];
      o.payload_set = true;
      o.payload_hex = true;
    } else if (a == "--expr") {
      if (!need("--expr")) return 2;
      o.expr = argv[++i];
    } else if (a == "--std") {
      if (!need("--std")) return 2;
      std::string v = argv[++i];
      o.build.std_version = v.rfind("c++", 0) == 0 ? v : "c++" + v;
    } else if (a == "--no-cache") {
      o.no_cache = true;
    } else if (a == "--cache-dir") {
      if (!need("--cache-dir")) return 2;
      o.build.cache_dir = argv[++i];
    } else if (a == "--clear-cache") {
      o.clear_cache = true;
    } else if (a == "--stats") {
      o.stats = true;
    } else if (a == "--local") {
      if (!need("--local")) return 2;
      parse_local(argv[++i], o.local);
      o.bind_set = true;
    } else if (a == "--watch-script") {
      o.watch_script = true;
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
    } else if (a == "--capture") {
      o.command = "capture";
    } else if (a == "-i" || a == "--interface") {
      if (!need("--interface")) return 2;
      o.iface = argv[++i];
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
  // With --payload/--expr there is no script path, so everything is an argument.
  bool help_script = false;
  std::size_t pos = 0;
  if (o.script.empty() && !o.payload_set && o.expr.empty() && pos < positional.size())
    o.script = positional[pos++];
  for (; pos < positional.size(); ++pos) {
    if (positional[pos] == "--help" || positional[pos] == "-h") help_script = true;
    else o.script_args.push_back(positional[pos]);
  }

  if (has_script_arg_help && o.script.empty()) {
    print_usage();
    return 0;
  }

  if ((help_script || has_script_arg_help) && !o.script.empty()) {
    std::vector<pk::OptionInfo> opt_infos;
    std::string err;
    std::vector<std::string> sources{o.script};
    for (const auto& extra : o.extra_sources) sources.push_back(extra);
    pk::inspect_script_options(sources, o.build, opt_infos, err);

    std::printf("Options for script '%s':\n", o.script.c_str());
    if (opt_infos.empty()) {
      std::printf("  (no options declared with PK_BIND or PK_DESC attributes)\n");
    } else {
      for (const auto& info : opt_infos) {
        std::printf("  %-16s %-16s (bind: %s)\n", info.name.c_str(), info.type.c_str(), info.bind.c_str());
        if (!info.desc.empty()) {
          std::printf("      %s\n", info.desc.c_str());
        }
      }
    }
    return 0;
  }

  // --follow listens until the peer goes quiet unless --count was given.
  o.follow_count = (o.follow && !o.count_set) ? 0 : o.count;

  o.build.cache = !o.no_cache;

  if (o.clear_cache) {
    std::string err;
    if (!pk::clear_cache(o.build, err)) return fail(err);
    if (!o.quiet) std::printf("cleared %s\n", pk::cache_root(o.build).c_str());
    return 0;
  }

  if (o.script.empty() && o.expr.empty() && !o.payload_set && o.command != "recv" && o.command != "capture")
    return fail("a script, --expr or --payload is required");
  if (o.command == "recv" && o.peer.port == 0 && o.proto != pk::Proto::Raw)
    return fail("recv needs -port for tcp/udp");

  if (o.command == "capture" || o.proto == pk::Proto::Raw) {
    if (o.command == "capture") {
      if (o.peer.port == 0 && o.proto != pk::Proto::Raw)
        return fail("capture mode needs -port / --port (e.g. --port 2281)");
      o.no_reply = true;
      if (!o.count_set) o.count = 0;
      if (o.timeout_ms == 2000) o.timeout_ms = 0;
    }
    std::string priv_err;
    if (!ensure_raw_privileges(priv_err)) return fail(priv_err);
  }

  Session s;
  s.o = o;

  std::string err;
  if (!s.o.expr.empty() && !make_expr_source(s, err)) return fail(err);
  if (s.o.payload_set) {
    std::string text = s.o.payload_text;
    if (s.o.payload_from_stdin) {
      text.assign(std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>());
    } else if (!text.empty() && text[0] == '@') {
      if (!read_text_file(text.substr(1), text)) return fail("cannot read " + text.substr(1));
    }
    if (s.o.payload_hex) {
      if (!parse_hex(text, s.payload_bytes)) return fail("--payload-hex: odd or non-hex input");
    } else {
      s.payload_bytes.assign(text.begin(), text.end());
    }
    if (s.payload_bytes.empty()) return fail("--payload: empty payload");
  }

  if (!prepare_args(s, err)) return fail(err);

  if (o.command == "recv" || o.command == "capture") {
    // Bind/open socket before clang runs: compiling a script takes a moment and a packet
    // that arrives during it must not be dropped.
    pk::RecvSocket sock;
    if (!sock.open(recv_spec(o), err)) return fail(err);
    if (!load_script(s, err)) return fail(err);
    return cmd_recv(s, sock);
  }

  // ir and build only need the source text: no JIT, no socket, no script load.
  if (o.command == "ir") return cmd_ir(s.o);
  if (o.command == "build") return cmd_build(s.o);

  if (!load_script(s, err)) return fail(err);
  if (o.command == "send") return cmd_send(s);
  if (o.command == "run") return cmd_run(s);

  print_usage();
  return 2;
}
