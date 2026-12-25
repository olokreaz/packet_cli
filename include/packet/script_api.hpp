// packet_cli script API — the only header a packet script needs.
//
// A script is a plain .cpp file that the CLI compiles at run time: either
// JIT-compiled (in-process clang -> LLVM IR -> ORC) or built into a shared
// object with clang++ and dlopen'ed. Two C-linkage entry points:
//
//   extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx);
//       Build the outgoing packet. Everything pushed into `out` is sent; an
//       empty buffer means "nothing to send this round".
//
//   extern "C" void process_packet(const pk::u8* data, pk::usize len,
//                                  pk::Buffer& out, const pk::Ctx* ctx);
//       Optional. Called for every received packet: inspect data/len (pk::Reader
//       is convenient), print what you want, and push a reply into `out` — the
//       CLI sends it back to the peer. Empty `out` = no reply.
//
// Script arguments come from the command line after the script path:
//
//   packet_cli -h localhost -port 5006 --udp -- file.cpp retry count=3 name="foo"
//
// and reach the script as ctx->arg*/ctx->json (pk::Arg, pk::Json).
//
// In C++20 the same declarations are available as a module — `import pk;`
// instead of this #include (packet_cli detects it and precompiles pk.cppm into
// its cache). Macros cannot cross a module boundary, so a module script writes
// pk::field("name", name) where a header script writes PKF(name).
#pragma once

// Included as a header, a script gets the standard headers it needs. Building
// the C++20 module interface (packet/pk.cppm) includes this file *inside the
// module purview* instead, where pulling in <...> would attach std to the
// module and break every importer — so the module file includes them in the
// global module fragment first and defines PK_API_IN_MODULE_PURVIEW here.
#ifndef PK_API_IN_MODULE_PURVIEW
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>
#endif

namespace pk {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i8 = std::int8_t;
using i16 = std::int16_t;
using i32 = std::int32_t;
using i64 = std::int64_t;
using usize = std::uint64_t;

// ------------------------------------------------------------------ buffer --
// Where a script writes the bytes to send. Backed by host memory: the script
// never allocates, it only appends. A tiny vtable keeps the same header valid
// for JIT'd code, dlopen'ed .so files and the host itself.

struct BufferVtbl {
  void (*push)(void* self, const void* data, usize len);
  usize (*size)(const void* self);
  void (*clear)(void* self);
};

class Buffer {
public:
  Buffer(void* self, const BufferVtbl* vt) noexcept : self_(self), vt_(vt) {}

  // raw pointer + size, typed arrays, vectors, strings, JSON text
  Buffer& push(const void* p, usize n) {
    if (n) vt_->push(self_, p, n);
    return *this;
  }
  template <class T>
  Buffer& push_array(const T* p, usize count) {
    return push(static_cast<const void*>(p), count * sizeof(T));
  }
  Buffer& push(std::string_view s) { return push(s.data(), s.size()); }
  Buffer& push(const std::string& s) { return push(s.data(), s.size()); }
  Buffer& push(const std::vector<u8>& v) { return push(v.data(), v.size()); }
  Buffer& push(const std::vector<char>& v) { return push(v.data(), v.size()); }
  Buffer& push(const char* text) { return push(text, std::strlen(text)); }

  // integers: *b = big endian (network order), *l = little endian
  Buffer& push_8b(u8 v) { return push(&v, 1); }
  Buffer& push_16b(u16 v) {
    u8 t[2] = {u8(v >> 8), u8(v)};
    return push(t, 2);
  }
  Buffer& push_24b(u32 v) {
    u8 t[3] = {u8(v >> 16), u8(v >> 8), u8(v)};
    return push(t, 3);
  }
  Buffer& push_32b(u32 v) {
    u8 t[4] = {u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v)};
    return push(t, 4);
  }
  Buffer& push_64b(u64 v) {
    u8 t[8];
    for (int i = 0; i < 8; ++i) t[i] = u8(v >> (56 - 8 * i));
    return push(t, 8);
  }
  Buffer& push_16l(u16 v) {
    u8 t[2] = {u8(v), u8(v >> 8)};
    return push(t, 2);
  }
  Buffer& push_32l(u32 v) {
    u8 t[4] = {u8(v), u8(v >> 8), u8(v >> 16), u8(v >> 24)};
    return push(t, 4);
  }
  Buffer& push_64l(u64 v) {
    u8 t[8];
    for (int i = 0; i < 8; ++i) t[i] = u8(v >> (8 * i));
    return push(t, 8);
  }

  Buffer& fill(u8 value, usize n) {
    for (usize i = 0; i < n; ++i) push(&value, 1);
    return *this;
  }
  // JSON is just bytes on the wire; the name says what you are pushing.
  Buffer& push_json(std::string_view json) { return push(json.data(), json.size()); }
  Buffer& push_json(const char* json) { return push(json, std::strlen(json)); }

  usize size() const { return vt_->size(self_); }
  bool empty() const { return size() == 0; }
  void clear() { vt_->clear(self_); }

private:
  void* self_;
  const BufferVtbl* vt_;
};

// --------------------------------------------------------------- arguments --

enum ArgKind : u8 {
  ArgFlag = 0,    // bare word: "verbose"          -> true
  ArgBool = 1,    // verbose=true / verbose=false
  ArgInt = 2,     // count=42
  ArgFloat = 3,   // ratio=0.5
  ArgString = 4,  // name="foo" (quotes stripped)
  ArgJson = 5,    // cfg='{"a":1}' / list='[1,2]'
};

struct Arg {
  const char* key;
  const char* value;  // text form; strings keep their contents, not the quotes
  u8 kind;            // pk::ArgKind
};

// Passed to both entry points. Plain POD, identical on both sides of the ABI.
struct Ctx {
  const char* host;  // target host as written on the command line
  const char* name;  // --name value, or `host` when --name was not given
  u16 port;          // target port
  u32 seq;           // 1-based send/receive counter
  u32 protocol;      // 6 = TCP, 17 = UDP, 0 = unknown
  u64 now_ns;        // CLOCK_MONOTONIC nanoseconds when the call started
  u32 reserved;
  const Arg* args;   // arguments that followed the script path
  u32 arg_count;
  const char* json;  // all args as one object: {"retry":true,"name":"foo"}

  const Arg* arg(const char* key) const {
    if (!args) return nullptr;
    for (u32 i = 0; i < arg_count; ++i)
      if (args[i].key && std::strcmp(args[i].key, key) == 0) return &args[i];
    return nullptr;
  }
  bool has_arg(const char* key) const { return arg(key) != nullptr; }
  const char* arg_str(const char* key, const char* def = "") const {
    const Arg* a = arg(key);
    return a && a->value ? a->value : def;
  }
  long long arg_int(const char* key, long long def = 0) const {
    const Arg* a = arg(key);
    return a && a->value ? std::strtoll(a->value, nullptr, 0) : def;
  }
  bool arg_bool(const char* key, bool def = false) const {
    const Arg* a = arg(key);
    if (!a) return def;
    if (a->kind == ArgFlag) return true;
    if (!a->value) return def;
    return std::strcmp(a->value, "true") == 0 || std::strcmp(a->value, "1") == 0;
  }
};

// ---------------------------------------------------------------- reading ---

// Bounds-checked big/little endian reader. Reads past the end clear ok() and
// return 0, so a parse routine never walks off the buffer.
class Reader {
public:
  Reader(const u8* buf, usize len) noexcept : p_(buf), n_(len) {}

  bool have(usize k) const { return ok_ && off_ + k <= n_; }
  u8 u8v() {
    if (!have(1)) return bad();
    return p_[off_++];
  }
  u16 be16() {
    if (!have(2)) return u16(bad());
    const u16 v = u16((u16(p_[off_]) << 8) | p_[off_ + 1]);
    off_ += 2;
    return v;
  }
  u32 be24() {
    if (!have(3)) return bad();
    const u32 v = (u32(p_[off_]) << 16) | (u32(p_[off_ + 1]) << 8) | p_[off_ + 2];
    off_ += 3;
    return v;
  }
  u32 be32() {
    if (!have(4)) return bad();
    const u32 v = (u32(p_[off_]) << 24) | (u32(p_[off_ + 1]) << 16) |
                  (u32(p_[off_ + 2]) << 8) | p_[off_ + 3];
    off_ += 4;
    return v;
  }
  u16 le16() {
    if (!have(2)) return u16(bad());
    const u16 v = u16(u16(p_[off_]) | (u16(p_[off_ + 1]) << 8));
    off_ += 2;
    return v;
  }
  u32 le32() {
    if (!have(4)) return bad();
    const u32 v = u32(p_[off_]) | (u32(p_[off_ + 1]) << 8) | (u32(p_[off_ + 2]) << 16) |
                  (u32(p_[off_ + 3]) << 24);
    off_ += 4;
    return v;
  }

  const u8* bytes(usize k) {
    if (!have(k)) return nullptr;
    const u8* r = p_ + off_;
    off_ += k;
    return r;
  }
  bool skip(usize k) {
    if (!have(k)) {
      ok_ = false;
      return false;
    }
    off_ += k;
    return true;
  }
  bool copy(void* dst, usize k) {
    const u8* s = bytes(k);
    if (!s) return false;
    std::memcpy(dst, s, k);
    return true;
  }

  usize remaining() const { return ok_ ? n_ - off_ : 0; }
  usize offset() const { return off_; }
  usize size() const { return n_; }
  bool ok() const { return ok_; }
  void fail() { ok_ = false; }
  const u8* cursor() const { return p_ + off_; }

private:
  u8 bad() {
    ok_ = false;
    return 0;
  }
  const u8* p_;
  usize n_;
  usize off_ = 0;
  bool ok_ = true;
};

// ---------------------------------------------------------------- writing ---

// Bounds-checked writer into a fixed buffer (handy for a stack datagram that is
// pushed into pk::Buffer in one go).
class Writer {
public:
  Writer(u8* buf, usize cap) noexcept : buf_(buf), cap_(cap) {}

  Writer& u8v(u8 v) { return raw(&v, 1); }
  Writer& be16(u16 v) {
    u8 t[2] = {u8(v >> 8), u8(v)};
    return raw(t, 2);
  }
  Writer& be24(u32 v) {
    u8 t[3] = {u8(v >> 16), u8(v >> 8), u8(v)};
    return raw(t, 3);
  }
  Writer& be32(u32 v) {
    u8 t[4] = {u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v)};
    return raw(t, 4);
  }
  Writer& be64(u64 v) {
    u8 t[8];
    for (int i = 0; i < 8; ++i) t[i] = u8(v >> (56 - 8 * i));
    return raw(t, 8);
  }
  Writer& le16(u16 v) {
    u8 t[2] = {u8(v), u8(v >> 8)};
    return raw(t, 2);
  }
  Writer& le32(u32 v) {
    u8 t[4] = {u8(v), u8(v >> 8), u8(v >> 16), u8(v >> 24)};
    return raw(t, 4);
  }

  Writer& raw(const void* p, usize n) {
    if (!ok_) return *this;
    if (len_ + n > cap_) {
      ok_ = false;
      return *this;
    }
    if (n) std::memcpy(buf_ + len_, p, n);
    len_ += n;
    return *this;
  }
  Writer& bytes(const void* p, usize n) { return raw(p, n); }
  Writer& str(const char* s) { return raw(s, std::strlen(s)); }
  Writer& fill(u8 v, usize n) {
    if (!ok_) return *this;
    if (len_ + n > cap_) {
      ok_ = false;
      return *this;
    }
    std::memset(buf_ + len_, v, n);
    len_ += n;
    return *this;
  }
  Writer& zeros(usize n) { return fill(0, n); }
  Writer& reserve(usize n) { return zeros(n); }

  Writer& patch_be16(usize off, u16 v) {
    if (off + 2 <= len_) {
      buf_[off] = u8(v >> 8);
      buf_[off + 1] = u8(v);
    }
    return *this;
  }
  Writer& patch_be32(usize off, u32 v) {
    if (off + 4 <= len_) {
      buf_[off] = u8(v >> 24);
      buf_[off + 1] = u8(v >> 16);
      buf_[off + 2] = u8(v >> 8);
      buf_[off + 3] = u8(v);
    }
    return *this;
  }

  usize size() const { return len_; }
  usize capacity() const { return cap_; }
  usize remaining() const { return cap_ - len_; }
  bool ok() const { return ok_; }
  u8* data() { return buf_; }
  const u8* data() const { return buf_; }

private:
  u8* buf_;
  usize cap_;
  usize len_ = 0;
  bool ok_ = true;
};

// ------------------------------------------------------------- checksums ----

inline u32 checksum_add(u32 sum, const void* data, usize len) {
  const u8* p = static_cast<const u8*>(data);
  while (len >= 2) {
    sum += (u32(p[0]) << 8) | p[1];
    p += 2;
    len -= 2;
  }
  if (len) sum += u32(p[0]) << 8;
  return sum;
}

inline u16 checksum_fold(u32 sum) {
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return u16(~sum);
}

inline u16 ipv4_checksum(const void* hdr, usize len) {
  return checksum_fold(checksum_add(0, hdr, len));
}

// TCP/UDP checksum over the IPv4 pseudo header + segment.
inline u16 transport_checksum(const u8 src[4], const u8 dst[4], u8 proto, const void* seg,
                              usize len) {
  u32 sum = 0;
  sum = checksum_add(sum, src, 4);
  sum = checksum_add(sum, dst, 4);
  u8 ph[4] = {0, proto, u8(len >> 8), u8(len)};
  sum = checksum_add(sum, ph, 4);
  sum = checksum_add(sum, seg, len);
  return checksum_fold(sum);
}

// Complete IPv4/UDP datagram into a local buffer; push it into pk::Buffer after.
inline usize build_ipv4_udp(Writer& w, const u8 src[4], u16 sport, const u8 dst[4], u16 dport,
                            const void* payload, usize payload_len, u8 ttl = 64) {
  const usize base = w.size();
  const usize udp_len = 8 + payload_len;
  const usize total = 20 + udp_len;

  w.u8v(0x45)
      .u8v(0)
      .be16(u16(total))
      .be16(0)
      .be16(0x4000)  // DF
      .u8v(ttl)
      .u8v(17)  // UDP
      .be16(0)  // checksum placeholder
      .bytes(src, 4)
      .bytes(dst, 4);
  w.patch_be16(base + 10, ipv4_checksum(w.data() + base, 20));

  w.be16(sport).be16(dport).be16(u16(udp_len)).be16(0);
  if (payload_len) w.raw(payload, payload_len);
  const u16 csum = transport_checksum(src, dst, 17, w.data() + base + 20, udp_len);
  w.patch_be16(base + 26, csum ? csum : 0xFFFF);
  return w.size() - base;
}

// ------------------------------------------------------------------- json ---
// Small read-only JSON view: script arguments (`ctx->json`) and JSON packet
// bodies. Every accessor is bounds checked and falls back to the default.

class Json {
public:
  enum Kind { Invalid = 0, Null, Bool, Number, String, Array, Object };

  Json() = default;
  Json(const char* text, usize len)
      : b_(text), e_(text ? text + len : nullptr), kind_(Invalid) {
    classify();
  }
  explicit Json(const char* text) : Json(text, text ? std::strlen(text) : 0) {}
  explicit Json(const std::string& text) : Json(text.data(), text.size()) {}

  bool valid() const { return kind_ != Invalid; }
  Kind kind() const { return kind_; }
  const char* kind_name() const {
    switch (kind_) {
      case Null: return "null";
      case Bool: return "bool";
      case Number: return "number";
      case String: return "string";
      case Array: return "array";
      case Object: return "object";
      default: return "invalid";
    }
  }

  bool boolean(bool def = false) const {
    if (kind_ != Bool || !b_) return def;
    return std::strncmp(b_, "true", 4) == 0;
  }
  long long integer(long long def = 0) const {
    if (kind_ != Number) return def;
    return std::strtoll(text().c_str(), nullptr, 10);
  }
  double number(double def = 0) const {
    if (kind_ != Number) return def;
    return std::strtod(text().c_str(), nullptr);
  }
  std::string str(const char* def = "") const {
    if (kind_ != String || !b_ || e_ <= b_ + 1) return def;
    return unescape(b_ + 1, e_ - 1);
  }

  usize size() const {
    if (kind_ != Array && kind_ != Object) return 0;
    const char* q = b_ + 1;
    usize n = 0;
    const char* kb = nullptr;
    const char* ke = nullptr;
    const char* vb = nullptr;
    const char* ve = nullptr;
    while (next_element(q, &kb, &ke, &vb, &ve)) ++n;
    return n;
  }

  Json operator[](const char* key) const {
    if (kind_ != Object || !key) return Json();
    const char* q = b_ + 1;
    const char* kb = nullptr;
    const char* ke = nullptr;
    const char* vb = nullptr;
    const char* ve = nullptr;
    while (next_element(q, &kb, &ke, &vb, &ve)) {
      if (unescape(kb, ke) == key) return child(vb, ve);
    }
    return Json();
  }
  // `j[i]` with a literal 0 would otherwise be ambiguous with the const char*
  // overload (0 is a null pointer constant).
  Json operator[](int index) const { return index < 0 ? Json() : (*this)[usize(index)]; }

  // Raw text of this value ("42", "\"foo\"", "{\"a\":1}"), useful to hand a
  // nested document to another parser or to re-emit it verbatim.
  std::string text() const {
    if (!b_ || !e_ || e_ < b_) return std::string();
    return std::string(b_, usize(e_ - b_));
  }

  Json operator[](usize index) const {
    if (kind_ != Array) return Json();
    const char* q = b_ + 1;
    usize i = 0;
    const char* kb = nullptr;
    const char* ke = nullptr;
    const char* vb = nullptr;
    const char* ve = nullptr;
    while (next_element(q, &kb, &ke, &vb, &ve)) {
      if (i++ == index) return child(vb, ve);
    }
    return Json();
  }

private:
  void classify() {
    kind_ = Invalid;
    if (!b_ || !e_ || b_ >= e_) return;
    switch (*b_) {
      case '{': kind_ = Object; break;
      case '[': kind_ = Array; break;
      case '"': kind_ = String; break;
      case 't':
      case 'f': kind_ = Bool; break;
      case 'n': kind_ = Null; break;
      default:
        if (*b_ == '-' || (*b_ >= '0' && *b_ <= '9')) kind_ = Number;
        break;
    }
  }

  static Json child(const char* b, const char* e) {
    Json j;
    j.b_ = b;
    j.e_ = e;
    j.classify();
    return j;
  }

  const char* skip_ws(const char* q) const {
    while (q && q < e_ && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) ++q;
    return (q && q <= e_) ? q : e_;
  }

  const char* skip_string(const char* q) const {  // q at the opening quote
    if (!q || q >= e_ || *q != '"') return nullptr;
    ++q;
    while (q < e_) {
      if (*q == '\\') {
        q += 2;
        continue;
      }
      if (*q == '"') return q + 1;
      ++q;
    }
    return nullptr;
  }

  const char* skip_balanced(const char* q) const {  // q at '{' or '['
    const char open = *q;
    const char close = (open == '{') ? '}' : ']';
    int depth = 0;
    while (q && q < e_) {
      if (*q == '"') {
        q = skip_string(q);
        if (!q) return nullptr;
        continue;
      }
      if (*q == open) ++depth;
      else if (*q == close && --depth == 0) return q + 1;
      ++q;
    }
    return nullptr;
  }

  const char* skip_value(const char* q) const {
    if (!q || q >= e_) return nullptr;
    if (*q == '{' || *q == '[') return skip_balanced(q);
    if (*q == '"') return skip_string(q);
    while (q < e_ && *q != ',' && *q != ']' && *q != '}' && *q != ' ' && *q != '\n' &&
           *q != '\r' && *q != '\t')
      ++q;
    return q;
  }

  // One element of this container. q must point just after '{' / '[' on the
  // first call; it is advanced past the element and its comma.
  bool next_element(const char*& q, const char** key_b, const char** key_e, const char** val_b,
                    const char** val_e) const {
    q = skip_ws(q);
    if (!q || q >= e_ || *q == '}' || *q == ']') return false;

    *key_b = nullptr;
    *key_e = nullptr;
    if (kind_ == Object) {
      if (*q != '"') return false;
      const char* key_end = skip_string(q);
      if (!key_end) return false;
      *key_b = q + 1;
      *key_e = key_end - 1;
      q = skip_ws(key_end);
      if (q >= e_ || *q != ':') return false;
      q = skip_ws(q + 1);
    }
    const char* v_end = skip_value(q);
    if (!v_end) return false;
    *val_b = q;
    *val_e = v_end;
    q = skip_ws(v_end);
    if (q < e_ && *q == ',') ++q;
    return true;
  }

  static std::string unescape(const char* s, const char* e) {
    std::string out;
    for (const char* p = s; p && p < e; ++p) {
      if (*p != '\\' || p + 1 >= e) {
        out += *p;
        continue;
      }
      ++p;
      switch (*p) {
        case 'n': out += '\n'; break;
        case 't': out += '\t'; break;
        case 'r': out += '\r'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'u': out += '?'; p += 4; break;  // not decoded, kept visible
        default: out += *p; break;
      }
    }
    return out;
  }

  const char* b_ = nullptr;
  const char* e_ = nullptr;
  Kind kind_ = Invalid;
};

// ------------------------------------------------------------------ dumps ---
// Pretty print any type, struct or object fields in script code:
//
//   struct B { int x = 10; std::string s = "nested"; };
//   struct A { int a = 1; B b; std::vector<int> nums = {1, 2}; };
//
//   A obj;
//   pk::print(obj);       // { 1, { 10, "nested" }, [1, 2] }
//   pk::print(&obj);      // { 1, { 10, "nested" }, [1, 2] }
//   // If PK_STRUCT macro is used, field names are printed too:
//   // A { a = 1, b = B { x = 10, s = "nested" }, nums = [1, 2] }
//
struct any_type {
  template <class T> operator T();
};

template <class T, class... Args>
constexpr std::size_t count_fields() {
  if constexpr (sizeof...(Args) > 8) {
    return 0;
  } else if constexpr (requires { T{ Args{}..., any_type{} }; }) {
    return count_fields<T, Args..., any_type>();
  } else {
    return sizeof...(Args);
  }
}

template <class T, class = void>
struct HasReflectPrint : std::false_type {};

template <class T>
struct HasReflectPrint<T, std::void_t<decltype(std::declval<T>().pk_reflect_print())>> : std::true_type {};

template <class T, class = void>
struct HasBeginEnd : std::false_type {};

template <class T>
struct HasBeginEnd<T, std::void_t<decltype(std::declval<T>().begin()), decltype(std::declval<T>().end())>> : std::true_type {};

class PrettyPrinter {
public:
  template <class T>
  static void print_val(const T& v) {
    using RawT = std::remove_cv_t<std::remove_reference_t<T>>;
    if constexpr (std::is_pointer_v<RawT>) {
      if (!v) { std::printf("null"); }
      else { print_val(*v); }
    } else if constexpr (HasReflectPrint<RawT>::value) {
      v.pk_reflect_print();
    } else if constexpr (std::is_same_v<RawT, std::string> || std::is_same_v<RawT, std::string_view>) {
      std::printf("\"%.*s\"", static_cast<int>(v.size()), v.data());
    } else if constexpr (std::is_same_v<RawT, const char*> || std::is_same_v<RawT, char*>) {
      if (v) std::printf("\"%s\"", v); else std::printf("null");
    } else if constexpr (HasBeginEnd<RawT>::value) {
      std::printf("[");
      bool first = true;
      for (const auto& elem : v) {
        if (!first) std::printf(", ");
        first = false;
        print_val(elem);
      }
      std::printf("]");
    } else if constexpr (std::is_same_v<RawT, bool>) {
      std::printf("%s", v ? "true" : "false");
    } else if constexpr (std::is_integral_v<RawT> && std::is_signed_v<RawT>) {
      std::printf("%lld", static_cast<long long>(v));
    } else if constexpr (std::is_integral_v<RawT>) {
      std::printf("%llu", static_cast<unsigned long long>(v));
    } else if constexpr (std::is_floating_point_v<RawT>) {
      std::printf("%g", static_cast<double>(v));
    } else if constexpr (std::is_aggregate_v<RawT>) {
      print_aggregate(v);
    } else {
      std::printf("?");
    }
  }

  template <class T>
  static void print_aggregate(const T& v) {
    constexpr auto N = count_fields<T>();
    std::printf("{ ");
    if constexpr (N == 1) {
      auto const& [a1] = v; print_val(a1);
    } else if constexpr (N == 2) {
      auto const& [a1, a2] = v; print_val(a1); std::printf(", "); print_val(a2);
    } else if constexpr (N == 3) {
      auto const& [a1, a2, a3] = v; print_val(a1); std::printf(", "); print_val(a2); std::printf(", "); print_val(a3);
    } else if constexpr (N == 4) {
      auto const& [a1, a2, a3, a4] = v; print_val(a1); std::printf(", "); print_val(a2); std::printf(", "); print_val(a3); std::printf(", "); print_val(a4);
    } else if constexpr (N == 5) {
      auto const& [a1, a2, a3, a4, a5] = v; print_val(a1); std::printf(", "); print_val(a2); std::printf(", "); print_val(a3); std::printf(", "); print_val(a4); std::printf(", "); print_val(a5);
    } else if constexpr (N == 6) {
      auto const& [a1, a2, a3, a4, a5, a6] = v; print_val(a1); std::printf(", "); print_val(a2); std::printf(", "); print_val(a3); std::printf(", "); print_val(a4); std::printf(", "); print_val(a5); std::printf(", "); print_val(a6);
    } else if constexpr (N == 7) {
      auto const& [a1, a2, a3, a4, a5, a6, a7] = v; print_val(a1); std::printf(", "); print_val(a2); std::printf(", "); print_val(a3); std::printf(", "); print_val(a4); std::printf(", "); print_val(a5); std::printf(", "); print_val(a6); std::printf(", "); print_val(a7);
    } else if constexpr (N == 8) {
      auto const& [a1, a2, a3, a4, a5, a6, a7, a8] = v; print_val(a1); std::printf(", "); print_val(a2); std::printf(", "); print_val(a3); std::printf(", "); print_val(a4); std::printf(", "); print_val(a5); std::printf(", "); print_val(a6); std::printf(", "); print_val(a7); std::printf(", "); print_val(a8);
    } else {
      std::printf("...");
    }
    std::printf(" }");
  }
};

template <class T>
inline void print(const T& val) {
  PrettyPrinter::print_val(val);
  std::printf("\n");
  std::fflush(stdout);
}

// xxd-style dump straight to stdout, for process_packet():
//
//   extern "C" void process_packet(const pk::u8* data, pk::usize len, ...) {
//     pk::xxd(data, len);          // 00000000  57 52 49 54 ...  |WRIT...|
//   }
inline void xxd(const void* data, usize len, usize width = 16) {
  if (!data) return;
  if (width == 0 || width > 32) width = 16;
  static const char kHex[] = "0123456789abcdef";
  const auto* p = static_cast<const u8*>(data);
  char hex[3 * 32 + 8];
  char ascii[40];

  for (usize off = 0; off < len; off += width) {
    usize h = 0;
    usize a = 0;
    for (usize i = 0; i < width; ++i) {
      if (off + i < len) {
        const u8 b = p[off + i];
        hex[h++] = kHex[b >> 4];
        hex[h++] = kHex[b & 0x0f];
        ascii[a++] = (b >= 0x20 && b < 0x7f) ? char(b) : '.';
      } else {
        hex[h++] = ' ';
        hex[h++] = ' ';
      }
      hex[h++] = ' ';
      if (i + 1 == width / 2) hex[h++] = ' ';
    }
    hex[h] = 0;
    ascii[a] = 0;
    std::printf("%08llx  %-*s |%s|\n", static_cast<unsigned long long>(off), static_cast<int>(h),
                hex, ascii);
  }
  std::fflush(stdout);
}

// ------------------------------------------------------- typed struct config --
// A script declares its configuration as a plain struct with defaults, then lets
// the program fill it from the command line (or from ctx->json):
//
//   struct Config {
//     pk::u32 magic = 0x57524954;
//     pk::u32 cmd = 0x10;
//     std::string note = "hello";
//     bool verbose = false;
//     void bind(const pk::Ctx* ctx) {
//       pk::apply(ctx, {PKF(magic), PKF(cmd), PKF(note), PKF(verbose)});
//     }
//   };
//
//   Config cfg;               // defaults above
//   cfg.bind(ctx);            // CLI/JSON values override them, types converted
//
// Values come from a command line argument with the same name first
// (`cmd=0x22`), then from the matching member of ctx->json (`--json @file`),
// otherwise the struct's own default stays. Arguments the struct does not
// declare are reported on stderr, so a typo is never silent.

template <class T>
inline T parse_value(const char* text) {
  using RawT = std::remove_cv_t<std::remove_reference_t<T>>;
  const char* t = text ? text : "";
  if constexpr (std::is_same_v<RawT, std::string>) {
    return std::string(t);
  } else if constexpr (std::is_same_v<RawT, Json>) {
    return Json(t);
  } else if constexpr (std::is_same_v<RawT, bool>) {
    return std::strcmp(t, "true") == 0 || std::strcmp(t, "1") == 0 ||
           std::strcmp(t, "yes") == 0 || std::strcmp(t, "on") == 0;
  } else if constexpr (std::is_floating_point_v<RawT>) {
    return static_cast<RawT>(std::strtod(t, nullptr));
  } else if constexpr (std::is_integral_v<RawT> && std::is_signed_v<RawT>) {
    return static_cast<RawT>(std::strtoll(t, nullptr, 0));  // decimal, 0x.., 0..
  } else if constexpr (std::is_integral_v<RawT>) {
    return static_cast<RawT>(std::strtoull(t, nullptr, 0));
  } else if constexpr (HasReflectPrint<RawT>::value || HasBeginEnd<RawT>::value) {
    return RawT{};
  } else {
    static_assert(!sizeof(T), "pk::field: unsupported field type");
    return T{};
  }
}

class Field {
public:
  const char* name;
  void* obj;
  void (*set)(void* obj, const char* text);
  void (*print)(const void* obj);
};

template <class T>
inline Field field(const char* name, T& value) {
  using RawT = std::remove_cv_t<std::remove_reference_t<T>>;
  return Field{name, const_cast<RawT*>(&value),
               [](void* obj, const char* text) {
                 if constexpr (!std::is_const_v<T>) {
                   if constexpr (HasReflectPrint<RawT>::value) {
                     // Nested struct bind from JSON if needed
                   } else if constexpr (HasBeginEnd<RawT>::value && !std::is_same_v<RawT, std::string>) {
                     // Vector/container field
                   } else {
                     *static_cast<RawT*>(obj) = parse_value<RawT>(text);
                   }
                 }
               },
               [](const void* obj) { PrettyPrinter::print_val(*static_cast<const RawT*>(obj)); }};
}

// Fills `fields` from ctx->args, then from ctx->json. Returns how many were set.
inline int apply(const Ctx* ctx, std::initializer_list<Field> fields) {
  if (!ctx) return 0;
  const Json doc(ctx->json);
  int filled = 0;

  for (const Field& f : fields) {
    if (!f.name || !f.obj || !f.set) continue;
    if (const Arg* a = ctx->arg(f.name)) {
      f.set(f.obj, a->value ? a->value : "");
      ++filled;
      continue;
    }
    const Json v = doc[f.name];
    if (!v.valid() || v.kind() == Json::Null) continue;
    if (v.kind() == Json::String) {
      const std::string s = v.str();
      f.set(f.obj, s.c_str());
    } else if (v.kind() == Json::Bool) {
      f.set(f.obj, v.boolean() ? "true" : "false");
    } else {
      const std::string s = v.text();  // number, array or object, verbatim
      f.set(f.obj, s.c_str());
    }
    ++filled;
  }

  // Arguments the struct does not declare are most likely typos.
  for (u32 i = 0; i < ctx->arg_count; ++i) {
    const char* key = ctx->args ? ctx->args[i].key : nullptr;
    if (!key) continue;
    bool known = false;
    for (const Field& f : fields)
      if (f.name && std::strcmp(f.name, key) == 0) {
        known = true;
        break;
      }
    if (!known)
      std::fprintf(stderr, "script: no config field '%s', argument ignored\n", key);
  }
  return filled;
}

inline void print_fields(const char* struct_name, std::initializer_list<Field> fields) {
  std::printf("%s { ", struct_name);
  bool first = true;
  for (const Field& f : fields) {
    if (!first) std::printf(", ");
    first = false;
    std::printf("%s = ", f.name);
    if (f.print && f.obj) f.print(f.obj); else std::printf("null");
  }
  std::printf(" }");
}
inline void ip4(u8 out[4], u8 a, u8 b, u8 c, u8 d) {
  out[0] = a;
  out[1] = b;
  out[2] = c;
  out[3] = d;
}

}  // namespace pk

// Attributes for reflection and CLI argument binding:
//   struct PK_DESC("Server config") Config {
//     PK_BIND("port") PK_DESC("Port number") int port = 8080;
//   };
#define PK_BIND(name) __attribute__((annotate("pk::bind:" name)))
#define PK_DESC(text) __attribute__((annotate("pk::desc:" text)))

// Short form of pk::field("name", name) for a field that is in scope.
#define PKF(name) ::pk::field(#name, name)

#define PK_STRUCT(type, ...) \
  void pk_reflect_print() const { \
    auto* self = const_cast<type*>(this); \
    (void)self; \
    ::pk::print_fields(#type, { __VA_ARGS__ }); \
  } \
  void bind(const ::pk::Ctx* ctx) { \
    auto* self = this; \
    (void)self; \
    ::pk::apply(ctx, { __VA_ARGS__ }); \
  }
