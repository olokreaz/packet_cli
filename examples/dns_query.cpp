// Real DNS A-record query built byte by byte; process_packet() prints the
// answers it gets back (the reply is parsed, nothing is sent back).
//
//   packet_cli -h 1.1.1.1 -port 53 --udp -- examples/dns_query.cpp --reply
//   packet_cli -h 1.1.1.1 -port 53 --udp -- examples/dns_query.cpp qname="example.com" --reply
#include <cstdio>
#include <cstring>

#include "packet/script_api.hpp"

namespace {

// "example.com" -> \7example\3com\0
bool write_qname(pk::Buffer& out, const char* host) {
  const char* p = host;
  while (*p) {
    const char* dot = p;
    while (*dot && *dot != '.') ++dot;
    const pk::usize n = pk::usize(dot - p);
    if (n == 0 || n > 63) return false;
    out.push_8b(pk::u8(n)).push(p, n);
    if (!*dot) break;
    p = dot + 1;
  }
  out.push_8b(0);
  return true;
}

bool read_name(const pk::u8* buf, pk::usize len, pk::usize& pos, char* name, pk::usize cap) {
  pk::usize used = 0;
  pk::usize p = pos;
  bool jumped = false;
  int jumps = 0;
  name[0] = 0;
  for (;;) {
    if (p >= len) return false;
    const pk::u8 label = buf[p];
    if (label == 0) {
      ++p;
      break;
    }
    if ((label & 0xC0) == 0xC0) {
      if (p + 1 >= len || ++jumps > 8) return false;
      const pk::usize target = (pk::usize(label & 0x3F) << 8) | buf[p + 1];
      if (!jumped) pos = p + 2;
      jumped = true;
      p = target;
      continue;
    }
    if (label > 63 || p + 1 + label > len) return false;
    if (used && used + 1 < cap) name[used++] = '.';
    for (pk::usize i = 0; i < label && used + 1 < cap; ++i) name[used++] = char(buf[p + 1 + i]);
    p += 1 + label;
  }
  if (!jumped) pos = p;
  name[used] = 0;
  return true;
}

}  // namespace

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  const char* qname = ctx->arg_str("qname", ctx->name && *ctx->name ? ctx->name : "example.com");
  out.push_16b(0x2f1d)  // transaction id
      .push_16b(0x0100)  // standard query, recursion desired
      .push_16b(1)       // qdcount
      .push_16b(0)       // ancount
      .push_16b(0)       // nscount
      .push_16b(0);      // arcount
  if (!write_qname(out, qname)) return;
  out.push_16b(1).push_16b(1);  // QTYPE=A, QCLASS=IN
}

extern "C" void process_packet(const pk::u8* buf, pk::usize len, pk::Buffer& /*out*/,
                               const pk::Ctx* /*ctx*/) {
  if (len < 12) return;
  pk::Reader r(buf, len);
  const pk::u16 id = r.be16();
  const pk::u16 flags = r.be16();
  const pk::u16 qd = r.be16();
  const pk::u16 an = r.be16();
  r.be16();
  r.be16();

  std::printf("  dns id=0x%04x rcode=%u answers=%u\n", id, flags & 0x0f, an);

  char name[128];
  pk::usize pos = 12;
  for (pk::u16 i = 0; i < qd; ++i) {
    if (!read_name(buf, len, pos, name, sizeof name) || pos + 4 > len) return;
    pos += 4;
  }

  for (pk::u16 i = 0; i < an && pos + 10 <= len; ++i) {
    if (!read_name(buf, len, pos, name, sizeof name) || pos + 10 > len) return;
    pk::Reader hdr(buf + pos, len - pos);
    const pk::u16 type = hdr.be16();
    hdr.be16();  // class
    const pk::u32 ttl = hdr.be32();
    const pk::u16 rdlen = hdr.be16();
    pos += 10;
    if (pos + rdlen > len) return;
    if (type == 1 && rdlen == 4) {
      std::printf("    %s -> %u.%u.%u.%u ttl=%u\n", name, buf[pos], buf[pos + 1], buf[pos + 2],
                  buf[pos + 3], ttl);
    } else if (type == 28 && rdlen == 16) {
      std::printf("    %s -> AAAA (%u bytes) ttl=%u\n", name, rdlen, ttl);
    } else {
      std::printf("    %s -> type=%u rdlen=%u ttl=%u\n", name, type, rdlen, ttl);
    }
    pos += rdlen;
  }
}
