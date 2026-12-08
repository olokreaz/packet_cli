#include "packet/format.hpp"

#include <cstdio>
#include <cstring>
#include <string>

#include "packet/script_api.hpp"

namespace pk {
namespace {

const char* proto_label(std::uint8_t p) {
  switch (p) {
    case 1: return "ICMP";
    case 6: return "TCP";
    case 17: return "UDP";
    case 58: return "ICMPv6";
    default: return "?";
  }
}

const char* tcp_flags(std::uint8_t f, char* out) {
  int i = 0;
  if (f & 0x01) out[i++] = 'F';
  if (f & 0x02) out[i++] = 'S';
  if (f & 0x04) out[i++] = 'R';
  if (f & 0x08) out[i++] = 'P';
  if (f & 0x10) out[i++] = 'A';
  if (f & 0x20) out[i++] = 'U';
  if (f & 0x40) out[i++] = 'E';
  if (f & 0x80) out[i++] = 'C';
  if (i == 0) out[i++] = '-';
  out[i] = '\0';
  return out;
}

std::string join4(const std::uint8_t* p) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
  return buf;
}

std::string join6(const std::uint8_t* p) {
  std::string s;
  for (int i = 0; i < 16; i += 2) {
    char buf[8];
    std::snprintf(buf, sizeof buf, "%s%x", i ? ":" : "", (unsigned)((p[i] << 8) | p[i + 1]));
    s += buf;
  }
  return s;
}

// Transport layer, already offset past the network header.
void dissect_transport(Reader& r, std::uint8_t proto, const char* indent,
                       const std::uint8_t* net_src, const std::uint8_t* net_dst, int net_ver,
                       std::string& out) {
  char line[512];
  if (proto == 6 && r.have(20)) {
    const std::uint16_t sport = r.be16();
    const std::uint16_t dport = r.be16();
    const std::uint32_t seq = r.be32();
    const std::uint32_t ack = r.be32();
    const std::uint8_t data_off = std::uint8_t(r.u8v() >> 4);
    std::uint8_t flags = r.u8v();
    const std::uint16_t win = r.be16();
    r.skip(2);
    r.skip(2);
    const std::size_t l4_len = 20 + r.remaining();
    const std::size_t hdr_len = std::size_t(data_off) * 4;
    if (hdr_len > 20 && hdr_len - 20 <= r.remaining()) r.skip(hdr_len - 20);

    char fbuf[12];
    std::snprintf(line, sizeof line,
                  "%sTCP  %u -> %u  flags=%s seq=%u ack=%u win=%u len=%zu", indent, sport, dport,
                  tcp_flags(flags, fbuf), seq, ack, win, l4_len);
    out += line;
    (void)net_src; (void)net_dst; (void)net_ver;

    const std::size_t payload_len = r.remaining();
    if (payload_len > 0) {
      std::snprintf(line, sizeof line, "\n%spayload %zuB: %s", indent, payload_len,
                    preview(r.cursor(), payload_len, 48).c_str());
      out += line;
    }
  } else if (proto == 17 && r.have(8)) {
    const std::uint16_t sport = r.be16();
    const std::uint16_t dport = r.be16();
    const std::uint16_t len = r.be16();
    const std::uint16_t csum = r.be16();
    std::snprintf(line, sizeof line, "%sUDP  %u -> %u  len=%u csum=0x%04x", indent, sport, dport,
                  len, csum);
    out += line;
    if (r.remaining() > 0) {
      std::snprintf(line, sizeof line, "\n%spayload %zuB: %s", indent, r.remaining(),
                    preview(r.cursor(), r.remaining(), 48).c_str());
      out += line;
    }
  } else {
    std::snprintf(line, sizeof line, "%s%s  %zuB", indent, proto_label(proto), r.remaining());
    out += line;
    if (r.remaining() > 0) {
      std::snprintf(line, sizeof line, "\n%spayload: %s", indent,
                    preview(r.cursor(), r.remaining(), 48).c_str());
      out += line;
    }
  }
}

}  // namespace

std::string hexdump(const std::uint8_t* data, std::size_t len, std::size_t width) {
  std::string out;
  out.reserve(len * 4 + 32);
  char buf[32];
  for (std::size_t off = 0; off < len; off += width) {
    std::snprintf(buf, sizeof buf, "%08zx  ", off);
    out += buf;
    std::size_t i = 0;
    for (; i < width; ++i) {
      if (off + i < len) {
        std::snprintf(buf, sizeof buf, "%02x ", data[off + i]);
        out += buf;
      } else {
        out += "   ";
      }
      if (i == width / 2 - 1) out += ' ';
    }
    out += " |";
    for (i = 0; i < width && off + i < len; ++i) {
      unsigned char c = data[off + i];
      out += (c >= 0x20 && c < 0x7f) ? char(c) : '.';
    }
    out += "|\n";
  }
  return out;
}

std::string preview(const std::uint8_t* data, std::size_t len, std::size_t max) {
  std::string out;
  const std::size_t n = len < max ? len : max;
  for (std::size_t i = 0; i < n; ++i) {
    unsigned char c = data[i];
    if (c == '\\') out += "\\\\";
    else if (c == '\r') out += "\\r";
    else if (c == '\n') out += "\\n";
    else if (c == '\t') out += "\\t";
    else if (c >= 0x20 && c < 0x7f) out += char(c);
    else {
      char buf[8];
      std::snprintf(buf, sizeof buf, "\\x%02x", c);
      out += buf;
    }
  }
  if (len > n) out += "...";
  return out;
}

std::string dissect(const std::uint8_t* data, std::size_t len, bool trusted_ip) {
  if (!data || len == 0) return "";
  std::string out;
  char line[512];

  Reader r(data, len);
  // Ethernet?
  if (len >= 14) {
    const std::uint16_t ethertype = std::uint16_t((data[12] << 8) | data[13]);
    if (ethertype == 0x0800 || ethertype == 0x86dd) {
      std::snprintf(line, sizeof line, "eth  %02x:%02x:%02x:%02x:%02x:%02x -> "
                                       "%02x:%02x:%02x:%02x:%02x:%02x  ethertype=0x%04x",
                    data[6], data[7], data[8], data[9], data[10], data[11], data[0], data[1],
                    data[2], data[3], data[4], data[5], ethertype);
      out += line;
      out += '\n';
      r.skip(14);
      trusted_ip = true;  // a real ethertype: this is a capture, offload included
    }
  }

  if (r.remaining() >= 20 && (r.cursor()[0] >> 4) == 4) {
    const std::uint8_t ihl = std::uint8_t((r.cursor()[0] & 0x0f) * 4);
    if (ihl < 20 || !r.have(ihl)) return out;
    if (!trusted_ip) {
      // text that happens to start with '4' / 'H' must not become a header
      const std::uint8_t* ip = r.cursor();
      const std::uint16_t tot = std::uint16_t((ip[2] << 8) | ip[3]);
      const bool sane_len = tot >= ihl && tot <= r.remaining();
      if (!sane_len || ipv4_checksum(ip, ihl) != 0) return out;
    }
    const std::uint8_t* ip = r.cursor();
    const std::uint16_t tot = std::uint16_t((ip[2] << 8) | ip[3]);
    const std::uint8_t proto = ip[9];
    const std::uint8_t ttl = ip[8];
    const std::uint16_t csum = std::uint16_t((ip[10] << 8) | ip[11]);
    const bool csum_ok = ipv4_checksum(ip, ihl) == 0;
    std::snprintf(line, sizeof line,
                  "IPv4 %s -> %s  proto=%s(%u) ttl=%u len=%u csum=0x%04x %s", join4(ip + 12).c_str(),
                  join4(ip + 16).c_str(), proto_label(proto), proto, ttl, tot, csum,
                  csum_ok ? "ok" : "BAD");
    out += line;
    out += '\n';

    const std::uint8_t* src = ip + 12;
    const std::uint8_t* dst = ip + 16;
    (void)src; (void)dst;
    r.skip(ihl);
    Reader tr(r.cursor(), r.remaining());
    dissect_transport(tr, proto, "", src, dst, 4, out);

    return out;
  }

  if (r.remaining() >= 40 && (r.cursor()[0] >> 4) == 6) {
    const std::uint8_t* ip = r.cursor();
    std::uint8_t next = ip[6];
    if (!trusted_ip) {
      // 'f', 'g', '&' ... all have version nibble 6: demand exact lengths and a
      // known next-header before calling it IPv6
      const std::uint16_t plen = std::uint16_t((ip[4] << 8) | ip[5]);
      const bool known_next = next == 0 || next == 6 || next == 17 || next == 43 ||
                              next == 44 || next == 58 || next == 60;
      if (plen != r.remaining() - 40 || !known_next) return out;
    }
    std::snprintf(line, sizeof line, "IPv6 %s -> %s  next=%s(%u) hop=%u plen=%u",
                  join6(ip + 8).c_str(), join6(ip + 24).c_str(), proto_label(next), next, ip[7],
                  (unsigned)((ip[4] << 8) | ip[5]));
    out += line;
    out += '\n';
    r.skip(40);
    Reader tr(r.cursor(), r.remaining());
    dissect_transport(tr, next, "", ip + 8, ip + 24, 6, out);
    return out;
  }

  if (!out.empty()) return out;
  return "";
}

}  // namespace pk
