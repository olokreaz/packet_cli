// Shared wire format for the example scripts:
//
//   offset 0   magic : u32   always 0x57524954 ("WRIT")
//   offset 4   code  : u32   protocol/app version or status
//   offset 8   cmd   : u32   command id
//   offset 12  crc   : u32   CRC-32 (IEEE) over the full frame with crc = 0
//   offset 16  body  : bytes
//
// Everything is big endian. Included by the scripts next to it — the CLI puts the
// script's own directory on the include path.
#pragma once

#include <cstring>

#include "packet/script_api.hpp"

namespace wire {

constexpr pk::u32 kMagic = 0x57524954u;  // 'W' 'R' 'I' 'T'
constexpr pk::usize kHeader = 16;

enum Cmd : pk::u32 {
  kPing = 0x10,
  kPong = 0x90,
  kMetric = 0x20,
  kAck = 0xA0,
};

struct Header {
  pk::u32 magic = 0;
  pk::u32 code = 0;
  pk::u32 cmd = 0;
  pk::u32 crc = 0;
};

// CRC-32/IEEE-802.3, zlib-compatible chaining: crc32(part2, n, crc32(part1, m)).
inline pk::u32 crc32(const void* data, pk::usize len, pk::u32 crc = 0) {
  const auto* p = static_cast<const pk::u8*>(data);
  crc = ~crc;
  for (pk::usize i = 0; i < len; ++i) {
    crc ^= p[i];
    for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
  }
  return ~crc;
}

inline void put_header(pk::Writer& w, const Header& h) {
  w.be32(h.magic).be32(h.code).be32(h.cmd).be32(h.crc);
}

// Writes header + body into `w` and fills in the crc.
inline void put_frame(pk::Writer& w, pk::u32 magic, pk::u32 code, pk::u32 cmd, const void* body,
                      pk::usize body_len) {
  const pk::usize base = w.size();
  put_header(w, Header{magic, code, cmd, 0});
  if (body_len) w.raw(body, body_len);
  if (!w.ok()) return;
  w.patch_be32(base + 12, crc32(w.data() + base, w.size() - base));
}

inline bool parse(const pk::u8* data, pk::usize len, Header& h) {
  if (!data || len < kHeader) return false;
  pk::Reader r(data, len);
  h.magic = r.be32();
  h.code = r.be32();
  h.cmd = r.be32();
  h.crc = r.be32();
  return r.ok();
}

// Header + crc check. On success `h` holds the header, body = data + kHeader.
inline bool verify(const pk::u8* data, pk::usize len, Header& h) {
  if (!parse(data, len, h) || h.magic != kMagic) return false;
  pk::u8 copy[kHeader];
  std::memcpy(copy, data, kHeader);
  std::memset(copy + 12, 0, 4);
  pk::u32 c = crc32(copy, kHeader);
  if (len > kHeader) c = crc32(data + kHeader, len - kHeader, c);
  return c == h.crc;
}

inline const char* cmd_name(pk::u32 cmd) {
  switch (cmd) {
    case kPing: return "ping";
    case kPong: return "pong";
    case kMetric: return "metric";
    case kAck: return "ack";
    default: return "?";
  }
}

}  // namespace wire
