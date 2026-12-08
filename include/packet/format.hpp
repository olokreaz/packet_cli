#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pk {

// Classic hex+ASCII dump, one line per `width` bytes.
std::string hexdump(const std::uint8_t* data, std::size_t len, std::size_t width = 16);

// Built-in dissection of whatever was captured: Ethernet, raw IPv4/IPv6
// (TCP/UDP included) or plain payload. Returns one line per layer.
// `trusted_ip` skips the "does this really look like IP" checks and is meant for
// raw-socket captures, where the kernel hands over a real datagram. Without it
// the checksums/lengths must validate, so text payloads such as "HTTP/1.1 ..."
// ('H' = 0x48 looks like IPv4, 'f' = 0x66 like IPv6) are not misread as headers.
std::string dissect(const std::uint8_t* data, std::size_t len, bool trusted_ip = false);

// Printable preview of a payload ("..." trimmed, non-printables escaped).
std::string preview(const std::uint8_t* data, std::size_t len, std::size_t max = 60);

}  // namespace pk
