#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pk {

// Classic hex+ASCII dump, one line per `width` bytes.
std::string hexdump(const std::uint8_t* data, std::size_t len, std::size_t width = 16);

// Built-in dissection of whatever was captured: Ethernet, raw IPv4/IPv6
// (TCP/UDP included) or plain payload. Returns one line per layer.
std::string dissect(const std::uint8_t* data, std::size_t len);

// Printable preview of a payload ("..." trimmed, non-printables escaped).
std::string preview(const std::uint8_t* data, std::size_t len, std::size_t max = 60);

}  // namespace pk
