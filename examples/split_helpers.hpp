#pragma once

// Shared by the two .cpp files of the split example: the script is built from
// several translation units, all added to the same JIT (or linked into one .so).
//
//   packet_cli run -- examples/split_main.cpp --with examples/split_helpers.cpp

#include "packet/script_api.hpp"

namespace demo {

// Builds the body: a 16-bit magic, the peer name from --name, and a sequence.
void write_body(pk::Buffer& out, const pk::Ctx* ctx);

}  // namespace demo
