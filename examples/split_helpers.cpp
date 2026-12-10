// The second translation unit: a plain function the payload() TU calls. There is
// no header-only workaround needed — both units are compiled and resolved inside
// the same JIT, so this is normal C++ linking without the link step.
#include <cstdio>

#include "split_helpers.hpp"

namespace demo {

void write_body(pk::Buffer& out, const pk::Ctx* ctx) {
  out.push_16b(0x5350)  // "SP" split
      .push_8b(1)       // version
      .push_8b(static_cast<pk::u8>(ctx->seq))
      .push(ctx->arg_str("name", "split"))
      .push_8b(0);
}

}  // namespace demo
