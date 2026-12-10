// One translation unit of a script that lives in two files. payload() is here;
// the frame building lives in split_helpers.cpp, a separate TU of the same JIT.
#include "split_helpers.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) { demo::write_body(out, ctx); }
