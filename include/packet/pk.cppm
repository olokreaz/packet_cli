// C++20 module interface for the script API:
//
//   import pk;                       // instead of #include "packet/script_api.hpp"
//
//     packet_cli --engine jit -- examples/module_echo.cpp
//
// Importing is much faster than including: the module is compiled once into a
// .pcm (packet_cli keeps it in its cache) and every script after that only
// deserialises it instead of re-parsing the header plus libstdc++.
//
// packet_cli builds this file automatically when a script contains `import pk;`
// — you only need to build it by hand if you want it precompiled elsewhere:
//
//   clang++ -std=c++20 -x c++-module -I include \
//           --precompile include/packet/pk.cppm -o pk.pcm
//   clang++ -std=c++20 -fprebuilt-module-path=. -I include script.cpp -o script.so
//
// Everything the header declares is exported; the PKF() macro stays a
// preprocessor thing and therefore does not cross the module boundary — inside
// a module-using script write pk::field("name", name) instead.
module;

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

export module pk;

export {
#define PK_API_IN_MODULE_PURVIEW 1
#include "script_api.hpp"
}
