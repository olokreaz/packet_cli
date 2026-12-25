#include "packet/script_api.hpp"

struct B {
  int x = 10;
  std::string s = "nested struct";
  PK_STRUCT(B, PKF(x), PKF(s));
};

struct A {
  int a = 42;
  B b;
  std::vector<int> numbers = {1, 2, 3};
  bool active = true;
  PK_STRUCT(A, PKF(a), PKF(b), PKF(numbers), PKF(active));
};

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  (void)ctx;
  A obj;
  pk::print(obj);
  pk::print(&obj);
  out.push("OK");
}
