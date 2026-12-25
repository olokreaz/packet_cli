#include "packet/script_api.hpp"

struct PlainB {
  int x = 100;
  std::string s = "plain nested";
};

struct PlainA {
  int code = 1;
  PlainB b;
  std::vector<int> nums = {10, 20};
};

struct AnnotatedConfig {
  PK_BIND("port") PK_DESC("Target port") int port = 8080;
  PK_BIND("host") PK_DESC("Target host") std::string host = "localhost";
};

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  (void)ctx;
  PlainA a;
  pk::print(a);
  pk::print(&a);

  AnnotatedConfig cfg;
  pk::print(cfg);
  out.push("OK");
}
