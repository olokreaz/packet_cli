#pragma once

#include <memory>
#include <string>
#include <vector>

#include "packet/script_api.hpp"

namespace pk {

enum class EngineKind { Jit, Native };

struct BuildOptions {
  EngineKind engine = EngineKind::Jit;
  std::string opt = "-O2";
  std::vector<std::string> cc_args;       // extra clang arguments
  std::vector<std::string> include_dirs;  // extra -I
  bool verbose = false;
  std::string clangxx = PK_DEFAULT_CLANGXX;
};

using PayloadFn = void (*)(Buffer&, const Ctx*);
using ProcessFn = void (*)(const u8*, usize, Buffer&, const Ctx*);

// A compiled packet script. Owns whatever keeps the code alive (JIT instance or
// dlopen handle).
class Script {
public:
  Script() = default;
  ~Script();
  Script(const Script&) = delete;
  Script& operator=(const Script&) = delete;

  static std::unique_ptr<Script> load(const std::string& path, const BuildOptions& opts,
                                      std::string& err);

  PayloadFn payload() const { return payload_; }
  ProcessFn process() const { return process_; }
  bool has_process() const { return process_ != nullptr; }
  const std::string& describe() const { return describe_; }

  struct Impl;

private:
  std::unique_ptr<Impl> impl_;
  PayloadFn payload_ = nullptr;
  ProcessFn process_ = nullptr;
  std::string describe_;
};

// `packet_cli ir`: script -> textual LLVM IR (always through the JIT path).
bool emit_ir(const std::string& path, const BuildOptions& opts, std::string& out,
             std::string& err);

// `packet_cli build`: script -> shared object via clang++ (native compilation).
bool build_shared(const std::string& path, const BuildOptions& opts, const std::string& out,
                  std::string& err);

}  // namespace pk
