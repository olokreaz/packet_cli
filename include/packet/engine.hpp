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
  std::string std_version = "c++20";      // --std; default is c++20 (c++17|c++20|c++23)
  std::vector<std::string> cc_args;       // extra clang arguments
  std::vector<std::string> include_dirs;  // extra -I
  bool verbose = false;
  bool cache = true;          // reuse a compiled script whose inputs did not change
  std::string cache_dir;      // empty = $PK_CACHE_DIR, $XDG_CACHE_HOME/packet_cli, ~/.cache/packet_cli
  std::string clangxx = PK_DEFAULT_CLANGXX;
};

using PayloadFn = void (*)(Buffer&, const Ctx*);
using ProcessFn = void (*)(const u8*, usize, Buffer&, const Ctx*);

// A compiled packet script. Several source files may be given: each becomes its
// own translation unit in the same JIT (so they can call each other), and any of
// them may provide payload() / process_packet().
class Script {
public:
  Script() = default;
  ~Script();
  Script(const Script&) = delete;
  Script& operator=(const Script&) = delete;

  static std::unique_ptr<Script> load(const std::vector<std::string>& sources, const BuildOptions& opts,
                                      std::string& err);
  static std::unique_ptr<Script> load(const std::string& source, const BuildOptions& opts,
                                      std::string& err) {
    return load(std::vector<std::string>{source}, opts, err);
  }

  PayloadFn payload() const { return payload_; }
  ProcessFn process() const { return process_; }
  bool has_process() const { return process_ != nullptr; }
  const std::string& describe() const { return describe_; }

  // Files the compiled units actually depend on (script + every header clang
  // opened). Used by --watch-script to know when a reload is due.
  const std::vector<std::string>& dependencies() const { return deps_; }
  const std::vector<std::string>& sources() const { return sources_; }

  struct Impl;

private:
  std::unique_ptr<Impl> impl_;
  PayloadFn payload_ = nullptr;
  ProcessFn process_ = nullptr;
  std::string describe_;
  std::vector<std::string> deps_;
  std::vector<std::string> sources_;
};

struct OptionInfo {
  std::string name;
  std::string type;
  std::string bind;
  std::string desc;
};

// Inspects AST annotations or exports script config options.
bool inspect_script_options(const std::vector<std::string>& sources, const BuildOptions& opts,
                           std::vector<OptionInfo>& options, std::string& err);
bool emit_ir(const std::vector<std::string>& sources, const BuildOptions& opts, std::string& out,
             std::string& err);
inline bool emit_ir(const std::string& source, const BuildOptions& opts, std::string& out,
                    std::string& err) {
  return emit_ir(std::vector<std::string>{source}, opts, out, err);
}

// `packet_cli build`: sources -> shared object via clang++ (native compilation).
bool build_shared(const std::vector<std::string>& sources, const BuildOptions& opts,
                  const std::string& out, std::string& err);
inline bool build_shared(const std::string& source, const BuildOptions& opts, const std::string& out,
                         std::string& err) {
  return build_shared(std::vector<std::string>{source}, opts, out, err);
}

// Path this process will use for compiled scripts / prebuilt modules.
std::string cache_root(const BuildOptions& opts);
// Removes everything under cache_root(). `err` is set when it cannot.
bool clear_cache(const BuildOptions& opts, std::string& err);

}  // namespace pk
