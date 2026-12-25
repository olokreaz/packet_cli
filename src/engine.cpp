#include "packet/engine.hpp"

#include <dlfcn.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Attr.h"
#include "clang/AST/Decl.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/Diagnostic.h"
#include "clang/Basic/DiagnosticOptions.h"
#include "clang/CodeGen/CodeGenAction.h"
#include "clang/Driver/Compilation.h"
#include "clang/Driver/Driver.h"
#include "clang/Driver/Job.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/CompilerInvocation.h"
#include "clang/Frontend/DependencyOutputOptions.h"
#include "clang/Frontend/TextDiagnosticPrinter.h"

#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/ExecutionEngine/Orc/LLJIT.h"
#include "llvm/ExecutionEngine/Orc/ThreadSafeModule.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/VirtualFileSystem.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/xxhash.h"
#include "llvm/TargetParser/Host.h"

extern char** environ;

namespace pk {
namespace {

constexpr const char* kScriptHeaderDir = PK_SCRIPT_INCLUDE_DIR;

// Bump when the on-disk cache layout or the key composition changes.
constexpr const char* kCacheFormat = "3";

constexpr const char* kWarningFlags[] = {"-Wall", "-Wextra", "-Wno-unused-parameter",
                                         "-Wno-unused-function"};

// ------------------------------------------------------------------- hashes ---

std::string hex128(const llvm::XXH128_hash_t h) {
  char buf[40];
  std::snprintf(buf, sizeof buf, "%016llx%016llx", static_cast<unsigned long long>(h.high64),
                static_cast<unsigned long long>(h.low64));
  return buf;
}

std::string hashBytes(const void* data, std::size_t len) {
  return hex128(llvm::xxh3_128bits(static_cast<const std::uint8_t*>(data), len));
}

std::string hashText(const std::string& text) { return hashBytes(text.data(), text.size()); }

bool hashFile(const std::string& path, std::string& out) {
  auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false, /*RequiresNullTerminator=*/false);
  if (!buf) return false;
  out = hashBytes((*buf)->getBufferStart(), (*buf)->getBufferSize());
  return true;
}

bool readFile(const std::string& path, std::string& out) {
  auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false, /*RequiresNullTerminator=*/false);
  if (!buf) return false;
  out.assign((*buf)->getBufferStart(), (*buf)->getBufferEnd());
  return true;
}

bool writeFileAtomic(const std::string& path, const void* data, std::size_t len) {
  const std::string tmp = path + ".tmp." + std::to_string(static_cast<long>(::getpid()));
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(static_cast<const char*>(data), static_cast<std::streamsize>(len));
    if (!out) {
      out.close();
      ::unlink(tmp.c_str());
      return false;
    }
  }
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return false;
  }
  return true;
}

// -------------------------------------------------------------- fingerprints ---

// Anything that changes what a compiled script means without touching its text:
// the compiler that parsed it and the target it was emitted for.
std::string clangFingerprint(const std::string& clangxx) {
  struct stat st{};
  std::string s = clangxx;
  if (::stat(clangxx.c_str(), &st) == 0) {
    s += ":";
    s += std::to_string(static_cast<long long>(st.st_size));
    s += ":";
    s += std::to_string(static_cast<long long>(st.st_mtime));
  }
  return s;
}

std::string commonFingerprint(const BuildOptions& o) {
  std::string s;
  s += "pkcache=";
  s += kCacheFormat;
  s += "\nllvm=" LLVM_VERSION_STRING "\nclang=";
  s += clangFingerprint(o.clangxx);
  s += "\ntriple=";
  s += llvm::sys::getDefaultTargetTriple();
  s += "\nstd=" + o.std_version;
  s += "\nopt=" + o.opt;
  for (const auto& a : o.cc_args) s += "\ncc=" + a;
  for (const auto& d : o.include_dirs) s += "\nI=" + d;
  s += "\n";
  return s;
}

// ------------------------------------------------------------ script modules --

// A script asks for the C++20 module (`import pk;`) by writing exactly that.
// Comment lines are skipped, so a documented example does not switch modes.
bool usesPkModule(const std::string& path) {
  std::string text;
  if (!readFile(path, text)) return false;
  std::size_t pos = 0;
  while (pos <= text.size()) {
    const std::size_t eol = text.find('\n', pos);
    const std::string line =
        text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
    const std::size_t i = line.find_first_not_of(" \t");
    if (i != std::string::npos && line.compare(i, 2, "//") != 0) {
      const std::string rest = line.substr(i);
      if (rest.rfind("import ", 0) == 0) {
        if (rest.find("pk;") != std::string::npos || rest.find("pk.") != std::string::npos)
          return true;
      }
    }
    if (eol == std::string::npos) break;
    pos = eol + 1;
  }
  return false;
}

std::string moduleInterfacePath() { return std::string(kScriptHeaderDir) + "/packet/pk.cppm"; }

// Identity of the prebuilt module: the API sources plus the toolchain. Content
// hashed, so a cached .pcm can never go stale — there is nothing to invalidate
// by timestamp.
std::string pcmId(const BuildOptions& o) {
  std::string api, unit, s = commonFingerprint(o);
  if (!hashFile(std::string(kScriptHeaderDir) + "/packet/script_api.hpp", api)) return "";
  if (!hashFile(moduleInterfacePath(), unit)) return "";
  s += "api=" + api + "\nunit=" + unit + "\n";
  return hashText(s);
}

bool runClang(const std::vector<std::string>& args, std::string& err);

// Build (once per API/toolchain combination) the precompiled module interface
// and the object file that carries its inline function bodies. A .pcm alone has
// AST only: importers emit calls to module-mangled symbols and expect the module
// object to define them, so both halves go together.
bool ensurePcm(const BuildOptions& o, std::string& dir, std::string& object, std::string& err) {
  const std::string id = pcmId(o);
  if (id.empty()) {
    err = "cannot read the bundled script API in " + std::string(kScriptHeaderDir);
    return false;
  }
  dir = cache_root(o) + "/pcm/" + id;
  const std::string file = dir + "/pk.pcm";
  object = dir + "/pk.o";
  std::error_code ec;
  if (llvm::sys::fs::exists(file) && llvm::sys::fs::exists(object)) return true;
  std::filesystem::create_directories(dir, ec);
  if (ec) {
    err = "cannot create " + dir + ": " + ec.message();
    return false;
  }

  // The temporary names keep their real extension: clang decides how to read a
  // precompiled module by the file name.
  const std::string stamp = std::to_string(static_cast<long>(::getpid()));
  const std::string tmp_pcm = dir + "/pk.tmp." + stamp + ".pcm";
  const std::string tmp_obj = dir + "/pk.tmp." + stamp + ".o";
  std::string cerr;
  {
    std::vector<std::string> args = {o.clangxx, "-std=c++20", "-x", "c++-module", "--precompile",
                                     "-I", kScriptHeaderDir, moduleInterfacePath(), "-o", tmp_pcm};
    if (!runClang(args, cerr)) {
      ::unlink(tmp_pcm.c_str());
      err = "cannot build the pk module: " + cerr;
      return false;
    }
  }

  {
    std::vector<std::string> args = {o.clangxx, "-std=c++20", "-O2", "-c", tmp_pcm, "-o", tmp_obj};
    if (!runClang(args, cerr)) {
      ::unlink(tmp_pcm.c_str());
      ::unlink(tmp_obj.c_str());
      err = "cannot compile the pk module body: " + cerr;
      return false;
    }
  }
  if (::rename(tmp_pcm.c_str(), file.c_str()) != 0) {
    ::unlink(tmp_pcm.c_str());
    ::unlink(tmp_obj.c_str());
    err = "cannot store " + file;
    return false;
  }
  if (::rename(tmp_obj.c_str(), object.c_str()) != 0) {
    ::unlink(tmp_obj.c_str());
    err = "cannot store " + object;
    return false;
  }
  return true;
}

// ------------------------------------------------------------ clang frontend --

struct IrModule {
  std::unique_ptr<llvm::LLVMContext> ctx;
  std::unique_ptr<llvm::Module> mod;
  explicit operator bool() const { return mod != nullptr; }
};

std::vector<std::string> includeFlags(const std::string& script, const BuildOptions& opts) {
  std::vector<std::string> dirs;
  // The bundled script API first, then the script's own directory (so a script
  // can #include a sibling helper), then anything the user passed with -I.
  dirs.push_back(kScriptHeaderDir);
  std::error_code ec;
  auto parent = std::filesystem::weakly_canonical(std::filesystem::path(script), ec).parent_path();
  if (!ec && !parent.empty()) dirs.push_back(parent.string());
  for (auto& d : opts.include_dirs) dirs.push_back(d);

  std::vector<std::string> flags;
  for (auto& d : dirs) {
    flags.push_back("-I");
    flags.push_back(d);
  }
  return flags;
}

// Runs the clang driver only to translate a clang++ command line into a cc1
// command line (that is where the target, sysroot and system include paths come
// from), then feeds those exact arguments to an in-process CompilerInstance and
// keeps the resulting LLVM module.
IrModule compileToIr(const std::string& script, const BuildOptions& opts, const std::string& pcm_dir,
                     const std::string& depfile) {
  IrModule out;

  // Diagnostics for the driver stage. The CompilerInstance below gets its own
  // engine from its invocation; sharing one options object across both is not
  // safe.
  clang::DiagnosticOptions drvOpts;
  llvm::IntrusiveRefCntPtr<clang::DiagnosticIDs> drvIds(new clang::DiagnosticIDs());
  auto* drvPrinter = new clang::TextDiagnosticPrinter(llvm::errs(), drvOpts);
  clang::DiagnosticsEngine drvDiags(drvIds, drvOpts, drvPrinter, /*ShouldOwnClient=*/true);

  clang::driver::Driver drv(opts.clangxx, llvm::sys::getDefaultTargetTriple(), drvDiags);
  drv.setTitle("packet_cli");

  std::vector<std::string> args = {opts.clangxx, "-x", "c++", "-std=" + opts.std_version, opts.opt};
  for (const char* w : kWarningFlags) args.push_back(w);
  args.push_back("-emit-llvm");
  args.push_back("-c");
  if (!pcm_dir.empty()) args.push_back("-fprebuilt-module-path=" + pcm_dir);
  for (auto& f : includeFlags(script, opts)) args.push_back(f);
  for (auto& a : opts.cc_args) args.push_back(a);
  args.push_back(script);
  args.push_back("-o");
  args.push_back("/dev/null");

  std::vector<const char*> argv;
  argv.reserve(args.size());
  for (auto& a : args) argv.push_back(a.c_str());

  std::unique_ptr<clang::driver::Compilation> comp(drv.BuildCompilation(argv));
  if (!comp) return out;

  const clang::driver::Command* cc1 = nullptr;
  for (auto& job : comp->getJobs()) {
    cc1 = &job;
    break;
  }
  if (!cc1) return out;

  auto ci = std::make_shared<clang::CompilerInstance>();
  ci->createDiagnostics();
  if (!clang::CompilerInvocation::CreateFromArgs(ci->getInvocation(), cc1->getArguments(),
                                                 ci->getDiagnostics()))
    return out;

  // Ask the frontend for a make-style dependency file: it lists every file that
  // was really opened, which is exactly what the cache has to watch.
  if (!depfile.empty()) {
    auto& dep = ci->getInvocation().getDependencyOutputOpts();
    dep.OutputFile = depfile;
    dep.Targets.push_back(script);
    dep.IncludeSystemHeaders = true;
  }

  // The action must not own the context: we keep it alive next to the module
  // for the JIT, and takeModule() would hand back a dangling module otherwise.
  out.ctx = std::make_unique<llvm::LLVMContext>();
  auto action = std::make_unique<clang::EmitLLVMOnlyAction>(out.ctx.get());
  if (!ci->ExecuteAction(*action) || ci->getDiagnostics().hasErrorOccurred()) {
    out.ctx.reset();
    return out;
  }
  out.mod = action->takeModule();
  if (!out.mod) out.ctx.reset();
  return out;
}

std::vector<std::string> collectCtorNames(const llvm::Module& m) {
  std::vector<std::string> names;
  const llvm::GlobalVariable* ctors = m.getGlobalVariable("llvm.global_ctors");
  if (!ctors || !ctors->hasInitializer()) return names;
  const auto* arr = llvm::dyn_cast<llvm::ConstantArray>(ctors->getInitializer());
  if (!arr) return names;
  for (const llvm::Use& use : arr->operands()) {
    const auto* entry = llvm::dyn_cast<llvm::ConstantStruct>(use.get());
    if (!entry || entry->getNumOperands() < 2) continue;
    const llvm::Value* fn = entry->getOperand(1)->stripPointerCasts();
    if (const auto* f = llvm::dyn_cast<llvm::Function>(fn)) names.push_back(f->getName().str());
  }
  return names;
}

// ------------------------------------------------------------------- LLJIT ---

void ensureNativeTarget() {
  static std::once_flag once;
  std::call_once(once, [] {
    llvm::InitializeNativeTarget();
    llvm::InitializeNativeTargetAsmPrinter();
  });
}

// ------------------------------------------------------- external clang++ ----

bool runClang(const std::vector<std::string>& args, std::string& err) {
  std::vector<char*> argv;
  argv.reserve(args.size() + 1);
  for (auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
  argv.push_back(nullptr);

  pid_t pid = 0;
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  if (rc != 0) {
    err = std::string("cannot run ") + args[0] + ": " + std::strerror(rc);
    return false;
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      err = "waitpid failed";
      return false;
    }
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    err = "clang++ failed (exit " + std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) +
          ")";
    return false;
  }
  return true;
}

std::string makeTempPath(const char* suffix) {
  std::error_code ec;
  auto dir = std::filesystem::temp_directory_path(ec);
  if (ec) dir = ".";
  std::string tmpl = (dir / (std::string("packet_cli_XXXXXX") + suffix)).string();
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  int fd = mkstemps(buf.data(), static_cast<int>(std::strlen(suffix)));
  if (fd >= 0) ::close(fd);
  return std::string(buf.data());
}

// -------------------------------------------------------------------- cache ---

// Make-style depfile ("target: a b \\\n c") -> the file list. Escaped spaces and
// backslashes are unescaped; duplicated entries are dropped.
std::vector<std::string> parseDepfile(const std::string& text) {
  std::string joined;
  joined.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '\\' && i + 1 < text.size() && text[i + 1] == '\n') {
      joined += ' ';
      ++i;
      continue;
    }
    joined += text[i];
  }
  const std::size_t colon = joined.find(": ");
  if (colon == std::string::npos) return {};

  std::vector<std::string> deps;
  std::string cur;
  for (std::size_t i = colon + 2; i <= joined.size(); ++i) {
    const char c = i < joined.size() ? joined[i] : ' ';
    if (c == '\\' && i + 1 < joined.size()) {
      cur += joined[i + 1];
      ++i;
      continue;
    }
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
      if (!cur.empty()) {
        bool seen = false;
        for (const auto& d : deps)
          if (d == cur) {
            seen = true;
            break;
          }
        if (!seen) deps.push_back(cur);
        cur.clear();
      }
      continue;
    }
    cur += c;
  }
  return deps;
}

struct CacheEntry {
  std::string dir;
  std::string bc;
  std::string deps;
  std::string key;
};

CacheEntry entryFor(const BuildOptions& o, const std::string& key) {
  CacheEntry e;
  e.key = key;
  e.dir = cache_root(o) + "/jit/" + key.substr(0, 2);
  e.bc = e.dir + "/" + key + ".bc";
  e.deps = e.dir + "/" + key + ".deps";
  return e;
}

// The key covers everything that decides what the object is: the source text,
// the flags, the toolchain, the prebuilt module identity. A header edit keeps
// the key and is caught by the dependency check below, so one key can be
// rewritten in place.
std::string unitKey(const std::string& path, const BuildOptions& o, const std::string& pcm) {
  std::string src;
  if (!hashFile(path, src)) return "";
  std::error_code ec;
  const auto abs = std::filesystem::absolute(std::filesystem::path(path), ec);
  std::string s = commonFingerprint(o);
  s += "pcm=" + pcm + "\npath=" + (ec ? path : abs.string()) + "\nsrc=" + src + "\n";
  return hashText(s);
}

// True when every recorded dependency still has the recorded content.
bool dependenciesUnchanged(const std::string& deps_file, std::vector<std::string>* files) {
  std::string text;
  if (!readFile(deps_file, text)) return false;
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t eol = text.find('\n', pos);
    const std::string line =
        text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
    pos = eol == std::string::npos ? text.size() : eol + 1;
    if (line.empty()) continue;
    const std::size_t tab = line.find('\t');
    if (tab == std::string::npos) return false;
    const std::string want = line.substr(0, tab);
    const std::string path = line.substr(tab + 1);
    std::string got;
    if (!hashFile(path, got) || got != want) return false;
    if (files) files->push_back(path);
  }
  return !text.empty();
}

IrModule loadCached(const CacheEntry& e, std::vector<std::string>* files) {
  IrModule out;
  if (!dependenciesUnchanged(e.deps, files)) return out;
  auto bc = llvm::MemoryBuffer::getFile(e.bc, /*IsText=*/false, /*RequiresNullTerminator=*/false);
  if (!bc) return out;
  out.ctx = std::make_unique<llvm::LLVMContext>();
  auto mod = llvm::parseBitcodeFile((*bc)->getMemBufferRef(), *out.ctx);
  if (!mod) {
    llvm::consumeError(mod.takeError());
    out.ctx.reset();
    return out;
  }
  out.mod = std::move(*mod);
  return out;
}

void storeCached(const CacheEntry& e, const llvm::Module& mod,
                 const std::vector<std::string>& deps) {
  std::error_code ec;
  std::filesystem::create_directories(e.dir, ec);

  std::string listing;
  for (const auto& d : deps) {
    std::string h;
    if (!hashFile(d, h)) continue;  // vanished since it was read: do not claim it
    listing += h;
    listing += '\t';
    listing += d;
    listing += '\n';
  }
  if (listing.empty()) return;

  llvm::SmallVector<char, 0> bytes;
  llvm::raw_svector_ostream os(bytes);
  llvm::WriteBitcodeToFile(mod, os);
  // The sidecar is written last: a .bc without .deps is simply a miss.
  if (!writeFileAtomic(e.bc, bytes.data(), bytes.size())) return;
  writeFileAtomic(e.deps, listing.data(), listing.size());
}

}  // namespace

// -------------------------------------------------------------------- cache ---

std::string cache_root(const BuildOptions& opts) {
  if (!opts.cache_dir.empty()) return opts.cache_dir;
  if (const char* env = std::getenv("PK_CACHE_DIR"); env && *env) return env;
  if (const char* xdg = std::getenv("XDG_CACHE_HOME"); xdg && *xdg)
    return std::string(xdg) + "/packet_cli";
  if (const char* home = std::getenv("HOME"); home && *home)
    return std::string(home) + "/.cache/packet_cli";
  return "/tmp/packet_cli-cache";
}

bool clear_cache(const BuildOptions& opts, std::string& err) {
  const std::string root = cache_root(opts);
  std::error_code ec;
  if (!std::filesystem::exists(root, ec)) return true;
  std::filesystem::remove_all(root, ec);
  if (ec) {
    err = "cannot remove " + root + ": " + ec.message();
    return false;
  }
  return true;
}

// ------------------------------------------------------------------- Script ---

struct Script::Impl {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  std::vector<void*> dl;
  std::vector<std::string> so_paths;  // temp files, removed on destruction

  ~Impl() {
    for (void* h : dl)
      if (h) ::dlclose(h);
    for (const auto& p : so_paths) ::unlink(p.c_str());
  }
};

Script::~Script() = default;

std::unique_ptr<Script> Script::load(const std::vector<std::string>& sources,
                                     const BuildOptions& opts, std::string& err) {
  if (sources.empty()) {
    err = "no script file";
    return nullptr;
  }
  for (const auto& s : sources) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(s, ec)) {
      err = "no such script file: " + s;
      return nullptr;
    }
  }

  auto script = std::unique_ptr<Script>(new Script());
  script->impl_ = std::make_unique<Impl>();
  script->sources_ = sources;

  bool any_module = false;
  for (const auto& s : sources)
    if (usesPkModule(s)) any_module = true;

  BuildOptions eff = opts;
  std::string pcm_dir, pcm_object;
  if (any_module) {
    // `import pk;` only exists in C++20 and needs the precompiled interface.
    eff.std_version = "c++20";
    if (!ensurePcm(eff, pcm_dir, pcm_object, err)) return nullptr;
  }

  bool any_prebuilt = false;
  for (const auto& s : sources)
    if (s.size() > 3 && s.compare(s.size() - 3, 3, ".so") == 0) any_prebuilt = true;

  if (opts.engine == EngineKind::Jit) {
    if (any_prebuilt) {
      err = "--engine jit needs a .cpp source; use --engine native to load " + sources[0];
      return nullptr;
    }

    ensureNativeTarget();
    auto jitOrErr = llvm::orc::LLJITBuilder().create();
    if (!jitOrErr) {
      err = llvm::toString(jitOrErr.takeError());
      return nullptr;
    }
    script->impl_->jit = std::move(*jitOrErr);
    auto& jit = *script->impl_->jit;

    auto genOrErr = llvm::orc::DynamicLibrarySearchGenerator::GetForCurrentProcess(
        jit.getDataLayout().getGlobalPrefix());
    if (!genOrErr) {
      err = llvm::toString(genOrErr.takeError());
      return nullptr;
    }
    jit.getMainJITDylib().addGenerator(std::move(*genOrErr));

    // The module's own object carries its inline function bodies; every script
    // that imports pk refers to those symbols.
    if (!pcm_object.empty()) {
      auto obj = llvm::MemoryBuffer::getFile(pcm_object, /*IsText=*/false,
                                             /*RequiresNullTerminator=*/false);
      if (!obj) {
        err = "cannot read " + pcm_object;
        return nullptr;
      }
      if (auto e = jit.addObjectFile(std::move(*obj))) {
        err = llvm::toString(std::move(e));
        return nullptr;
      }
    }

    int hits = 0;
    for (const auto& src : sources) {
      IrModule ir;
      const std::string key = unitKey(src, eff, pcm_dir);
      if (opts.cache && !key.empty()) {
        std::vector<std::string> deps;
        ir = loadCached(entryFor(eff, key), &deps);
        if (ir) {
          ++hits;
          for (const auto& d : deps) script->deps_.push_back(d);
        }
      }
      if (!ir) {
        const std::string depfile = makeTempPath(".d");
        ir = compileToIr(src, eff, pcm_dir, depfile);
        std::string deps_text;
        const bool have_deps = readFile(depfile, deps_text);
        ::unlink(depfile.c_str());
        if (!ir) {
          err = "clang could not compile " + src;
          return nullptr;
        }
        if (have_deps) {
          const auto deps = parseDepfile(deps_text);
          for (const auto& d : deps) script->deps_.push_back(d);
          if (opts.cache && !key.empty()) storeCached(entryFor(eff, key), *ir.mod, deps);
        }
      }

      if (ir.mod->getDataLayoutStr().empty()) ir.mod->setDataLayout(jit.getDataLayout());
      if (ir.mod->getTargetTriple().empty()) ir.mod->setTargetTriple(jit.getTargetTriple());

      auto ctors = collectCtorNames(*ir.mod);
      auto tsm = llvm::orc::ThreadSafeModule(std::move(ir.mod), std::move(ir.ctx));
      if (auto e = jit.addIRModule(std::move(tsm))) {
        err = llvm::toString(std::move(e));
        return nullptr;
      }
      // LLJIT does not run static initializers of JIT'd modules by itself.
      for (const auto& name : ctors) {
        auto sym = jit.lookup(name);
        if (!sym) {
          llvm::consumeError(sym.takeError());
          continue;
        }
        sym->toPtr<void (*)()>()();
      }
    }

    script->describe_ =
        "jit   (" + eff.clangxx + " " + eff.opt + ", " + eff.std_version;
    if (any_module) script->describe_ += ", import pk";
    if (opts.cache)
      script->describe_ += ", cache " + std::to_string(hits) + "/" +
                           std::to_string(sources.size());
    else
      script->describe_ += ", cache off";
    script->describe_ += " -> ORC LLJIT)";
  } else {
    if (any_prebuilt && sources.size() > 1) {
      err = "a prebuilt .so cannot be combined with other source files";
      return nullptr;
    }
    const bool prebuilt = any_prebuilt;
    std::string so;
    if (prebuilt) {
      so = sources[0];
    } else {
      so = makeTempPath(".so");
      if (so.empty()) {
        err = "cannot create a temporary file for the shared object";
        return nullptr;
      }
      std::vector<std::string> args = {eff.clangxx, "-std=" + eff.std_version, eff.opt};
      for (const char* w : kWarningFlags) args.push_back(w);
      if (!pcm_dir.empty()) args.push_back("-fprebuilt-module-path=" + pcm_dir);
      args.push_back("-shared");
      args.push_back("-fPIC");
      for (const auto& src : sources)
        for (auto& f : includeFlags(src, eff)) args.push_back(f);
      for (auto& a : eff.cc_args) args.push_back(a);
      if (!pcm_object.empty()) args.push_back(pcm_object);  // module bodies
      for (const auto& src : sources) args.push_back(src);
      args.push_back("-o");
      args.push_back(so);
      if (!runClang(args, err)) {
        ::unlink(so.c_str());
        return nullptr;
      }
      script->impl_->so_paths.push_back(so);
    }
    void* dl = ::dlopen(so.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
      err = std::string("dlopen: ") + ::dlerror();
      if (!prebuilt) {
        ::unlink(so.c_str());
        script->impl_->so_paths.clear();
      }
      return nullptr;
    }
    script->impl_->dl.push_back(dl);
    script->describe_ = prebuilt ? "native (prebuilt " + so + " via dlopen)"
                                 : "native (" + eff.clangxx + " " + eff.opt + " -shared + dlopen)";
  }

  if (script->impl_->jit) {
    auto sym = script->impl_->jit->lookup("payload");
    if (sym)
      script->payload_ = sym->toPtr<PayloadFn>();
    else
      llvm::consumeError(sym.takeError());

    auto sym2 = script->impl_->jit->lookup("process_packet");
    if (sym2)
      script->process_ = sym2->toPtr<ProcessFn>();
    else
      llvm::consumeError(sym2.takeError());
  } else {
    script->payload_ = reinterpret_cast<PayloadFn>(::dlsym(script->impl_->dl.front(), "payload"));
    script->process_ = reinterpret_cast<ProcessFn>(::dlsym(script->impl_->dl.front(), "process_packet"));
  }

  if (!script->payload_) {
    err = "script does not export: extern \"C\" void payload(pk::Buffer& out, const pk::Ctx* ctx)";
    return nullptr;
  }
  return script;
}

class OptionAstVisitor : public clang::RecursiveASTVisitor<OptionAstVisitor> {
public:
  explicit OptionAstVisitor(clang::ASTContext& ctx, std::vector<OptionInfo>& options)
      : ctx_(ctx), options_(options) {}

  bool VisitFieldDecl(clang::FieldDecl* fd) {
    std::string bind_name;
    std::string desc_text;

    for (const auto* attr : fd->attrs()) {
      if (const auto* ann = clang::dyn_cast<clang::AnnotateAttr>(attr)) {
        llvm::StringRef text = ann->getAnnotation();
        if (text.starts_with("pk::bind:")) {
          bind_name = text.substr(9).str();
        } else if (text.starts_with("pk::desc:")) {
          desc_text = text.substr(9).str();
        }
      }
    }

    if (!bind_name.empty() || !desc_text.empty()) {
      OptionInfo info;
      info.name = fd->getNameAsString();
      info.type = fd->getType().getAsString();
      info.bind = bind_name.empty() ? info.name : bind_name;
      info.desc = desc_text;
      options_.push_back(info);
    }
    return true;
  }

private:
  clang::ASTContext& ctx_;
  std::vector<OptionInfo>& options_;
};

class OptionAstConsumer : public clang::ASTConsumer {
public:
  explicit OptionAstConsumer(std::vector<OptionInfo>& options) : options_(options) {}

  void HandleTranslationUnit(clang::ASTContext& ctx) override {
    OptionAstVisitor visitor(ctx, options_);
    visitor.TraverseDecl(ctx.getTranslationUnitDecl());
  }

private:
  std::vector<OptionInfo>& options_;
};

class InspectAction : public clang::ASTFrontendAction {
public:
  explicit InspectAction(std::vector<OptionInfo>& options) : options_(options) {}

  std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(clang::CompilerInstance& ci,
                                                       llvm::StringRef file) override {
    return std::make_unique<OptionAstConsumer>(options_);
  }

private:
  std::vector<OptionInfo>& options_;
};

bool inspect_script_options(const std::vector<std::string>& sources, const BuildOptions& opts,
                           std::vector<OptionInfo>& options, std::string& err) {
  BuildOptions eff = opts;
  std::string pcm_dir, pcm_object;
  for (const auto& s : sources) {
    if (usesPkModule(s)) {
      eff.std_version = "c++20";
      if (!ensurePcm(eff, pcm_dir, pcm_object, err)) return false;
      break;
    }
  }

  for (const auto& script : sources) {
    clang::DiagnosticOptions drvOpts;
    llvm::IntrusiveRefCntPtr<clang::DiagnosticIDs> drvIds(new clang::DiagnosticIDs());
    auto* drvPrinter = new clang::TextDiagnosticPrinter(llvm::errs(), drvOpts);
    clang::DiagnosticsEngine drvDiags(drvIds, drvOpts, drvPrinter, /*ShouldOwnClient=*/true);

    clang::driver::Driver drv(eff.clangxx, llvm::sys::getDefaultTargetTriple(), drvDiags);
    std::vector<std::string> args = {eff.clangxx, "-x", "c++", "-std=" + eff.std_version, eff.opt};
    for (const char* w : kWarningFlags) args.push_back(w);
    args.push_back("-fsyntax-only");
    if (!pcm_dir.empty()) args.push_back("-fprebuilt-module-path=" + pcm_dir);
    for (auto& f : includeFlags(script, eff)) args.push_back(f);
    for (auto& a : eff.cc_args) args.push_back(a);
    args.push_back(script);

    std::vector<const char*> argv;
    argv.reserve(args.size());
    for (auto& a : args) argv.push_back(a.c_str());

    std::unique_ptr<clang::driver::Compilation> comp(drv.BuildCompilation(argv));
    if (!comp) continue;

    const clang::driver::Command* cc1 = nullptr;
    for (auto& job : comp->getJobs()) {
      cc1 = &job;
      break;
    }
    if (!cc1) continue;

    clang::CompilerInstance ci;
    ci.createDiagnostics();
    if (!clang::CompilerInvocation::CreateFromArgs(ci.getInvocation(), cc1->getArguments(),
                                                   ci.getDiagnostics()))
      continue;

    InspectAction action(options);
    ci.ExecuteAction(action);
  }
  return true;
}

bool emit_ir(const std::vector<std::string>& sources, const BuildOptions& opts, std::string& out,
             std::string& err) {
  BuildOptions eff = opts;
  std::string pcm_dir, pcm_object;
  for (const auto& s : sources) {
    if (usesPkModule(s)) {
      eff.std_version = "c++20";
      if (!ensurePcm(eff, pcm_dir, pcm_object, err)) return false;
      break;
    }
  }
  for (const auto& src : sources) {
    IrModule ir = compileToIr(src, eff, pcm_dir, "");
    if (!ir) {
      err = "clang could not compile " + src;
      return false;
    }
    if (sources.size() > 1) out += "; ---- " + src + "\n";
    llvm::raw_string_ostream os(out);
    ir.mod->print(os, nullptr);
    os.flush();
  }
  return true;
}

bool build_shared(const std::vector<std::string>& sources, const BuildOptions& opts,
                  const std::string& out, std::string& err) {
  BuildOptions eff = opts;
  std::string pcm_dir, pcm_object;
  for (const auto& s : sources) {
    if (usesPkModule(s)) {
      eff.std_version = "c++20";
      if (!ensurePcm(eff, pcm_dir, pcm_object, err)) return false;
      break;
    }
  }
  std::vector<std::string> args = {eff.clangxx, "-std=" + eff.std_version, eff.opt};
  for (const char* w : kWarningFlags) args.push_back(w);
  if (!pcm_dir.empty()) args.push_back("-fprebuilt-module-path=" + pcm_dir);
  args.push_back("-shared");
  args.push_back("-fPIC");
  for (const auto& src : sources)
    for (auto& f : includeFlags(src, eff)) args.push_back(f);
  for (auto& a : eff.cc_args) args.push_back(a);
  if (!pcm_object.empty()) args.push_back(pcm_object);  // module bodies
  for (const auto& src : sources) args.push_back(src);
  args.push_back("-o");
  args.push_back(out);
  return runClang(args, err);
}

}  // namespace pk
