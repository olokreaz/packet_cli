#include "packet/engine.hpp"

#include <dlfcn.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

#include "clang/Basic/Diagnostic.h"
#include "clang/Basic/DiagnosticOptions.h"
#include "clang/CodeGen/CodeGenAction.h"
#include "clang/Driver/Compilation.h"
#include "clang/Driver/Driver.h"
#include "clang/Driver/Job.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/TextDiagnosticPrinter.h"

#include "llvm/ExecutionEngine/Orc/LLJIT.h"
#include "llvm/ExecutionEngine/Orc/ThreadSafeModule.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/VirtualFileSystem.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Host.h"

extern char** environ;

namespace pk {
namespace {

constexpr const char* kScriptHeaderDir = PK_SCRIPT_INCLUDE_DIR;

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

// ------------------------------------------------------------ clang frontend --

// Runs the clang driver only to translate a clang++ command line into a cc1
// command line (that is where the target, sysroot and system include paths
// come from), then feeds those exact arguments to an in-process
// CompilerInstance and keeps the resulting LLVM module.
IrModule compileToIr(const std::string& script, const BuildOptions& opts) {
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

  std::vector<std::string> args = {opts.clangxx, "-x", "c++", "-std=c++17", opts.opt,
                                   "-emit-llvm", "-c"};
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

// ------------------------------------------------------------------- LLJIT --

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

std::string makeTempSoPath() {
  std::error_code ec;
  auto dir = std::filesystem::temp_directory_path(ec);
  if (ec) dir = ".";
  std::string tmpl = (dir / "packet_cli_XXXXXX.so").string();
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  int fd = mkstemps(buf.data(), 3);
  if (fd >= 0) ::close(fd);
  return std::string(buf.data());
}

}  // namespace

struct Script::Impl {
  std::unique_ptr<llvm::orc::LLJIT> jit;
  void* dl = nullptr;
  std::string so_path;

  ~Impl() {
    if (dl) ::dlclose(dl);
    if (!so_path.empty()) ::unlink(so_path.c_str());
  }
};

Script::~Script() = default;

std::unique_ptr<Script> Script::load(const std::string& path, const BuildOptions& opts,
                                     std::string& err) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec)) {
    err = "no such script file: " + path;
    return nullptr;
  }

  auto script = std::unique_ptr<Script>(new Script());
  script->impl_ = std::make_unique<Impl>();

  const bool is_so = path.size() > 3 && path.compare(path.size() - 3, 3, ".so") == 0;
  if (is_so && opts.engine == EngineKind::Jit) {
    err = "--engine jit needs a .cpp source; use --engine native to load " + path;
    return nullptr;
  }

  if (opts.engine == EngineKind::Jit) {
    IrModule ir = compileToIr(path, opts);
    if (!ir) {
      err = "clang could not compile " + path;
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

    script->describe_ = "jit   (" + opts.clangxx + " " + opts.opt + " -> ORC LLJIT)";
  } else {
    std::string so;
    // `--script foo.so` skips clang++ and loads what `packet_cli build` produced.
    const bool prebuilt = path.size() > 3 && path.compare(path.size() - 3, 3, ".so") == 0;
    if (prebuilt) {
      so = path;
    } else {
      so = makeTempSoPath();
      if (so.empty()) {
        err = "cannot create a temporary file for the shared object";
        return nullptr;
      }
      std::vector<std::string> args = {opts.clangxx, "-x", "c++", "-std=c++17", opts.opt,
                                       "-shared", "-fPIC"};
      for (auto& f : includeFlags(path, opts)) args.push_back(f);
      for (auto& a : opts.cc_args) args.push_back(a);
      args.push_back(path);
      args.push_back("-o");
      args.push_back(so);
      if (!runClang(args, err)) {
        ::unlink(so.c_str());
        return nullptr;
      }
    }
    void* dl = ::dlopen(so.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
      err = std::string("dlopen: ") + ::dlerror();
      if (!prebuilt) ::unlink(so.c_str());
      return nullptr;
    }
    script->impl_->dl = dl;
    if (!prebuilt) script->impl_->so_path = so;  // temp files are removed on destruction
    script->describe_ =
        prebuilt ? "native (prebuilt " + so + " via dlopen)"
                 : "native (" + opts.clangxx + " " + opts.opt + " -shared + dlopen)";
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
    script->payload_ = reinterpret_cast<PayloadFn>(::dlsym(script->impl_->dl, "payload"));
    script->process_ = reinterpret_cast<ProcessFn>(::dlsym(script->impl_->dl, "process_packet"));
  }

  if (!script->payload_) {
    err = "script does not export: extern \"C\" void payload(pk::Buffer& out, const pk::Ctx* ctx)";
    return nullptr;
  }
  return script;
}

bool emit_ir(const std::string& path, const BuildOptions& opts, std::string& out,
             std::string& err) {
  IrModule ir = compileToIr(path, opts);
  if (!ir) {
    err = "clang could not compile " + path;
    return false;
  }
  llvm::raw_string_ostream os(out);
  ir.mod->print(os, nullptr);
  os.flush();
  return true;
}

bool build_shared(const std::string& path, const BuildOptions& opts, const std::string& out,
                  std::string& err) {
  std::vector<std::string> args = {opts.clangxx, "-x", "c++", "-std=c++17", opts.opt,
                                   "-shared", "-fPIC"};
  for (auto& f : includeFlags(path, opts)) args.push_back(f);
  for (auto& a : opts.cc_args) args.push_back(a);
  args.push_back(path);
  args.push_back("-o");
  args.push_back(out);
  return runClang(args, err);
}

}  // namespace pk
