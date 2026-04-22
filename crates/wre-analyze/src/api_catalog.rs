//! Import classification catalog.
//!
//! Each WebAssembly module's imports are the one place where the code
//! surfaces to the outside world: I/O, crypto, timing, threading, callbacks.
//! For reverse-engineering work, mapping imports to semantic categories is
//! a useful first step — once an import is labeled "puts bytes on the
//! wire", it becomes obvious which call sites to follow to recover the
//! wire format.
//!
//! The built-in catalog targets Emscripten- and WASI-produced modules.
//! It is intentionally minimal: only language-runtime imports common to
//! any C/C++/Rust module compiled with these toolchains. Application-
//! specific imports (a particular product's send function, crypto shims,
//! media drivers, etc.) are *not* included here — callers that want
//! application-level classification should extend the catalog via their
//! own wrapper.
//!
//! Unknown imports fall into [`ApiCategory::Unknown`] and are still
//! reported — they just don't carry a semantic label.

use wre_core::{FuncIdx, Import, ImportKind, Module};

/// Broad semantic buckets useful for protocol / data-flow work.
///
/// The enum is intentionally wide: even when a category has no entries
/// in the built-in catalog, downstream callers can define their own
/// entries in the same category. Consumers should treat this as an
/// open set — use [`ApiCategory::short_label`] for display and match
/// only on the categories they care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiCategory {
    /// Bytes leave the WebAssembly module.
    NetworkOut,
    /// Bytes arrive at the WebAssembly module (usually callback-shaped).
    NetworkIn,
    /// Socket-management (open/connect/bind/accept/ioctl) but not data I/O.
    Socket,
    /// Generic JS-side async callback.
    Callback,
    /// Cryptographic primitives (hash, HKDF, HMAC, AEAD, random).
    Crypto,
    /// Random / CSPRNG.
    Random,
    /// Thread lifecycle and inter-thread notifications.
    Threading,
    /// Mutex / cond / semaphore primitives.
    Sync,
    /// Scheduler / keep-alive / event-loop plumbing.
    Scheduler,
    /// Wall-clock or monotonic time.
    Time,
    /// Filesystem operations (open, read, write, stat).
    Filesystem,
    /// Posix-style syscall not already covered by another category.
    Syscall,
    /// Heap / memory management calls.
    Memory,
    /// Environment variables, args, process info.
    Env,
    /// Logging / assertion / abort.
    Debug,
    /// C++ exception handling (`__cxa_*`, `invoke_*`, `resumeException`, …).
    CxxException,
    /// Emscripten embind / emval JS ↔ C++ bridge.
    Embind,
    /// `EM_ASM` / `EM_JS` inline-JS execution.
    AsmConst,
    /// Math / float helpers imported from the host.
    Math,
    /// Not classified.
    Unknown,
}

impl ApiCategory {
    pub fn short_label(&self) -> &'static str {
        use ApiCategory::*;
        match self {
            NetworkOut => "net-out",
            NetworkIn => "net-in",
            Socket => "socket",
            Callback => "callback",
            Crypto => "crypto",
            Random => "random",
            Threading => "thread",
            Sync => "sync",
            Scheduler => "sched",
            Time => "time",
            Filesystem => "fs",
            Syscall => "syscall",
            Memory => "mem",
            Env => "env",
            Debug => "debug",
            CxxException => "c++-eh",
            Embind => "embind",
            AsmConst => "em-asm",
            Math => "math",
            Unknown => "?",
        }
    }
}

/// A single catalog entry. Matchers are tried in order; first hit wins.
#[derive(Debug, Clone, Copy)]
pub struct ApiEntry {
    pub matcher: Matcher,
    pub category: ApiCategory,
    /// 0-indexed parameter that carries a buffer pointer, when applicable.
    pub buf_arg: Option<u32>,
    /// Paired length argument, when applicable.
    pub len_arg: Option<u32>,
    /// Short prose label for display.
    pub label: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub enum Matcher {
    /// `(module, name)` equality.
    Exact(&'static str, &'static str),
    /// `module` equal, `name` starts with prefix.
    Prefix(&'static str, &'static str),
}

impl Matcher {
    fn matches(&self, module: &str, name: &str) -> bool {
        match self {
            Matcher::Exact(m, n) => module == *m && name == *n,
            Matcher::Prefix(m, p) => module == *m && name.starts_with(p),
        }
    }
}

// --- Catalog -------------------------------------------------------------
//
// Ordering matters: more specific entries come first, prefix catch-alls
// last. Exact-string entries automatically win over prefix entries
// because they appear first.
//
// This list is deliberately minimal. It covers only the language-runtime
// surface that any Emscripten-produced or WASI-produced module is
// expected to import. Application-specific imports should be added by
// downstream tooling.

use ApiCategory as C;
use Matcher::{Exact as E, Prefix as P};

const ENTRIES: &[ApiEntry] = &[
    // ---- Generic POSIX networking syscalls (Emscripten) ---------------
    ApiEntry {
        matcher: E("env", "__syscall_sendto"),
        category: C::NetworkOut,
        buf_arg: Some(1),
        len_arg: Some(2),
        label: "syscall sendto",
    },
    ApiEntry {
        matcher: E("env", "__syscall_recvfrom"),
        category: C::NetworkIn,
        buf_arg: Some(1),
        len_arg: Some(2),
        label: "syscall recvfrom",
    },
    ApiEntry {
        matcher: P("env", "__syscall_send"),
        category: C::NetworkOut,
        buf_arg: None,
        len_arg: None,
        label: "syscall send*",
    },
    ApiEntry {
        matcher: P("env", "__syscall_recv"),
        category: C::NetworkIn,
        buf_arg: None,
        len_arg: None,
        label: "syscall recv*",
    },
    ApiEntry {
        matcher: P("env", "__syscall_sock"),
        category: C::Socket,
        buf_arg: None,
        len_arg: None,
        label: "syscall socket*",
    },
    ApiEntry {
        matcher: E("env", "gethostbyname"),
        category: C::Socket,
        buf_arg: Some(0),
        len_arg: None,
        label: "DNS lookup",
    },
    // ---- Threading (Emscripten pthread shims) -------------------------
    ApiEntry {
        matcher: E("env", "__pthread_create_js"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "pthread_create shim",
    },
    ApiEntry {
        matcher: E("env", "__emscripten_thread_cleanup"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "thread cleanup",
    },
    ApiEntry {
        matcher: P("env", "_emscripten_thread_"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "emscripten thread op",
    },
    ApiEntry {
        matcher: E("env", "_emscripten_notify_mailbox_postmessage"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "worker mailbox postMessage",
    },
    ApiEntry {
        matcher: E("env", "_emscripten_thread_mailbox_await"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "worker mailbox await",
    },
    ApiEntry {
        matcher: E("env", "__emscripten_init_main_thread_js"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "init main thread",
    },
    ApiEntry {
        matcher: E("env", "emscripten_check_blocking_allowed"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "assert non-blocking thread",
    },
    ApiEntry {
        matcher: E("env", "emscripten_num_logical_cores"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "num cores",
    },
    ApiEntry {
        matcher: E("env", "emscripten_receive_on_main_thread_js"),
        category: C::Threading,
        buf_arg: None,
        len_arg: None,
        label: "main-thread dispatch receiver",
    },
    // ---- Scheduler --------------------------------------------------
    ApiEntry {
        matcher: E("env", "emscripten_async_call"),
        category: C::Scheduler,
        buf_arg: None,
        len_arg: None,
        label: "schedule async callback",
    },
    ApiEntry {
        matcher: E("env", "emscripten_runtime_keepalive_push"),
        category: C::Scheduler,
        buf_arg: None,
        len_arg: None,
        label: "runtime keep-alive push",
    },
    ApiEntry {
        matcher: E("env", "emscripten_runtime_keepalive_pop"),
        category: C::Scheduler,
        buf_arg: None,
        len_arg: None,
        label: "runtime keep-alive pop",
    },
    ApiEntry {
        matcher: E("env", "emscripten_exit_with_live_runtime"),
        category: C::Scheduler,
        buf_arg: None,
        len_arg: None,
        label: "exit into event-loop",
    },
    // ---- Time -------------------------------------------------------
    ApiEntry {
        matcher: E("env", "emscripten_date_now"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "wall-clock ms since epoch",
    },
    ApiEntry {
        matcher: E("env", "emscripten_get_now"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "monotonic ms",
    },
    ApiEntry {
        matcher: E("env", "_emscripten_get_now_is_monotonic"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "is monotonic",
    },
    ApiEntry {
        matcher: E("env", "_mktime_js"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "mktime",
    },
    ApiEntry {
        matcher: E("env", "_localtime_js"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "localtime",
    },
    ApiEntry {
        matcher: E("env", "_gmtime_js"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "gmtime",
    },
    ApiEntry {
        matcher: E("env", "_tzset_js"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "tzset",
    },
    ApiEntry {
        matcher: E("env", "strftime_l"),
        category: C::Time,
        buf_arg: Some(0),
        len_arg: Some(1),
        label: "strftime_l",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "clock_time_get"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "WASI clock_time_get",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "clock_res_get"),
        category: C::Time,
        buf_arg: None,
        len_arg: None,
        label: "WASI clock_res_get",
    },
    // ---- Filesystem (WASI + Emscripten syscalls) --------------------
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "fd_write"),
        category: C::Filesystem,
        buf_arg: Some(1),
        len_arg: Some(2),
        label: "fd_write",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "fd_read"),
        category: C::Filesystem,
        buf_arg: Some(1),
        len_arg: Some(2),
        label: "fd_read",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "fd_close"),
        category: C::Filesystem,
        buf_arg: None,
        len_arg: None,
        label: "fd_close",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "fd_seek"),
        category: C::Filesystem,
        buf_arg: None,
        len_arg: None,
        label: "fd_seek",
    },
    ApiEntry {
        matcher: P("wasi_snapshot_preview1", "fd_"),
        category: C::Filesystem,
        buf_arg: None,
        len_arg: None,
        label: "fd_* op",
    },
    ApiEntry {
        matcher: E("env", "__syscall_openat"),
        category: C::Filesystem,
        buf_arg: Some(1),
        len_arg: None,
        label: "openat",
    },
    ApiEntry {
        matcher: E("env", "__syscall_chdir"),
        category: C::Filesystem,
        buf_arg: Some(0),
        len_arg: None,
        label: "chdir",
    },
    ApiEntry {
        matcher: E("env", "__syscall_stat64"),
        category: C::Filesystem,
        buf_arg: Some(0),
        len_arg: None,
        label: "stat64",
    },
    ApiEntry {
        matcher: E("env", "__syscall_mkdirat"),
        category: C::Filesystem,
        buf_arg: Some(1),
        len_arg: None,
        label: "mkdirat",
    },
    ApiEntry {
        matcher: E("env", "__syscall_unlinkat"),
        category: C::Filesystem,
        buf_arg: Some(1),
        len_arg: None,
        label: "unlinkat",
    },
    ApiEntry {
        matcher: E("env", "__syscall_getdents64"),
        category: C::Filesystem,
        buf_arg: Some(1),
        len_arg: Some(2),
        label: "getdents64",
    },
    ApiEntry {
        matcher: E("env", "__syscall_fcntl64"),
        category: C::Syscall,
        buf_arg: None,
        len_arg: None,
        label: "fcntl64",
    },
    ApiEntry {
        matcher: E("env", "__syscall_ioctl"),
        category: C::Syscall,
        buf_arg: None,
        len_arg: None,
        label: "ioctl",
    },
    ApiEntry {
        matcher: P("env", "__syscall_"),
        category: C::Syscall,
        buf_arg: None,
        len_arg: None,
        label: "generic syscall",
    },
    ApiEntry {
        matcher: E("env", "_munmap_js"),
        category: C::Memory,
        buf_arg: Some(0),
        len_arg: Some(1),
        label: "munmap",
    },
    // ---- Memory / heap ---------------------------------------------
    ApiEntry {
        matcher: E("env", "emscripten_resize_heap"),
        category: C::Memory,
        buf_arg: None,
        len_arg: None,
        label: "resize heap",
    },
    ApiEntry {
        matcher: E("env", "emscripten_get_heap_max"),
        category: C::Memory,
        buf_arg: None,
        len_arg: None,
        label: "heap size limit",
    },
    // ---- Environment ------------------------------------------------
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "environ_sizes_get"),
        category: C::Env,
        buf_arg: None,
        len_arg: None,
        label: "environ_sizes_get",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "environ_get"),
        category: C::Env,
        buf_arg: None,
        len_arg: None,
        label: "environ_get",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "args_sizes_get"),
        category: C::Env,
        buf_arg: None,
        len_arg: None,
        label: "args_sizes_get",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "args_get"),
        category: C::Env,
        buf_arg: None,
        len_arg: None,
        label: "args_get",
    },
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "proc_exit"),
        category: C::Debug,
        buf_arg: None,
        len_arg: None,
        label: "proc_exit",
    },
    // ---- Random / entropy ------------------------------------------
    ApiEntry {
        matcher: E("wasi_snapshot_preview1", "random_get"),
        category: C::Random,
        buf_arg: Some(0),
        len_arg: Some(1),
        label: "WASI random_get",
    },
    // ---- Debug / abort ---------------------------------------------
    ApiEntry {
        matcher: E("env", "__assert_fail"),
        category: C::Debug,
        buf_arg: Some(0),
        len_arg: None,
        label: "assert_fail",
    },
    ApiEntry {
        matcher: E("env", "abort"),
        category: C::Debug,
        buf_arg: None,
        len_arg: None,
        label: "abort",
    },
    ApiEntry {
        matcher: E("env", "exit"),
        category: C::Debug,
        buf_arg: None,
        len_arg: None,
        label: "exit",
    },
    // ---- C++ exception handling (Emscripten-generated) ------------
    ApiEntry {
        matcher: P("env", "__cxa_"),
        category: C::CxxException,
        buf_arg: None,
        len_arg: None,
        label: "C++ EH runtime",
    },
    ApiEntry {
        matcher: E("env", "__resumeException"),
        category: C::CxxException,
        buf_arg: None,
        len_arg: None,
        label: "resume exception",
    },
    ApiEntry {
        matcher: E("env", "llvm_eh_typeid_for"),
        category: C::CxxException,
        buf_arg: None,
        len_arg: None,
        label: "EH typeid",
    },
    ApiEntry {
        matcher: P("env", "invoke_"),
        category: C::CxxException,
        buf_arg: None,
        len_arg: None,
        label: "EH invoke_ trampoline",
    },
    ApiEntry {
        matcher: E("env", "_emscripten_throw_longjmp"),
        category: C::CxxException,
        buf_arg: None,
        len_arg: None,
        label: "setjmp/longjmp throw",
    },
    // ---- Embind / emval (Emscripten C++ <-> JS bridge) -----------
    ApiEntry {
        matcher: P("env", "_embind_"),
        category: C::Embind,
        buf_arg: None,
        len_arg: None,
        label: "embind register",
    },
    ApiEntry {
        matcher: P("env", "_emval_"),
        category: C::Embind,
        buf_arg: None,
        len_arg: None,
        label: "emval bridge",
    },
    // ---- EM_ASM / EM_JS inline JS ------------------------------
    ApiEntry {
        matcher: P("env", "emscripten_asm_const_"),
        category: C::AsmConst,
        buf_arg: None,
        len_arg: None,
        label: "EM_ASM inline JS",
    },
];

/// Look up a single import by its `(module, name)` pair.
pub fn classify(module: &str, name: &str) -> Option<&'static ApiEntry> {
    ENTRIES.iter().find(|e| e.matcher.matches(module, name))
}

/// One import's classification result.
#[derive(Debug, Clone)]
pub struct ClassifiedImport {
    pub import_idx: usize,
    /// Function-space index for imported functions; `None` for non-func imports.
    pub func_idx: Option<FuncIdx>,
    pub module: String,
    pub name: String,
    pub category: ApiCategory,
    pub label: String,
    pub buf_arg: Option<u32>,
    pub len_arg: Option<u32>,
}

/// Classify every import in the module. Preserves input order.
pub fn classify_module(module: &Module) -> Vec<ClassifiedImport> {
    let mut out = Vec::with_capacity(module.imports.len());
    let mut func_idx: u32 = 0;
    for (i, imp) in module.imports.iter().enumerate() {
        let is_func = matches!(imp.kind, ImportKind::Func(_));
        let (category, label, buf_arg, len_arg) = match classify(&imp.module, &imp.name) {
            Some(e) => (e.category, e.label.to_string(), e.buf_arg, e.len_arg),
            None => (ApiCategory::Unknown, guess_label(imp), None, None),
        };
        out.push(ClassifiedImport {
            import_idx: i,
            func_idx: if is_func {
                Some(FuncIdx(func_idx))
            } else {
                None
            },
            module: imp.module.clone(),
            name: imp.name.clone(),
            category,
            label,
            buf_arg,
            len_arg,
        });
        if is_func {
            func_idx += 1;
        }
    }
    out
}

/// Fall-back: lightweight heuristics for imports not in the catalog.
fn guess_label(imp: &Import) -> String {
    let n = &imp.name;
    if n.contains("send") {
        "unknown send".into()
    } else if n.contains("recv") || n.contains("on_") {
        "unknown recv/callback".into()
    } else if n.contains("init") {
        "unknown init".into()
    } else {
        String::new()
    }
}

/// Counts imports per category.
pub fn tally(classified: &[ClassifiedImport]) -> Vec<(ApiCategory, usize)> {
    use std::collections::HashMap;
    let mut counts: HashMap<ApiCategory, usize> = HashMap::new();
    for c in classified {
        *counts.entry(c.category).or_insert(0) += 1;
    }
    let mut v: Vec<_> = counts.into_iter().collect();
    v.sort_by_key(|b| std::cmp::Reverse(b.1));
    v
}
