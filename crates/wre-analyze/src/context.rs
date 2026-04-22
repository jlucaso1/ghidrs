//! Shared analysis context that caches the expensive per-module passes
//! so repeated queries don't recompute them.
//!
//! A `wre inspect --bundle func1,func2,func3` call, for example, only
//! needs `names::recover`, `xrefs::build`, and `invoke_shims::build`
//! once across all functions — not once per function.
//!
//! Usage:
//! ```ignore
//! let ctx = AnalysisContext::build(&module);
//! let names = ctx.names();
//! let graph = ctx.call_graph();
//! ```

use std::cell::OnceCell;

use wre_core::Module;

use crate::{
    invoke_shims::InvokeShims,
    names::{NameRecovery, recover},
    xrefs::{CallGraph, build as build_graph},
};

/// Cached per-module artefacts. Each field is lazily initialised on first
/// access and shared across subsequent queries. Construction is cheap
/// (just builds the `InvokeShims` up front because it's <1 ms).
pub struct AnalysisContext<'a> {
    module: &'a Module,
    shims: InvokeShims,
    names: OnceCell<NameRecovery>,
    call_graph: OnceCell<CallGraph>,
}

impl<'a> AnalysisContext<'a> {
    pub fn build(module: &'a Module) -> Self {
        Self {
            module,
            shims: InvokeShims::build(module),
            names: OnceCell::new(),
            call_graph: OnceCell::new(),
        }
    }

    pub fn module(&self) -> &Module {
        self.module
    }

    pub fn shims(&self) -> &InvokeShims {
        &self.shims
    }

    /// Cached name recovery (`recover`).
    pub fn names(&self) -> &NameRecovery {
        self.names.get_or_init(|| recover(self.module))
    }

    /// Cached call graph (direct + resolved indirect edges).
    pub fn call_graph(&self) -> &CallGraph {
        self.call_graph.get_or_init(|| build_graph(self.module))
    }
}
