//! Static analysis passes over a parsed [`wre_core::Module`].
//!
//! Currently hosts name recovery — inferring sensible function names from
//! xrefs to data-segment strings.

pub mod api_catalog;
pub mod const_refs;
pub mod context;
pub mod invoke_shims;
pub mod names;
pub mod patterns;
pub mod rodata;
pub mod struct_merge;
pub mod struct_recover;
pub mod taint;
pub mod taint_backward;
pub mod types;
pub mod xrefs;

pub use api_catalog::{ApiCategory, ApiEntry, ClassifiedImport};
pub use context::AnalysisContext;
pub use names::{NameRecovery, RecoveredName, RecoverySource};
pub use patterns::Pattern;
pub use struct_recover::{FieldAccess, FieldKind, FunctionLayouts, StructLayout};
pub use types::{FunctionTypeHints, LocalEvidence, PointeeHint};
pub use xrefs::{CallGraph, CallSite};
