//! Core domain types for WASM reverse engineering.
//!
//! Thin, stable types built on top of raw parsed data. Anything that consumes
//! a WASM module for analysis should depend on this crate, not on `wasmparser`
//! directly — that lets us swap the parser later without breaking analyzers.

use std::collections::BTreeMap;
use std::fmt;

/// Newtype for function indices in the module's function index space
/// (imports first, then defined functions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FuncIdx(pub u32);

impl fmt::Display for FuncIdx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "func[{}]", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeIdx(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GlobalIdx(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemIdx(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TableIdx(pub u32);

/// Minimal value type enumeration. Mirrors the WASM MVP + common extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
    /// Catch-all for proposals we don't fully model yet (GC types, typed refs).
    Other,
}

impl fmt::Display for ValType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ValType::I32 => "i32",
            ValType::I64 => "i64",
            ValType::F32 => "f32",
            ValType::F64 => "f64",
            ValType::V128 => "v128",
            ValType::FuncRef => "funcref",
            ValType::ExternRef => "externref",
            ValType::Other => "?",
        };
        f.write_str(s)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

impl fmt::Display for FuncType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(")?;
        for (i, p) in self.params.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{p}")?;
        }
        f.write_str(") -> ")?;
        match self.results.len() {
            0 => f.write_str("()"),
            1 => write!(f, "{}", self.results[0]),
            _ => {
                f.write_str("(")?;
                for (i, r) in self.results.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{r}")?;
                }
                f.write_str(")")
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum ImportKind {
    Func(TypeIdx),
    Table,
    Memory,
    Global,
    Tag,
    Other,
}

#[derive(Clone, Debug)]
pub struct Import {
    pub module: String,
    pub name: String,
    pub kind: ImportKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
    Other,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub kind: ExportKind,
    pub index: u32,
}

/// A function body (only present for non-imported functions).
///
/// `body_offset` and `body_len` are byte offsets into the original WASM
/// buffer — this lets us re-slice the bytecode on demand without keeping a
/// borrow on the module bytes throughout analysis.
#[derive(Clone, Debug)]
pub struct FunctionBody {
    pub locals: Vec<(u32, ValType)>,
    pub body_offset: usize,
    pub body_len: usize,
}

#[derive(Clone, Debug)]
pub struct Function {
    pub idx: FuncIdx,
    pub type_idx: TypeIdx,
    pub is_import: bool,
    /// Only present for defined functions.
    pub body: Option<FunctionBody>,
}

#[derive(Clone, Debug)]
pub struct MemoryType {
    pub min: u64,
    pub max: Option<u64>,
    pub memory64: bool,
    pub shared: bool,
}

#[derive(Clone, Debug)]
pub struct TableType {
    pub element: ValType,
    pub min: u64,
    pub max: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct GlobalType {
    pub ty: ValType,
    pub mutable: bool,
}

/// A data segment — either active (installed at a given memory offset) or
/// passive (loaded on demand via `memory.init`).
#[derive(Clone, Debug)]
pub struct DataSegment {
    pub mem_idx: Option<MemIdx>,
    /// Resolved constant offset if the init expression was a simple `i32.const`.
    pub offset: Option<u64>,
    pub data_offset: usize,
    pub data_len: usize,
}

/// An element segment — in Emscripten modules this is typically one big
/// segment that installs function indices into `Table 0`, producing the
/// dispatch table used by `call_indirect`.
#[derive(Clone, Debug)]
pub struct ElementSegment {
    pub table_idx: TableIdx,
    /// Target table offset (resolved from a constant init expression).
    pub offset: Option<u64>,
    /// Function indices installed by this segment. For `funcref` segments
    /// populated with `ref.func` or raw indices this is non-empty; for
    /// `externref` or expression-based segments we leave it empty.
    pub func_indices: Vec<u32>,
    pub is_passive: bool,
}

#[derive(Clone, Debug)]
pub struct CustomSection {
    pub name: String,
    pub data_offset: usize,
    pub data_len: usize,
}

/// Recovered symbol information (primarily from the `name` section, plus
/// fallback names synthesized from exports and imports).
#[derive(Clone, Debug, Default)]
pub struct Names {
    pub module_name: Option<String>,
    pub func_names: BTreeMap<u32, String>,
    pub local_names: BTreeMap<(u32, u32), String>,
    pub global_names: BTreeMap<u32, String>,
}

/// Toolchain producer information from the `producers` custom section.
#[derive(Clone, Debug, Default)]
pub struct Producers {
    pub languages: Vec<(String, String)>,
    pub processed_by: Vec<(String, String)>,
    pub sdk: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct SectionStats {
    pub types: usize,
    pub imports: usize,
    pub functions: usize,
    pub tables: usize,
    pub memories: usize,
    pub globals: usize,
    pub exports: usize,
    pub elements: usize,
    pub data: usize,
    pub customs: usize,
}

/// Parsed module view. Holds the source bytes so code readers can slice into
/// function bodies and data segments on demand.
pub struct Module {
    pub bytes: Vec<u8>,
    pub wasm_version: u32,
    pub types: Vec<FuncType>,
    pub imports: Vec<Import>,
    /// All functions — imports first, then defined — in function-index order.
    pub functions: Vec<Function>,
    pub tables: Vec<TableType>,
    pub memories: Vec<MemoryType>,
    pub globals: Vec<GlobalType>,
    pub exports: Vec<Export>,
    pub start: Option<FuncIdx>,
    pub data: Vec<DataSegment>,
    pub elements: Vec<ElementSegment>,
    pub custom_sections: Vec<CustomSection>,
    pub names: Names,
    pub producers: Option<Producers>,
    pub stats: SectionStats,
}

impl Module {
    /// Returns the canonical display name for a function:
    /// 1. DWARF/name section if present
    /// 2. Export name if the function is exported
    /// 3. `import.module.name` for imported functions
    /// 4. `func[N]` fallback
    pub fn func_display_name(&self, idx: FuncIdx) -> String {
        if let Some(n) = self.names.func_names.get(&idx.0) {
            return n.clone();
        }
        if let Some(exp) = self
            .exports
            .iter()
            .find(|e| e.kind == ExportKind::Func && e.index == idx.0)
        {
            return exp.name.clone();
        }
        if let Some(f) = self.functions.get(idx.0 as usize)
            && f.is_import
            && let Some(imp) = self
                .imports
                .iter()
                .filter(|i| matches!(i.kind, ImportKind::Func(_)))
                .nth(idx.0 as usize)
        {
            return format!("{}.{}", imp.module, imp.name);
        }
        format!("func[{}]", idx.0)
    }

    /// Resolves a user-supplied function selector: either a decimal index or a name.
    pub fn find_func(&self, selector: &str) -> Option<FuncIdx> {
        if let Ok(n) = selector.parse::<u32>()
            && (n as usize) < self.functions.len()
        {
            return Some(FuncIdx(n));
        }
        // Prefer name-section match, then export match.
        if let Some((&idx, _)) = self
            .names
            .func_names
            .iter()
            .find(|(_, n)| n.as_str() == selector)
        {
            return Some(FuncIdx(idx));
        }
        if let Some(e) = self
            .exports
            .iter()
            .find(|e| e.kind == ExportKind::Func && e.name == selector)
        {
            return Some(FuncIdx(e.index));
        }
        None
    }

    pub fn func_type(&self, idx: FuncIdx) -> Option<&FuncType> {
        let f = self.functions.get(idx.0 as usize)?;
        self.types.get(f.type_idx.0 as usize)
    }

    pub fn data_slice(&self, seg: &DataSegment) -> &[u8] {
        &self.bytes[seg.data_offset..seg.data_offset + seg.data_len]
    }

    pub fn custom_slice(&self, cs: &CustomSection) -> &[u8] {
        &self.bytes[cs.data_offset..cs.data_offset + cs.data_len]
    }

    pub fn body_slice(&self, body: &FunctionBody) -> &[u8] {
        &self.bytes[body.body_offset..body.body_offset + body.body_len]
    }
}
