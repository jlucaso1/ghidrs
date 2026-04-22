//! WASM parser that lowers a byte buffer into [`wre_core::Module`].
//!
//! Built on top of `wasmparser`. Every section is consumed with the streaming
//! payload API so we can record byte-range offsets for function bodies, data
//! segments, and custom sections.

pub mod rewrite;

use std::fmt;

use wasmparser::{
    BinaryReader, BinaryReaderError, ConstExpr, DataKind, ExternalKind, Operator, Parser, Payload,
    TypeRef, ValType as WpValType,
};

use wre_core::{
    CustomSection, DataSegment, ElementSegment, Export, ExportKind, FuncIdx, FuncType, Function,
    FunctionBody, GlobalType, Import, ImportKind, MemIdx, MemoryType, Module, Names, Producers,
    SectionStats, TableIdx, TableType, TypeIdx, ValType,
};

#[derive(Debug)]
pub enum ParseError {
    Wasm(BinaryReaderError),
    Io(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Wasm(e) => write!(f, "wasm parse error: {e}"),
            ParseError::Io(s) => write!(f, "io error: {s}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<BinaryReaderError> for ParseError {
    fn from(value: BinaryReaderError) -> Self {
        ParseError::Wasm(value)
    }
}

pub fn parse(bytes: Vec<u8>) -> Result<Module, ParseError> {
    let mut module = Module {
        bytes: Vec::new(),
        wasm_version: 0,
        types: Vec::new(),
        imports: Vec::new(),
        functions: Vec::new(),
        tables: Vec::new(),
        memories: Vec::new(),
        globals: Vec::new(),
        exports: Vec::new(),
        start: None,
        data: Vec::new(),
        elements: Vec::new(),
        custom_sections: Vec::new(),
        names: Names::default(),
        producers: None,
        stats: SectionStats::default(),
    };

    // Function index space: imports first, then defined functions. The
    // `function` section only lists type indices for defined functions; we
    // need the code section to attach their bodies. We buffer the defined
    // function type indices here and fill bodies as the code section streams.
    let mut defined_type_indices: Vec<TypeIdx> = Vec::new();
    let mut body_cursor: usize = 0;

    let parser = Parser::new(0);
    let input = bytes.as_slice();

    for payload in parser.parse_all(input) {
        let payload = payload?;
        match payload {
            Payload::Version { num, .. } => {
                module.wasm_version = num as u32;
            }
            Payload::TypeSection(reader) => {
                for rec in reader.into_iter_err_on_gc_types() {
                    let ft = rec?;
                    module.types.push(FuncType {
                        params: ft.params().iter().map(conv_val_type).collect(),
                        results: ft.results().iter().map(conv_val_type).collect(),
                    });
                }
                module.stats.types = module.types.len();
            }
            Payload::ImportSection(reader) => {
                // Iteration yields grouped entries; each flattens to individual `Import`s.
                for group in reader {
                    let group = group?;
                    for rec in group.into_iter() {
                        let (_, imp) = rec?;
                        let kind = match imp.ty {
                            TypeRef::Func(ti) | TypeRef::FuncExact(ti) => {
                                ImportKind::Func(TypeIdx(ti))
                            }
                            TypeRef::Table(_) => ImportKind::Table,
                            TypeRef::Memory(_) => ImportKind::Memory,
                            TypeRef::Global(_) => ImportKind::Global,
                            TypeRef::Tag(_) => ImportKind::Tag,
                        };
                        if let ImportKind::Func(ti) = kind {
                            let idx = module.functions.len() as u32;
                            module.functions.push(Function {
                                idx: FuncIdx(idx),
                                type_idx: ti,
                                is_import: true,
                                body: None,
                            });
                        }
                        module.imports.push(Import {
                            module: imp.module.to_string(),
                            name: imp.name.to_string(),
                            kind,
                        });
                    }
                }
                module.stats.imports = module.imports.len();
            }
            Payload::FunctionSection(reader) => {
                for rec in reader {
                    let ti = rec?;
                    defined_type_indices.push(TypeIdx(ti));
                }
                module.stats.functions = defined_type_indices.len();
                // Pre-allocate function entries (bodies filled by code section).
                for ti in &defined_type_indices {
                    let idx = module.functions.len() as u32;
                    module.functions.push(Function {
                        idx: FuncIdx(idx),
                        type_idx: *ti,
                        is_import: false,
                        body: None,
                    });
                }
            }
            Payload::TableSection(reader) => {
                for rec in reader {
                    let t = rec?;
                    module.tables.push(TableType {
                        element: conv_val_type(&t.ty.element_type.into()),
                        min: t.ty.initial,
                        max: t.ty.maximum,
                    });
                }
                module.stats.tables = module.tables.len();
            }
            Payload::MemorySection(reader) => {
                for rec in reader {
                    let m = rec?;
                    module.memories.push(MemoryType {
                        min: m.initial,
                        max: m.maximum,
                        memory64: m.memory64,
                        shared: m.shared,
                    });
                }
                module.stats.memories = module.memories.len();
            }
            Payload::GlobalSection(reader) => {
                for rec in reader {
                    let g = rec?;
                    module.globals.push(GlobalType {
                        ty: conv_val_type(&g.ty.content_type),
                        mutable: g.ty.mutable,
                    });
                }
                module.stats.globals = module.globals.len();
            }
            Payload::ExportSection(reader) => {
                for rec in reader {
                    let e = rec?;
                    let kind = match e.kind {
                        ExternalKind::Func | ExternalKind::FuncExact => ExportKind::Func,
                        ExternalKind::Table => ExportKind::Table,
                        ExternalKind::Memory => ExportKind::Memory,
                        ExternalKind::Global => ExportKind::Global,
                        ExternalKind::Tag => ExportKind::Tag,
                    };
                    module.exports.push(Export {
                        name: e.name.to_string(),
                        kind,
                        index: e.index,
                    });
                }
                module.stats.exports = module.exports.len();
            }
            Payload::StartSection { func, .. } => {
                module.start = Some(FuncIdx(func));
            }
            Payload::ElementSection(reader) => {
                for rec in reader {
                    let el = rec?;
                    let (table_idx, offset, is_passive) = match el.kind {
                        wasmparser::ElementKind::Active {
                            table_index,
                            offset_expr,
                        } => {
                            let off = eval_const_u64(&offset_expr);
                            (TableIdx(table_index.unwrap_or(0)), off, false)
                        }
                        wasmparser::ElementKind::Passive => (TableIdx(0), None, true),
                        wasmparser::ElementKind::Declared => (TableIdx(0), None, true),
                    };

                    let mut func_indices: Vec<u32> = Vec::new();
                    match el.items {
                        wasmparser::ElementItems::Functions(reader) => {
                            for fi in reader.into_iter().flatten() {
                                func_indices.push(fi);
                            }
                        }
                        wasmparser::ElementItems::Expressions(_, exprs) => {
                            for ce in exprs {
                                let Ok(ce) = ce else { continue };
                                let mut r = ce.get_operators_reader();
                                if let Ok(op) = r.read()
                                    && let Operator::RefFunc { function_index } = op
                                {
                                    func_indices.push(function_index);
                                }
                            }
                        }
                    }

                    module.elements.push(ElementSegment {
                        table_idx,
                        offset,
                        func_indices,
                        is_passive,
                    });
                }
                module.stats.elements = module.elements.len();
            }
            Payload::DataSection(reader) => {
                for rec in reader {
                    let d = rec?;
                    let (mem_idx, offset) = match d.kind {
                        DataKind::Active {
                            memory_index,
                            offset_expr,
                        } => {
                            let off = eval_const_u64(&offset_expr);
                            (Some(MemIdx(memory_index)), off)
                        }
                        DataKind::Passive => (None, None),
                    };
                    let range = d.range;
                    let data_start = range.start + (range.end - range.start - d.data.len());
                    module.data.push(DataSegment {
                        mem_idx,
                        offset,
                        data_offset: data_start,
                        data_len: d.data.len(),
                    });
                }
                module.stats.data = module.data.len();
            }
            Payload::CodeSectionStart { .. } => {
                body_cursor = 0;
            }
            Payload::CodeSectionEntry(body) => {
                // Function index in the module index space: imports + body_cursor.
                let func_idx_in_module =
                    module.functions.iter().filter(|f| f.is_import).count() + body_cursor;

                let mut locals: Vec<(u32, ValType)> = Vec::new();
                let mut locals_reader = body.get_locals_reader()?;
                let locals_count = locals_reader.get_count();
                for _ in 0..locals_count {
                    let (n, vt) = locals_reader.read()?;
                    locals.push((n, conv_val_type(&vt)));
                }

                let ops_reader = body.get_operators_reader()?;
                let range = ops_reader.original_position()..body.range().end;

                if let Some(f) = module.functions.get_mut(func_idx_in_module) {
                    f.body = Some(FunctionBody {
                        locals,
                        body_offset: range.start,
                        body_len: range.end - range.start,
                    });
                }
                body_cursor += 1;
            }
            Payload::CustomSection(reader) => {
                let name = reader.name().to_string();
                let data = reader.data();
                let data_offset = reader.data_offset();
                let data_len = data.len();

                match name.as_str() {
                    "name" => {
                        parse_names(data, &mut module.names);
                    }
                    "producers" => {
                        module.producers = Some(parse_producers(data).unwrap_or_default());
                    }
                    _ => {}
                }

                module.custom_sections.push(CustomSection {
                    name,
                    data_offset,
                    data_len,
                });
                module.stats.customs += 1;
            }
            // Component-model and tag sections: ignored for v0.1.
            _ => {}
        }
    }

    module.bytes = bytes;
    resolve_passive_data_offsets(&mut module);
    Ok(module)
}

/// Post-parse pass that backfills virtual addresses for passive data segments
/// by scanning all defined functions for `memory.init` instructions.
///
/// In Emscripten pthread / shared-memory modules, the initialisation routine
/// is usually a small dedicated function (commonly `__wasm_init_memory` when
/// present) rather than `__wasm_call_ctors`. We scan every function and
/// take the first address seen for each segment.
fn resolve_passive_data_offsets(module: &mut Module) {
    use std::collections::VecDeque;

    // Collect passive segments that still lack an address.
    let unresolved: std::collections::HashSet<u32> = module
        .data
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            if d.offset.is_none() {
                Some(i as u32)
            } else {
                None
            }
        })
        .collect();
    if unresolved.is_empty() {
        return;
    }

    for f in &module.functions {
        if f.is_import {
            continue;
        }
        let Some(body) = &f.body else { continue };
        let bytes = &module.bytes[body.body_offset..body.body_offset + body.body_len];
        let reader = BinaryReader::new(bytes, body.body_offset);
        let ops = wasmparser::OperatorsReader::new(reader);

        let mut recent_consts: VecDeque<i32> = VecDeque::with_capacity(3);
        let mut hits: Vec<(u32, u64)> = Vec::new();
        for op in ops {
            let Ok(op) = op else { break };
            match op {
                Operator::I32Const { value } => {
                    recent_consts.push_back(value);
                    if recent_consts.len() > 3 {
                        recent_consts.pop_front();
                    }
                }
                Operator::MemoryInit { data_index, .. } => {
                    if recent_consts.len() == 3 {
                        let dest = recent_consts[0] as u32 as u64;
                        hits.push((data_index, dest));
                    }
                    recent_consts.clear();
                }
                _ => {
                    // Keep the const window across unrelated ops — Emscripten's
                    // emission can interleave globalsets. The window stays valid
                    // as long as the last 3 pushes before `memory.init` are consts,
                    // which VecDeque bounded to 3 enforces.
                }
            }
        }
        // Apply hits (first wins — usually there's only one per segment).
        for (seg_idx, dest) in hits {
            if let Some(seg) = module.data.get_mut(seg_idx as usize)
                && seg.offset.is_none()
            {
                seg.offset = Some(dest);
            }
        }
    }
}

/// Read bytes from `path` and parse.
pub fn parse_path(path: &std::path::Path) -> Result<Module, ParseError> {
    let bytes = std::fs::read(path).map_err(|e| ParseError::Io(e.to_string()))?;
    parse(bytes)
}

fn conv_val_type(v: &WpValType) -> ValType {
    match v {
        WpValType::I32 => ValType::I32,
        WpValType::I64 => ValType::I64,
        WpValType::F32 => ValType::F32,
        WpValType::F64 => ValType::F64,
        WpValType::V128 => ValType::V128,
        WpValType::Ref(r) => {
            // Approximate: funcref / externref / anything else
            if r.is_func_ref() {
                ValType::FuncRef
            } else if r.is_extern_ref() {
                ValType::ExternRef
            } else {
                ValType::Other
            }
        }
    }
}

/// Extract a best-effort constant offset from an init expression.
///
/// Handles:
/// - `i32.const N` / `i64.const N`
/// - Emscripten's relocatable form `global.get $__memory_base; i32.const N; i32.add`
///   (we treat `__memory_base` as 0 for static analysis — this is wrong only
///   for dynamically-linked Emscripten, which we can model later).
fn eval_const_u64(expr: &ConstExpr) -> Option<u64> {
    let mut r = expr.get_operators_reader();
    let mut last_const: Option<u64> = None;
    while let Ok(op) = r.read() {
        match op {
            Operator::End => return last_const,
            Operator::I32Const { value } => last_const = Some(value as u32 as u64),
            Operator::I64Const { value } => last_const = Some(value as u64),
            // Ignore these — typical of Emscripten relocatable output where
            // the real base is resolved at link time.
            Operator::GlobalGet { .. }
            | Operator::I32Add
            | Operator::I64Add
            | Operator::I32Sub
            | Operator::I64Sub => {}
            _ => {}
        }
    }
    last_const
}

fn parse_names(data: &[u8], names: &mut Names) {
    let reader = wasmparser::NameSectionReader::new(BinaryReader::new(data, 0));
    for sub in reader {
        let Ok(sub) = sub else { continue };
        use wasmparser::Name;
        match sub {
            Name::Module { name, .. } => {
                names.module_name = Some(name.to_string());
            }
            Name::Function(map) => {
                for rec in map {
                    let Ok(n) = rec else { continue };
                    names.func_names.insert(n.index, n.name.to_string());
                }
            }
            Name::Local(indirect) => {
                for rec in indirect {
                    let Ok(r) = rec else { continue };
                    for ln in r.names {
                        let Ok(ln) = ln else { continue };
                        names
                            .local_names
                            .insert((r.index, ln.index), ln.name.to_string());
                    }
                }
            }
            Name::Global(map) => {
                for rec in map {
                    let Ok(n) = rec else { continue };
                    names.global_names.insert(n.index, n.name.to_string());
                }
            }
            _ => {}
        }
    }
}

fn parse_producers(data: &[u8]) -> Option<Producers> {
    let reader = wasmparser::ProducersSectionReader::new(BinaryReader::new(data, 0)).ok()?;
    let mut out = Producers::default();
    for field in reader {
        let Ok(field) = field else { continue };
        let name = field.name.to_string();
        let mut values: Vec<(String, String)> = Vec::new();
        for v in field.values {
            let Ok(v) = v else { continue };
            values.push((v.name.to_string(), v.version.to_string()));
        }
        match name.as_str() {
            "language" => out.languages = values,
            "processed-by" => out.processed_by = values,
            "sdk" => out.sdk = values,
            _ => {}
        }
    }
    Some(out)
}
