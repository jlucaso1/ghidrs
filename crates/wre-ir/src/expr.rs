//! Expression nodes — values that appear on the simulated stack.

use wre_core::ValType;

#[derive(Debug, Clone)]
pub enum Expr {
    /// A value materialised from an unreachable region (polymorphic stack) or
    /// a recoverable underflow. Rendered as `undef` in pseudo-C; no semantic
    /// meaning — the surrounding code will never execute in practice.
    Undef,

    // --- Constants ---
    ConstI32(i32),
    ConstI64(i64),
    ConstF32(u32),
    ConstF64(u64),

    // --- Variable access ---
    LocalGet(u32),
    GlobalGet(u32),
    /// `local.tee` — stores to `local` and yields the stored value. Rendered
    /// in pseudo-C as an assignment-expression.
    LocalTee(u32, Box<Expr>),

    // --- Arithmetic / logic ---
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),

    // --- Memory loads ---
    Load {
        op: LoadOp,
        addr: Box<Expr>,
        offset: u64,
    },

    // --- Control-flow-free operators with side-channel semantics ---
    Select(Box<Expr>, Box<Expr>, Box<Expr>), // cond, true_val, false_val

    // --- Calls that return a single value ---
    Call {
        func: u32,
        args: Vec<Expr>,
    },
    CallIndirect {
        type_idx: u32,
        table: u32,
        index: Box<Expr>,
        args: Vec<Expr>,
    },

    // --- Memory management ---
    MemorySize,
    MemoryGrow(Box<Expr>),

    /// Returned-value placeholder for a multi-result call. Indexed into the
    /// call's result tuple by position.
    CallResult(u32 /* synthetic id */, u32 /* result idx */),

    /// Fallback for operators we haven't mapped yet (SIMD, atomics, GC, ...).
    /// Holds a human-readable disassembly form and the arity that was popped.
    Unknown(String, Vec<Expr>),
}

impl Expr {
    /// Best-effort inferred result type. Conservative: returns [`ValType::Other`]
    /// when uncertain.
    pub fn ty(&self) -> ValType {
        match self {
            Expr::Undef => ValType::Other,
            Expr::ConstI32(_) => ValType::I32,
            Expr::ConstI64(_) => ValType::I64,
            Expr::ConstF32(_) => ValType::F32,
            Expr::ConstF64(_) => ValType::F64,
            Expr::Unary(op, _) => op.result_ty(),
            Expr::Binary(op, _, _) => op.result_ty(),
            Expr::Load { op, .. } => op.result_ty(),
            Expr::MemorySize => ValType::I32,
            Expr::MemoryGrow(_) => ValType::I32,
            _ => ValType::Other,
        }
    }
}

/// Load operators. `_s`/`_u` suffixes mark signed/unsigned narrow loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOp {
    I32,
    I64,
    F32,
    F64,
    I32_8S,
    I32_8U,
    I32_16S,
    I32_16U,
    I64_8S,
    I64_8U,
    I64_16S,
    I64_16U,
    I64_32S,
    I64_32U,
}

impl LoadOp {
    pub fn result_ty(&self) -> ValType {
        use LoadOp::*;
        match self {
            I32 | I32_8S | I32_8U | I32_16S | I32_16U => ValType::I32,
            I64 | I64_8S | I64_8U | I64_16S | I64_16U | I64_32S | I64_32U => ValType::I64,
            F32 => ValType::F32,
            F64 => ValType::F64,
        }
    }

    pub fn mnemonic(&self) -> &'static str {
        use LoadOp::*;
        match self {
            I32 => "i32",
            I64 => "i64",
            F32 => "f32",
            F64 => "f64",
            I32_8S => "i8",
            I32_8U => "u8",
            I32_16S => "i16",
            I32_16U => "u16",
            I64_8S => "i8",
            I64_8U => "u8",
            I64_16S => "i16",
            I64_16U => "u16",
            I64_32S => "i32",
            I64_32U => "u32",
        }
    }

    /// C-style pointer cast for pseudo-C emission.
    pub fn c_cast(&self) -> &'static str {
        use LoadOp::*;
        match self {
            I32 => "int*",
            I64 => "int64_t*",
            F32 => "float*",
            F64 => "double*",
            I32_8S => "int8_t*",
            I32_8U => "uint8_t*",
            I32_16S => "int16_t*",
            I32_16U => "uint16_t*",
            I64_8S => "int8_t*",
            I64_8U => "uint8_t*",
            I64_16S => "int16_t*",
            I64_16U => "uint16_t*",
            I64_32S => "int32_t*",
            I64_32U => "uint32_t*",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    // i32
    I32Eqz,
    I32Clz,
    I32Ctz,
    I32Popcnt,
    // i64
    I64Eqz,
    I64Clz,
    I64Ctz,
    I64Popcnt,
    // float
    F32Neg,
    F32Abs,
    F32Sqrt,
    F32Ceil,
    F32Floor,
    F32Trunc,
    F32Nearest,
    F64Neg,
    F64Abs,
    F64Sqrt,
    F64Ceil,
    F64Floor,
    F64Trunc,
    F64Nearest,
    // conversions
    I32WrapI64,
    I64ExtendI32S,
    I64ExtendI32U,
    I32Extend8S,
    I32Extend16S,
    I64Extend8S,
    I64Extend16S,
    I64Extend32S,
    F32ConvertI32S,
    F32ConvertI32U,
    F32ConvertI64S,
    F32ConvertI64U,
    F64ConvertI32S,
    F64ConvertI32U,
    F64ConvertI64S,
    F64ConvertI64U,
    F32DemoteF64,
    F64PromoteF32,
    I32TruncF32S,
    I32TruncF32U,
    I32TruncF64S,
    I32TruncF64U,
    I64TruncF32S,
    I64TruncF32U,
    I64TruncF64S,
    I64TruncF64U,
    I32ReinterpretF32,
    I64ReinterpretF64,
    F32ReinterpretI32,
    F64ReinterpretI64,
}

impl UnOp {
    pub fn result_ty(&self) -> ValType {
        use UnOp::*;
        match self {
            I32Eqz | I32Clz | I32Ctz | I32Popcnt | I32WrapI64 | I32Extend8S | I32Extend16S
            | I32TruncF32S | I32TruncF32U | I32TruncF64S | I32TruncF64U | I32ReinterpretF32 => {
                ValType::I32
            }
            I64Eqz => ValType::I32, // comparison-style -> bool as i32
            I64Clz | I64Ctz | I64Popcnt | I64ExtendI32S | I64ExtendI32U | I64Extend8S
            | I64Extend16S | I64Extend32S | I64TruncF32S | I64TruncF32U | I64TruncF64S
            | I64TruncF64U | I64ReinterpretF64 => ValType::I64,
            F32Neg | F32Abs | F32Sqrt | F32Ceil | F32Floor | F32Trunc | F32Nearest
            | F32ConvertI32S | F32ConvertI32U | F32ConvertI64S | F32ConvertI64U | F32DemoteF64
            | F32ReinterpretI32 => ValType::F32,
            F64Neg | F64Abs | F64Sqrt | F64Ceil | F64Floor | F64Trunc | F64Nearest
            | F64ConvertI32S | F64ConvertI32U | F64ConvertI64S | F64ConvertI64U | F64PromoteF32
            | F64ReinterpretI64 => ValType::F64,
        }
    }

    pub fn c_form(&self) -> UnOpForm {
        use UnOp::*;
        use UnOpForm as F;
        match self {
            I32Eqz | I64Eqz => F::Prefix("!"),
            F32Neg | F64Neg => F::Prefix("-"),
            I32Clz => F::Call("__builtin_clz"),
            I64Clz => F::Call("__builtin_clzll"),
            I32Ctz => F::Call("__builtin_ctz"),
            I64Ctz => F::Call("__builtin_ctzll"),
            I32Popcnt => F::Call("__builtin_popcount"),
            I64Popcnt => F::Call("__builtin_popcountll"),
            F32Abs | F64Abs => F::Call("fabs"),
            F32Sqrt | F64Sqrt => F::Call("sqrt"),
            F32Ceil | F64Ceil => F::Call("ceil"),
            F32Floor | F64Floor => F::Call("floor"),
            F32Trunc | F64Trunc => F::Call("trunc"),
            F32Nearest | F64Nearest => F::Call("rint"),
            // Conversions / reinterprets render as C casts.
            I32WrapI64 => F::Cast("int32_t"),
            I64ExtendI32S => F::Cast("int64_t"),
            I64ExtendI32U => F::Cast("uint64_t"),
            I32Extend8S => F::Cast("int8_t"),
            I32Extend16S => F::Cast("int16_t"),
            I64Extend8S => F::Cast("int8_t"),
            I64Extend16S => F::Cast("int16_t"),
            I64Extend32S => F::Cast("int32_t"),
            F32ConvertI32S => F::Cast("float /*from i32*/"),
            F32ConvertI32U => F::Cast("float /*from u32*/"),
            F32ConvertI64S => F::Cast("float /*from i64*/"),
            F32ConvertI64U => F::Cast("float /*from u64*/"),
            F64ConvertI32S => F::Cast("double /*from i32*/"),
            F64ConvertI32U => F::Cast("double /*from u32*/"),
            F64ConvertI64S => F::Cast("double /*from i64*/"),
            F64ConvertI64U => F::Cast("double /*from u64*/"),
            F32DemoteF64 => F::Cast("float"),
            F64PromoteF32 => F::Cast("double"),
            I32TruncF32S => F::Cast("int32_t /*trunc f32*/"),
            I32TruncF32U => F::Cast("uint32_t /*trunc f32*/"),
            I32TruncF64S => F::Cast("int32_t /*trunc f64*/"),
            I32TruncF64U => F::Cast("uint32_t /*trunc f64*/"),
            I64TruncF32S => F::Cast("int64_t /*trunc f32*/"),
            I64TruncF32U => F::Cast("uint64_t /*trunc f32*/"),
            I64TruncF64S => F::Cast("int64_t /*trunc f64*/"),
            I64TruncF64U => F::Cast("uint64_t /*trunc f64*/"),
            I32ReinterpretF32 => F::Call("reinterpret_i32"),
            I64ReinterpretF64 => F::Call("reinterpret_i64"),
            F32ReinterpretI32 => F::Call("reinterpret_f32"),
            F64ReinterpretI64 => F::Call("reinterpret_f64"),
        }
    }
}

pub enum UnOpForm {
    Prefix(&'static str),
    Call(&'static str),
    Cast(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    // i32 integer
    I32Add,
    I32Sub,
    I32Mul,
    I32DivS,
    I32DivU,
    I32RemS,
    I32RemU,
    I32And,
    I32Or,
    I32Xor,
    I32Shl,
    I32ShrS,
    I32ShrU,
    I32Rotl,
    I32Rotr,
    // i32 compare (yield i32 bool)
    I32Eq,
    I32Ne,
    I32LtS,
    I32LtU,
    I32GtS,
    I32GtU,
    I32LeS,
    I32LeU,
    I32GeS,
    I32GeU,
    // i64 integer
    I64Add,
    I64Sub,
    I64Mul,
    I64DivS,
    I64DivU,
    I64RemS,
    I64RemU,
    I64And,
    I64Or,
    I64Xor,
    I64Shl,
    I64ShrS,
    I64ShrU,
    I64Rotl,
    I64Rotr,
    // i64 compare
    I64Eq,
    I64Ne,
    I64LtS,
    I64LtU,
    I64GtS,
    I64GtU,
    I64LeS,
    I64LeU,
    I64GeS,
    I64GeU,
    // f32
    F32Add,
    F32Sub,
    F32Mul,
    F32Div,
    F32Min,
    F32Max,
    F32Copysign,
    F32Eq,
    F32Ne,
    F32Lt,
    F32Gt,
    F32Le,
    F32Ge,
    // f64
    F64Add,
    F64Sub,
    F64Mul,
    F64Div,
    F64Min,
    F64Max,
    F64Copysign,
    F64Eq,
    F64Ne,
    F64Lt,
    F64Gt,
    F64Le,
    F64Ge,
}

impl BinOp {
    pub fn result_ty(&self) -> ValType {
        use BinOp::*;
        match self {
            // i32 arithmetic and bitwise, all compares (which return i32 bool)
            I32Add | I32Sub | I32Mul | I32DivS | I32DivU | I32RemS | I32RemU | I32And | I32Or
            | I32Xor | I32Shl | I32ShrS | I32ShrU | I32Rotl | I32Rotr | I32Eq | I32Ne | I32LtS
            | I32LtU | I32GtS | I32GtU | I32LeS | I32LeU | I32GeS | I32GeU | I64Eq | I64Ne
            | I64LtS | I64LtU | I64GtS | I64GtU | I64LeS | I64LeU | I64GeS | I64GeU | F32Eq
            | F32Ne | F32Lt | F32Gt | F32Le | F32Ge | F64Eq | F64Ne | F64Lt | F64Gt | F64Le
            | F64Ge => ValType::I32,
            I64Add | I64Sub | I64Mul | I64DivS | I64DivU | I64RemS | I64RemU | I64And | I64Or
            | I64Xor | I64Shl | I64ShrS | I64ShrU | I64Rotl | I64Rotr => ValType::I64,
            F32Add | F32Sub | F32Mul | F32Div | F32Min | F32Max | F32Copysign => ValType::F32,
            F64Add | F64Sub | F64Mul | F64Div | F64Min | F64Max | F64Copysign => ValType::F64,
        }
    }

    /// C infix operator or helper-function name. Precedence modelled as a
    /// tier number (higher = tighter binding) for parenthesization.
    pub fn c_form(&self) -> BinOpForm {
        use BinOp::*;
        use BinOpForm as F;
        match self {
            I32Add | I64Add | F32Add | F64Add => F::Infix("+", 12),
            I32Sub | I64Sub | F32Sub | F64Sub => F::Infix("-", 12),
            I32Mul | I64Mul | F32Mul | F64Mul => F::Infix("*", 13),
            I32DivS | I64DivS | F32Div | F64Div => F::Infix("/", 13),
            I32DivU | I64DivU => F::InfixUnsigned("/", 13),
            I32RemS | I64RemS => F::Infix("%", 13),
            I32RemU | I64RemU => F::InfixUnsigned("%", 13),
            I32And | I64And => F::Infix("&", 8),
            I32Or | I64Or => F::Infix("|", 6),
            I32Xor | I64Xor => F::Infix("^", 7),
            I32Shl | I64Shl => F::Infix("<<", 11),
            I32ShrS | I64ShrS => F::Infix(">>", 11),
            I32ShrU | I64ShrU => F::InfixUnsigned(">>", 11),
            I32Rotl | I64Rotl => F::Call("rotl"),
            I32Rotr | I64Rotr => F::Call("rotr"),
            I32Eq | I64Eq | F32Eq | F64Eq => F::Infix("==", 9),
            I32Ne | I64Ne | F32Ne | F64Ne => F::Infix("!=", 9),
            I32LtS | I64LtS | F32Lt | F64Lt => F::Infix("<", 10),
            I32LtU | I64LtU => F::InfixUnsigned("<", 10),
            I32GtS | I64GtS | F32Gt | F64Gt => F::Infix(">", 10),
            I32GtU | I64GtU => F::InfixUnsigned(">", 10),
            I32LeS | I64LeS | F32Le | F64Le => F::Infix("<=", 10),
            I32LeU | I64LeU => F::InfixUnsigned("<=", 10),
            I32GeS | I64GeS | F32Ge | F64Ge => F::Infix(">=", 10),
            I32GeU | I64GeU => F::InfixUnsigned(">=", 10),
            F32Min | F64Min => F::Call("fmin"),
            F32Max | F64Max => F::Call("fmax"),
            F32Copysign | F64Copysign => F::Call("copysign"),
        }
    }
}

pub enum BinOpForm {
    /// Signed/default infix: `a op b` at given precedence.
    Infix(&'static str, u8),
    /// Unsigned infix: operands cast to `unsigned` before applying.
    InfixUnsigned(&'static str, u8),
    /// Function call: `name(a, b)`.
    Call(&'static str),
}
