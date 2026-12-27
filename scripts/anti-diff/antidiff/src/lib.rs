//! antidiff — anti-diff 的 Rust 字节层核心。
//!
//! 直接改 DEX 二进制：字符串/类型/原型/字段/方法池与注解等段原样保留，
//! 只重建 `code_item` / `class_data` 与 `map_list`/校验和；对外只暴露
//! `process_dex(raw, opts)`，CLI 在 `main.rs`。
#![forbid(unsafe_code)]

mod dex;
mod insn;
mod opcode_table;
mod transform;
mod util;

pub use transform::{Opts, Stats};

use std::fmt;

/// 对外错误类型（保留中文可读信息；内部 panic 会被入口转成错误供 Java 回落）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    pub fn new(msg: impl Into<String>) -> Self { Error(msg.into()) }
    pub fn message(&self) -> &str { &self.0 }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}
impl std::error::Error for Error {}

/// 处理单个 dex：解析 → 变换 → 重排写回。
///
/// 所有 panic（如畸形 dex 的越界）在这里统一转成 `Err`，调用方据此回落 Java 桥，
/// 保证 Rust 核心出问题不会让整条流水线崩掉。
pub fn process_dex(raw: &[u8], opts: &Opts) -> Result<(Vec<u8>, Stats), Error> {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dex::process_dex(raw, opts)
    }));
    match r {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(Error(e)),
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            Err(Error(format!("内部异常（已回退 Java 桥）: {msg}")))
        }
    }
}

/// 给单测/集成测试用：解析的入口（同 CLI）。
pub fn parse_dex_checked(raw: &[u8], opts: &Opts) -> Result<(Vec<u8>, Stats), Error> {
    process_dex(raw, opts)
}
