//! zipformat — `zip-format.py` 的 Rust 核心：ZIP 底层常量、EOCD 定位、
//! 中央目录解析、LFH / CD 的序列化。
//!
//! 为什么放 Rust（判据沿用 nox 的 noxlock，2026-12-19）：
//!   · Python 的 `data[pos:pos+2]` 越界是**静默短读**（`struct.unpack` 才炸）；
//!     这里所有读都是 `Result`，越界 = `Err`
//!   · `Off(u32)` / `Len(usize)` 分开（「EOCD 的 cd_off 是偏移还是长度」
//!     这类混淆是 ZIP 解析最常见的错 —— 见 `find_eocd` 的注释）
//!   · 字段都是 `u16`/`u32` —— Rust 侧宽度是类型（`csize: u32`），
//!     不会像 `struct.pack('<I', ...)` 那样「传个字符串进去才发现」
//!
//! ⚠️ **只放格式常量与纯函数**（与 Python 侧的边界一致，见该文件头注）：
//!    两个 reuse 脚本的核心业务（哪些条目该共享、偏移怎么算、中央目录怎么补）
//!    不在本 crate —— 它们各自的上游 ZIP 结构不同。
//!
//! ⚠️ 这是**构建期**工具库（开发机/CI 上跑），不进 APK。

use std::fmt;

// ─────────────────────────────────────────────────────────────────────
// 常量（PKWARE APPNOTE 4.3.x，与 Python 侧同值）
// ─────────────────────────────────────────────────────────────────────

pub const LFH_SIG: [u8; 4] = *b"PK\x03\x04";
pub const CD_SIG: [u8; 4] = *b"PK\x01\x02";
pub const EOCD_SIG: [u8; 4] = *b"PK\x05\x06";

/// EOCD 固定部分（不含 comment）
pub const EOCD_MIN_SIZE: usize = 22;
pub const EOCD_FIXED: usize = 22;
/// 中央目录条目固定部分（不含 name/extra/comment）
pub const CD_FIXED: usize = 46;
/// Local File Header 固定部分（sig 4 + 各字段到 extra_len 止）
pub const LFH_FIXED: usize = 30;

// ─────────────────────────────────────────────────────────────────────
// 错误
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipErr {
    /// 「找不到 EOCD」
    NoEocd,
    /// 「中央目录越界 @ p」
    CdOutOfBounds(usize),
    /// 「中央目录条目非法 @ p」
    BadCdEntry(usize),
    /// 「CD 条目的 name 越界」
    NameOutOfBounds(usize),
    /// 「长度超过 u16/u32」
    TooLong(&'static str),
    /// 其它越界
    OutOfBounds(&'static str),
}

impl fmt::Display for ZipErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZipErr::NoEocd => write!(f, "找不到 EOCD"),
            ZipErr::CdOutOfBounds(p) => write!(f, "中央目录越界 @ {p}"),
            ZipErr::BadCdEntry(p) => write!(f, "中央目录条目非法 @ {p}"),
            ZipErr::NameOutOfBounds(p) => write!(f, "中央目录 name 越界 @ {p}"),
            ZipErr::TooLong(w) => write!(f, "{w} 超长（超过 u16/u32）"),
            ZipErr::OutOfBounds(w) => write!(f, "越界：{w}"),
        }
    }
}

#[inline]
fn u16le(d: &[u8], o: usize) -> Result<u16, ZipErr> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(ZipErr::OutOfBounds("u16"))
}
#[inline]
fn u32le(d: &[u8], o: usize) -> Result<u32, ZipErr> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(ZipErr::OutOfBounds("u32"))
}

// ─────────────────────────────────────────────────────────────────────
// EOCD 定位
// ─────────────────────────────────────────────────────────────────────

/// 定位 EOCD，返回起始偏移；找不到 → None。
///
/// ⚠️ **不能简单 `rfind(EOCD_SIG)`**：ZIP 的 comment 字段**可以包含 EOCD
///    签名的字面字节**，rfind 可能命中注释里的假签名。正确做法是从尾部
///    往前扫，每个命中都验证「comment 长度是否恰好等于文件尾剩余字节数」。
///
/// 这是 `file(1)` / `zipfile` 的标准做法，两个 reuse 脚本历史上各自实现过
/// 一份（`test_zip_format.py` 有专门的「假签名」用例）。
pub fn find_eocd(data: &[u8]) -> Option<usize> {
    let n = data.len();
    if n < EOCD_MIN_SIZE {
        return None;
    }
    let tail = n - EOCD_MIN_SIZE;
    // comment 最长 65535，所以最多往前扫 65535 + 22 字节
    let lo = n.saturating_sub(EOCD_MIN_SIZE + 0xFFFF);
    let mut pos = tail;
    loop {
        // 在 [lo, pos+4) 里找最后一个 EOCD_SIG
        let hi = std::cmp::min(pos + 4, n);
        let found = find_last(&data[lo..hi]).map(|i| lo + i);
        let Some(p) = found else {
            return None;
        };
        if p + EOCD_MIN_SIZE > n {
            if p == lo {
                return None;
            }
            pos = p - 1;
            continue;
        }
        let comment_len = u16le(data, p + 20).ok()? as usize;
        if p + EOCD_MIN_SIZE + comment_len == n {
            return Some(p); // 长度对上了，这才是真 EOCD
        }
        if p == 0 {
            return None;
        }
        pos = p - 1;
    }
}

/// 在 `d` 里找最后一次出现 `EOCD_SIG` 的位置（相对 `d` 的起点）。
fn find_last(d: &[u8]) -> Option<usize> {
    if d.len() < 4 {
        return None;
    }
    let mut i = d.len() - 4;
    loop {
        if d[i..i + 4] == EOCD_SIG {
            return Some(i);
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// EOCD 汇总字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EocdSummary {
    pub total: u16,
    pub cd_size: u32,
    /// 中央目录起始**偏移**
    pub cd_off: u32,
    /// EOCD 起始偏移（额外返回，调用方可能用）
    pub eocd_off: usize,
}

/// 读 EOCD 里的汇总字段。找不到 EOCD → None。
///
/// 布局（EOCD 起始处）：
///   +0 sig(4) +4 disk(2) +6 cd_disk(2) +8 entries_disk(2)
///   +10 entries_total(2) +12 cd_size(4) +16 cd_off(4) +20 comment_len(2)
pub fn read_eocd_summary(data: &[u8]) -> Option<EocdSummary> {
    let off = find_eocd(data)?;
    Some(EocdSummary {
        total: u16le(data, off + 10).ok()?,
        cd_size: u32le(data, off + 12).ok()?,
        cd_off: u32le(data, off + 16).ok()?,
        eocd_off: off,
    })
}

// ─────────────────────────────────────────────────────────────────────
// 中央目录
// ─────────────────────────────────────────────────────────────────────

/// 中央目录的一条（与 Python `iter_central_directory` 的 dict 同形）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdEntry {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub csize: u32,
    pub fsize: u32,
    pub lfh_off: u32,
    pub cd_hdr_off: u32,
}

/// 迭代中央目录条目。
///
/// 中央目录条目布局（`CD_FIXED = 46` 字节固定部分）：
///   +0  sig(4)=PK\x01\x02   +4 ver_made(2)     +6 ver_need(2)
///   +8  flags(2)             +10 method(2)      +12 time(2)
///   +14 date(2)              +16 crc(4)         +20 csize(4)
///   +24 fsize(4)             +28 namelen(2)     +30 elen(2)
///   +32 clen(2)              +34 disk(2)        +36 iattr(2)
///   +38 eattr(4)             +42 lfh_off(4)     +46 name...
///
/// ⚠️ `cd_off` 是**偏移**、`total` 是**条目数** —— 两者容易搞混
///    （历史实现里出现过把 `cd_size` 当条目数传的写法）。
pub fn iter_central_directory(
    data: &[u8],
    cd_off: Option<u32>,
    total: Option<u16>,
) -> Result<Vec<CdEntry>, ZipErr> {
    let (mut p, total) = match (cd_off, total) {
        (Some(o), Some(t)) => (o as usize, t as usize),
        _ => {
            let s = read_eocd_summary(data).ok_or(ZipErr::NoEocd)?;
            (s.cd_off as usize, s.total as usize)
        }
    };
    let n = data.len();
    let mut out = Vec::with_capacity(total);
    for _ in 0..total {
        if p + CD_FIXED > n {
            return Err(ZipErr::CdOutOfBounds(p));
        }
        if data[p..p + 4] != CD_SIG {
            return Err(ZipErr::BadCdEntry(p));
        }
        let method = u16le(data, p + 10)?;
        let crc = u32le(data, p + 16)?;
        let csize = u32le(data, p + 20)?;
        let fsize = u32le(data, p + 24)?;
        let namelen = u16le(data, p + 28)? as usize;
        let elen = u16le(data, p + 30)? as usize;
        let clen = u16le(data, p + 32)? as usize;
        let lfh_off = u32le(data, p + 42)?;
        let ns = p + CD_FIXED;
        let ne = ns.checked_add(namelen).ok_or(ZipErr::NameOutOfBounds(p))?;
        if ne > n {
            return Err(ZipErr::NameOutOfBounds(p));
        }
        let name = String::from_utf8_lossy(&data[ns..ne]).into_owned();
        out.push(CdEntry {
            name,
            method,
            crc,
            csize,
            fsize,
            lfh_off,
            cd_hdr_off: p as u32,
        });
        p = p
            .checked_add(CD_FIXED + namelen + elen + clen)
            .ok_or(ZipErr::CdOutOfBounds(p))?;
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────
// 序列化
// ─────────────────────────────────────────────────────────────────────

/// 构造一个 Local File Header（不含数据）。
///
/// ⚠️ 字段顺序是 ZIP 规范的硬约束：
///   sig(4) version(2) flags(2) method(2) mtime(2) mdate(2)
///   crc(4) csize(4) fsize(4) name_len(2) extra_len(2) name extra
#[allow(clippy::too_many_arguments)]
pub fn build_lfh(
    name: &str,
    method: u16,
    mtime: u16,
    mdate: u16,
    crc: u32,
    csize: u32,
    fsize: u32,
    extra: &[u8],
    version: u16,
) -> Result<Vec<u8>, ZipErr> {
    let nb = name.as_bytes();
    if nb.len() > 0xFFFF || extra.len() > 0xFFFF {
        return Err(ZipErr::TooLong("LFH name/extra"));
    }
    let mut out = Vec::with_capacity(LFH_FIXED + nb.len() + extra.len());
    out.extend_from_slice(&LFH_SIG);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&mtime.to_le_bytes());
    out.extend_from_slice(&mdate.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&csize.to_le_bytes());
    out.extend_from_slice(&fsize.to_le_bytes());
    out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(nb);
    out.extend_from_slice(extra);
    Ok(out)
}

/// 构造一个 Central Directory Header 记录。
///
/// ⚠️ 字段顺序是 ZIP 规范硬约束（APPNOTE 4.3.12）。
/// `version_needed` 按压缩方法自动取：deflate(8) → 20，其它 → 10。
#[allow(clippy::too_many_arguments)]
pub fn build_cd(
    name: &str,
    method: u16,
    crc: u32,
    csize: u32,
    fsize: u32,
    lfh_off: u32,
    flags: u16,
    mtime: u16,
    mdate: u16,
    extra: &[u8],
    comment: &[u8],
) -> Result<Vec<u8>, ZipErr> {
    let nb = name.as_bytes();
    if nb.len() > 0xFFFF || extra.len() > 0xFFFF || comment.len() > 0xFFFF {
        return Err(ZipErr::TooLong("CD name/extra/comment"));
    }
    let ver_needed: u16 = if method == 8 { 20 } else { 10 };
    let mut out = Vec::with_capacity(CD_FIXED + nb.len() + extra.len() + comment.len());
    out.extend_from_slice(&CD_SIG);
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&ver_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&mtime.to_le_bytes());
    out.extend_from_slice(&mdate.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&csize.to_le_bytes());
    out.extend_from_slice(&fsize.to_le_bytes());
    out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&lfh_off.to_le_bytes());
    out.extend_from_slice(nb);
    out.extend_from_slice(extra);
    out.extend_from_slice(comment);
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────
// 单元测试
// ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工造一个 ZIP：1 个 stored 条目 + EOCD（不含 comment）。
    fn tiny_zip(comment: &[u8]) -> Vec<u8> {
        let data = b"hello";
        let lfh = build_lfh("a.txt", 0, 0, 0x21, 0, 5, 5, &[], 20).unwrap();
        let lfh_off = 0u32;
        let cd = build_cd("a.txt", 0, 0, 5, 5, lfh_off, 0, 0, 0x21, &[], &[]).unwrap();
        let cd_off = (lfh.len() + data.len()) as u32;
        let cd_size = cd.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&lfh);
        out.extend_from_slice(data);
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd_disk
        out.extend_from_slice(&1u16.to_le_bytes()); // entries_disk
        out.extend_from_slice(&1u16.to_le_bytes()); // entries_total
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    #[test]
    fn eocd_without_comment() {
        let z = tiny_zip(b"");
        let off = find_eocd(&z).unwrap();
        assert_eq!(off, z.len() - 22);
        let s = read_eocd_summary(&z).unwrap();
        assert_eq!(s.total, 1);
        assert_eq!(s.cd_size, (CD_FIXED + 5) as u32);
    }

    #[test]
    fn eocd_with_comment_containing_fake_sig() {
        // comment 里塞一个假 EOCD 签名 —— 朴素 rfind 会中招
        let mut comment = Vec::new();
        comment.extend_from_slice(&EOCD_SIG);
        comment.extend_from_slice(&[0u8; 10]);
        let z = tiny_zip(&comment);
        let off = find_eocd(&z).unwrap();
        assert_eq!(off, z.len() - 22 - comment.len());
        // 朴素 rfind 确实会命中注释里的假签名（证明这个测试有意义）
        let naive = z
            .windows(4)
            .rposition(|w| w == EOCD_SIG)
            .unwrap();
        assert_ne!(naive, off);
    }

    #[test]
    fn central_directory_roundtrip() {
        let z = tiny_zip(b"");
        let entries = iter_central_directory(&z, None, None).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.name, "a.txt");
        assert_eq!(e.method, 0);
        assert_eq!(e.csize, 5);
        assert_eq!(e.fsize, 5);
        assert_eq!(e.lfh_off, 0);
    }

    #[test]
    fn rejects_bad_cd() {
        let mut z = tiny_zip(b"");
        // 把 cd 的签名改坏
        let s = read_eocd_summary(&z).unwrap();
        z[s.cd_off as usize] = b'X';
        assert!(matches!(
            iter_central_directory(&z, None, None),
            Err(ZipErr::BadCdEntry(_))
        ));
    }

    #[test]
    fn build_cd_ver_needed_by_method() {
        let c0 = build_cd("x", 0, 0, 0, 0, 0, 0, 0, 0, &[], &[]).unwrap();
        assert_eq!(u16::from_le_bytes([c0[6], c0[7]]), 10);
        let c8 = build_cd("x", 8, 0, 0, 0, 0, 0, 0, 0, &[], &[]).unwrap();
        assert_eq!(u16::from_le_bytes([c8[6], c8[7]]), 20);
    }

    #[test]
    fn no_eocd_returns_none() {
        assert!(find_eocd(&[0u8; 10]).is_none());
        assert!(find_eocd(&vec![0u8; 100]).is_none());
    }
}

// ─────────────────────────────────────────────────────────────────────
// C ABI（给 zip-format.py 用 ctypes 调）
//
// 为什么不 pyo3：pyo3 要 Python.h（交叉构建环境未必有）、产物绑 Python
// 具体版本。ctypes 只要一个普通 cdylib。
//
// 约定：
//   · 输出缓冲由调用方分配（Rust 不返回 malloc 内存）
//   · 返回 i32/i64：0 成功 / -1 错误（语义值见各函数文档）
// ─────────────────────────────────────────────────────────────────────

#[inline]
unsafe fn in_slice<'a>(p: *const u8, n: usize) -> Option<&'a [u8]> {
    if n == 0 {
        Some(&[])
    } else if p.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(p, n))
    }
}

#[inline]
unsafe fn out_slice<'a>(p: *mut u8, n: usize) -> Option<&'a mut [u8]> {
    if n == 0 {
        Some(&mut [])
    } else if p.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts_mut(p, n))
    }
}

/// 定位 EOCD：返回偏移 / -1（找不到）。
#[no_mangle]
pub unsafe extern "C" fn zf_find_eocd(data: *const u8, len: usize) -> i64 {
    let Some(d) = in_slice(data, len) else {
        return -1;
    };
    match find_eocd(d) {
        Some(o) => o as i64,
        None => -1,
    }
}

/// 读 EOCD 汇总：[total, cd_size, cd_off, eocd_off] — 4 个 u64。
/// 返回 0 成功 / -1 找不到 EOCD。
#[no_mangle]
pub unsafe extern "C" fn zf_eocd_summary(
    data: *const u8,
    len: usize,
    out: *mut u64,
) -> i32 {
    let (Some(d), Some(o)) = (in_slice(data, len), out_slice(out as *mut u8, 32)) else {
        return -1;
    };
    let _ = o;
    match read_eocd_summary(d) {
        None => -1,
        Some(s) => {
            let w = std::slice::from_raw_parts_mut(out, 4);
            w[0] = s.total as u64;
            w[1] = s.cd_size as u64;
            w[2] = s.cd_off as u64;
            w[3] = s.eocd_off as u64;
            0
        }
    }
}

/// 迭代中央目录：每条写 7 个 u64 → [name_len, method, crc, csize, fsize,
/// lfh_off, cd_hdr_off]，名字字节另写进 name_out（每条 `name_len` 字节，
/// 拼在一起）。返回条目数 / -1（错误）/ -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn zf_iter_cd(
    data: *const u8,
    len: usize,
    cd_off: u32,
    total: u16,
    use_args: i32,
    out: *mut u64,
    cap_entries: usize,
    name_out: *mut u8,
    name_cap: usize,
) -> i64 {
    let Some(d) = in_slice(data, len) else {
        return -1;
    };
    let (co, tot) = if use_args != 0 {
        (Some(cd_off), Some(total))
    } else {
        (None, None)
    };
    let Ok(entries) = iter_central_directory(d, co, tot) else {
        return -1;
    };
    if entries.len() > cap_entries {
        return -2;
    }
    let nbytes: usize = entries.iter().map(|e| e.name.as_bytes().len()).sum();
    if nbytes > name_cap {
        return -2;
    }
    if entries.is_empty() {
        return 0;
    }
    let w = std::slice::from_raw_parts_mut(out, entries.len() * 7);
    let nb = out_slice(name_out, nbytes);
    let Some(nb) = nb else {
        return -1;
    };
    let mut np = 0usize;
    for (i, e) in entries.iter().enumerate() {
        let b = e.name.as_bytes();
        w[i * 7] = b.len() as u64;
        w[i * 7 + 1] = e.method as u64;
        w[i * 7 + 2] = e.crc as u64;
        w[i * 7 + 3] = e.csize as u64;
        w[i * 7 + 4] = e.fsize as u64;
        w[i * 7 + 5] = e.lfh_off as u64;
        w[i * 7 + 6] = e.cd_hdr_off as u64;
        nb[np..np + b.len()].copy_from_slice(b);
        np += b.len();
    }
    entries.len() as i64
}

/// 构造 LFH。返回长度 / -1（错误）/ -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn zf_build_lfh(
    name: *const u8,
    nlen: usize,
    method: u16,
    mtime: u16,
    mdate: u16,
    crc: u32,
    csize: u32,
    fsize: u32,
    extra: *const u8,
    elen: usize,
    version: u16,
    out: *mut u8,
    cap: usize,
) -> i64 {
    let (Some(nb), Some(ex)) = (in_slice(name, nlen), in_slice(extra, elen)) else {
        return -1;
    };
    let Ok(name_s) = std::str::from_utf8(nb) else {
        return -1;
    };
    let Ok(v) = build_lfh(name_s, method, mtime, mdate, crc, csize, fsize, ex, version)
    else {
        return -1;
    };
    if v.len() > cap {
        return -2;
    }
    let Some(o) = out_slice(out, v.len()) else {
        return -1;
    };
    o.copy_from_slice(&v);
    v.len() as i64
}

/// 构造 CD 记录。返回长度 / -1（错误）/ -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn zf_build_cd(
    name: *const u8,
    nlen: usize,
    method: u16,
    crc: u32,
    csize: u32,
    fsize: u32,
    lfh_off: u32,
    flags: u16,
    mtime: u16,
    mdate: u16,
    extra: *const u8,
    elen: usize,
    comment: *const u8,
    clen: usize,
    out: *mut u8,
    cap: usize,
) -> i64 {
    let (Some(nb), Some(ex), Some(cm)) = (
        in_slice(name, nlen),
        in_slice(extra, elen),
        in_slice(comment, clen),
    ) else {
        return -1;
    };
    let Ok(name_s) = std::str::from_utf8(nb) else {
        return -1;
    };
    let Ok(v) = build_cd(name_s, method, crc, csize, fsize, lfh_off, flags, mtime, mdate, ex, cm)
    else {
        return -1;
    };
    if v.len() > cap {
        return -2;
    }
    let Some(o) = out_slice(out, v.len()) else {
        return -1;
    };
    o.copy_from_slice(&v);
    v.len() as i64
}
