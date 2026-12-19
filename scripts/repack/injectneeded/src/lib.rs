//! injectneeded — `inject-needed.py` 的 Rust 解析核心。
//!
//! 干什么：给已编译好的 `.so` 追加 `DT_NEEDED`（第②层 so 加载兜底）之前，
//! 要先**读懂**这个 ELF：程序头表 / 段头表 / `.dynamic` / `.dynstr` / 段间空隙
//! / 虚拟地址 ↔ 文件偏移换算 / 重定位表。
//!
//! 为什么放 Rust（判据沿用 nox 的 noxlock，2026-12-19）：
//!   · Python 里「文件偏移」与「虚拟地址」都是 `int`，混用只能靠注释 ——
//!     本模块历史上踩过：`p_vaddr + p_filesz` 算出来的**地址**被当**偏移**用。
//!     Rust 侧 `FileOff(u64)` / `VirtAddr(u64)` / `ByteLen(u64)` 三个 newtype
//!     互不可赋 → 这类混用**编译不过**。
//!   · Python 的 `d[a:b]` 越界是**静默短读**（不报错，只是变短）；本文件的
//!     有界读 `read(FileOff, ByteLen) -> Result<&[u8]>` 是 `Result`。
//!   · 本文件有 47 处 `struct.unpack_from` —— 偏移错一格就是「真机 SIGSEGV」
//!     或「链入坏包」（见 `docs/变更历史/01-架构演进-2026-11.md` 2026-12-10
//!     那条的六条教训：BSS 位移跨页 → adrp 失效 / p_align 写 8 字节覆盖
//!     下一个程序头槽 …）。
//!
//! ⚠️ **只搬「解析层」，不搬注入策略**（S0/S2/S3/S4/S5/S6 那些 `_inject_*`
//!   还留在 Python）—— 策略是业务判断（哪个 so 该拒绝、走哪条路），
//!   改起来要快；结构解析才是「偏移算错 = 静默毁产物」的那部分。
//!
//! ⚠️ 本 crate 是**构建期**工具（在开发机/CI 上跑），不进 APK、不进 so。

use std::fmt;

// ─────────────────────────────────────────────────────────────────────
// 类型：文件偏移 vs 虚拟地址 vs 长度
// ─────────────────────────────────────────────────────────────────────

/// 文件内偏移（`sh_offset` / `p_offset` / 东西在文件里的位置）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileOff(pub u64);

/// 链接期/运行期虚拟地址（`sh_addr` / `p_vaddr` / `DT_STRTAB` 的值）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtAddr(pub u64);

/// 字节数（`sh_size` / `p_filesz` / `p_memsz`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteLen(pub u64);

// ─────────────────────────────────────────────────────────────────────
// 常量（与 Python 侧同名同值 —— 测试直接读 M.DT_NEEDED 等）
// ─────────────────────────────────────────────────────────────────────

pub const DT_NULL: i64 = 0;
pub const DT_NEEDED: i64 = 1;
pub const DT_STRTAB: i64 = 5;
pub const DT_STRSZ: i64 = 10;
pub const DT_SONAME: i64 = 14;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_NOTE: u32 = 4;

pub const SHT_STRTAB: u32 = 3;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_RELA: u32 = 4;

pub const SHT_NOBITS: u32 = 8;

// ─────────────────────────────────────────────────────────────────────
// 错误（消息必须含 Python 侧的判据词，测试在 grep 它们）
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfErr {
    /// 「不是 ELF 文件」（测试 grep 这个词）
    NotElf,
    /// 「只支持小端 ELF」（测试 grep 「小端」）
    NotLittleEndian,
    /// 「ELF 头被截断（文件不完整）」
    Truncated(&'static str),
    /// 「段头表越界」/「程序头表越界」
    OutOfBounds(String),
    /// 「没有段头表（被 strip 过或畸形）」
    NoShdrTable,
    /// 「shstrndx 非法」
    BadShstrndx,
    /// 「没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全」（测试 grep 「DT_STRTAB」）
    NoDynstr,
    /// 「没有 .dynamic / PT_DYNAMIC（这不是可加载的 so）」
    NoDynamic,
    /// 「虚址 0x.. 不在任何 PT_LOAD 内」
    VaddrNotInLoad(u64),
    /// 「偏移 0x.. 不在任何 PT_LOAD 内」
    OffNotInLoad(u64),
    /// 「段头表第 N 项越界」
    ShentOutOfBounds(usize),
    /// 「程序头表第 N 项越界」
    PhentOutOfBounds(usize),
}

impl fmt::Display for ElfErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElfErr::NotElf => write!(f, "不是 ELF 文件"),
            ElfErr::NotLittleEndian => write!(f, "只支持小端 ELF"),
            ElfErr::Truncated(w) => write!(f, "ELF 头被截断（{w}）"),
            ElfErr::OutOfBounds(s) => write!(f, "{s}"),
            ElfErr::NoShdrTable => write!(f, "没有段头表（被 strip 过或畸形）"),
            ElfErr::BadShstrndx => write!(f, "shstrndx 非法"),
            ElfErr::NoDynstr => write!(
                f,
                "没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全\
                 （该 so 的字符串表被剥离/加密，静态注入不可行）"
            ),
            ElfErr::NoDynamic => write!(f, "没有 .dynamic / PT_DYNAMIC（这不是可加载的 so）"),
            ElfErr::VaddrNotInLoad(v) => write!(f, "虚址 0x{v:x} 不在任何 PT_LOAD 内"),
            ElfErr::OffNotInLoad(o) => write!(f, "偏移 0x{o:x} 不在任何 PT_LOAD 内"),
            ElfErr::ShentOutOfBounds(i) => write!(f, "段头表第 {i} 项越界（文件被截断？）"),
            ElfErr::PhentOutOfBounds(i) => write!(f, "程序头表第 {i} 项越界"),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// 结构
// ─────────────────────────────────────────────────────────────────────

/// 段头表一项（与 Python `_secs` 的 dict 同形）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// 段头本身在文件里的偏移（Python 的 `hdr`）—— 改 sh_addr/sh_offset/sh_size 时写这里
    pub hdr: FileOff,
    pub sh_type: u32,
    pub addr: VirtAddr,
    pub off: FileOff,
    pub size: ByteLen,
    /// SHT_NOBITS(8) 在文件里没有内容 → `false`（Python `has_data`）
    pub has_data: bool,
    pub name: String,
    /// Python `_secs` 里的下标（有些调用方按它回溯）
    pub index: usize,
}

/// 程序头表一项（与 Python `segments()` 的 dict 同形）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub i: usize,
    pub hdr: FileOff,
    pub p_type: u32,
    pub flags: u32,
    pub off: FileOff,
    pub va: VirtAddr,
    pub fsz: ByteLen,
    pub msz: ByteLen,
}

/// 解析后的 ELF。
///
/// ⚠️ `d` 是**整份文件的可变副本**（Python 侧 `e.d` 也是 bytearray）——
/// 调用方会直接改它（`d[a:b] = ...` / `d.extend(...)`）。Rust 侧只提供
/// **有界** write / append，越界返回 Err。
#[derive(Debug)]
pub struct Elf {
    pub d: Vec<u8>,
    pub is64: bool,
    pub esz: u64, // 一个 dynamic 项的大小（16 / 8）
    pub phoff: FileOff,
    pub phentsize: u64,
    pub phnum: u64,
    pub shoff: FileOff,
    pub shentsize: u64,
    pub shnum: u64,
    pub shstrndx: u64,
    pub secs: Vec<Section>,
    /// 段名 → 下标。⚠️ 空名**不入表**（见 `Elf::parse` 注释）。
    pub sec_by_name: Vec<(String, usize)>,
}

fn rd_u16(d: &[u8], o: usize) -> Result<u16, ElfErr> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(ElfErr::Truncated("u16"))
}
fn rd_u32(d: &[u8], o: usize) -> Result<u32, ElfErr> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(ElfErr::Truncated("u32"))
}
fn rd_u64(d: &[u8], o: usize) -> Result<u64, ElfErr> {
    d.get(o..o + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .ok_or(ElfErr::Truncated("u64"))
}
fn rd_i64(d: &[u8], o: usize) -> Result<i64, ElfErr> {
    rd_u64(d, o).map(|v| v as i64)
}

impl Elf {
    /// 与 Python `Elf.__init__` 同规则（同样的错误分支与文案）。
    pub fn parse(data: Vec<u8>) -> Result<Self, ElfErr> {
        if data.len() < 64 || &data[0..4] != b"\x7fELF" {
            return Err(ElfErr::NotElf);
        }
        let is64 = data[4] == 2;
        if data[5] != 1 {
            return Err(ElfErr::NotLittleEndian);
        }
        let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx, esz) = if is64 {
            (
                rd_u64(&data, 0x20)?,
                rd_u64(&data, 0x28)?,
                rd_u16(&data, 0x36)? as u64,
                rd_u16(&data, 0x38)? as u64,
                rd_u16(&data, 0x3A)? as u64,
                rd_u16(&data, 0x3C)? as u64,
                rd_u16(&data, 0x3E)? as u64,
                16u64,
            )
        } else {
            (
                rd_u32(&data, 0x1c)? as u64,
                rd_u32(&data, 0x20)? as u64,
                rd_u16(&data, 0x2a)? as u64,
                rd_u16(&data, 0x2c)? as u64,
                rd_u16(&data, 0x2e)? as u64,
                rd_u16(&data, 0x30)? as u64,
                rd_u16(&data, 0x32)? as u64,
                8u64,
            )
        };
        if shoff == 0 || shnum == 0 {
            return Err(ElfErr::NoShdrTable);
        }
        let sh_end = shoff
            .checked_add(shnum.checked_mul(shentsize).ok_or(ElfErr::OutOfBounds("段头表越界".into()))?)
            .ok_or(ElfErr::OutOfBounds("段头表越界".into()))?;
        if sh_end > data.len() as u64 {
            return Err(ElfErr::OutOfBounds(format!(
                "段头表越界：需要 {} B，文件只有 {} B",
                sh_end,
                data.len()
            )));
        }
        if phnum != 0 {
            let ph_end = phoff
                .checked_add(phnum.checked_mul(phentsize).ok_or(ElfErr::OutOfBounds("程序头表越界（文件不完整）".into()))?)
                .ok_or(ElfErr::OutOfBounds("程序头表越界（文件不完整）".into()))?;
            if ph_end > data.len() as u64 {
                return Err(ElfErr::OutOfBounds("程序头表越界（文件不完整）".into()));
            }
        }
        if !(shstrndx > 0 && shstrndx < shnum) {
            return Err(ElfErr::BadShstrndx);
        }

        let mut secs = Vec::with_capacity(shnum as usize);
        let mut sec_by_name: Vec<(String, usize)> = Vec::new();

        let shstr_hdr = shoff + shstrndx * shentsize;
        let shstr_off = if is64 {
            rd_u64(&data, (shstr_hdr + 0x18) as usize)?
        } else {
            rd_u32(&data, (shstr_hdr + 0x10) as usize)? as u64
        };
        if shstr_off >= data.len() as u64 {
            return Err(ElfErr::OutOfBounds("shstrtab 越界".into()));
        }
        let strtab = &data[shstr_off as usize..];

        for i in 0..shnum as usize {
            let o = shoff + (i as u64) * shentsize;
            if o + shentsize > data.len() as u64 {
                return Err(ElfErr::ShentOutOfBounds(i));
            }
            let o = o as usize;
            let nmoff = rd_u32(&data, o)? as usize;
            let typ = rd_u32(&data, o + 0x04)?;
            let (addr, off, size) = if is64 {
                (
                    rd_u64(&data, o + 0x10)?,
                    rd_u64(&data, o + 0x18)?,
                    rd_u64(&data, o + 0x20)?,
                )
            } else {
                (
                    rd_u32(&data, o + 0x0c)? as u64,
                    rd_u32(&data, o + 0x10)? as u64,
                    rd_u32(&data, o + 0x14)? as u64,
                )
            };
            // 段名：从 shstrtab 读 NUL 结尾
            let nm = if nmoff < strtab.len() {
                let end = strtab[nmoff..]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| nmoff + p);
                match end {
                    Some(e) => String::from_utf8_lossy(&strtab[nmoff..e]).into_owned(),
                    None => String::from_utf8_lossy(&strtab[nmoff..]).into_owned(),
                }
            } else {
                String::new()
            };
            let has_data = typ != SHT_NOBITS && size > 0;
            // ⚠️ 名字为空时【绝不能】用空串当键（Python 侧同注）：
            //    加固壳 so 的段名被全部抹零，用 '' 当键会让 25 个段互相覆盖。
            if !nm.is_empty() {
                sec_by_name.push((nm.clone(), i));
            }
            secs.push(Section {
                hdr: FileOff(o as u64),
                sh_type: typ,
                addr: VirtAddr(addr),
                off: FileOff(off),
                size: ByteLen(size),
                has_data,
                name: nm,
                index: i,
            });
        }

        Ok(Elf {
            d: data,
            is64,
            esz,
            phoff: FileOff(phoff),
            phentsize,
            phnum,
            shoff: FileOff(shoff),
            shentsize,
            shnum,
            shstrndx,
            secs,
            sec_by_name,
        })
    }

    /// 按名查段（返回下标）。重名时取**第一个**（与 Python dict 的写入序一致：
    /// 后来者会覆盖前者 —— 但 Python 的 `self.sec[nm] = entry` 是**后者赢**。
    /// 见 `sec_named` 的说明）。
    pub fn sec_index(&self, name: &str) -> Option<usize> {
        // Python: for s in self._secs: if nm: self.sec[nm] = entry  → 后者覆盖前者
        self.sec_by_name
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, i)| *i)
    }

    pub fn sec_named(&self, name: &str) -> Option<&Section> {
        self.sec_index(name).map(|i| &self.secs[i])
    }

    /// 按段类型找（段名被抹零的加固壳 so 只能走这条路）。
    pub fn sec_by_type(&self, sh_type: u32) -> Option<&Section> {
        self.secs
            .iter()
            .find(|s| s.sh_type == sh_type && s.has_data)
    }

    /// 程序头表。
    pub fn segments(&self) -> Result<Vec<Segment>, ElfErr> {
        let mut out = Vec::with_capacity(self.phnum as usize);
        for i in 0..self.phnum as usize {
            let o = self.phoff.0 + (i as u64) * self.phentsize;
            if o + self.phentsize > self.d.len() as u64 {
                return Err(ElfErr::PhentOutOfBounds(i));
            }
            let o = o as usize;
            let p_type = rd_u32(&self.d, o)?;
            let (flags, off, va, fsz, msz) = if self.is64 {
                (
                    rd_u32(&self.d, o + 0x04)?,
                    rd_u64(&self.d, o + 0x08)?,
                    rd_u64(&self.d, o + 0x10)?,
                    rd_u64(&self.d, o + 0x20)?,
                    rd_u64(&self.d, o + 0x28)?,
                )
            } else {
                (
                    rd_u32(&self.d, o + 0x18)?,
                    rd_u32(&self.d, o + 0x04)? as u64,
                    rd_u32(&self.d, o + 0x08)? as u64,
                    rd_u32(&self.d, o + 0x10)? as u64,
                    rd_u32(&self.d, o + 0x14)? as u64,
                )
            };
            out.push(Segment {
                i,
                hdr: FileOff(o as u64),
                p_type,
                flags,
                off: FileOff(off),
                va: VirtAddr(va),
                fsz: ByteLen(fsz),
                msz: ByteLen(msz),
            });
        }
        Ok(out)
    }

    pub fn loads(&self) -> Result<Vec<Segment>, ElfErr> {
        Ok(self
            .segments()?
            .into_iter()
            .filter(|s| s.p_type == PT_LOAD)
            .collect())
    }

    /// 区间 [offset, offset+length) 是否被某条 PT_LOAD 的文件范围覆盖。
    pub fn load_covers(&self, offset: FileOff, length: ByteLen) -> Result<bool, ElfErr> {
        let end = offset.0 + length.0;
        for s in self.loads()? {
            if s.off.0 <= offset.0 && end <= s.off.0 + s.fsz.0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `.dynamic` 表：[(文件偏移, tag, val)]，含 DT_NULL。
    pub fn dyn_entries(&self) -> Result<Vec<(FileOff, i64, u64)>, ElfErr> {
        let sec: Section = match self.sec_named(".dynamic") {
            Some(s) => s.clone(),
            None => match self.sec_by_type(SHT_DYNAMIC) {
                Some(s) => s.clone(),
                None => {
                    let seg = self
                        .segments()?
                        .into_iter()
                        .find(|s| s.p_type == PT_DYNAMIC)
                        .ok_or(ElfErr::NoDynamic)?;
                    Section {
                        hdr: seg.hdr,
                        sh_type: SHT_DYNAMIC,
                        addr: seg.va,
                        off: seg.off,
                        size: seg.fsz,
                        has_data: true,
                        name: String::new(),
                        index: 0,
                    }
                }
            },
        };
        let mut out = Vec::new();
        let n = sec.size.0 / self.esz;
        for k in 0..n {
            let o = sec.off.0 + k * self.esz;
            let (t, v) = if self.is64 {
                (rd_i64(&self.d, o as usize)?, rd_u64(&self.d, (o + 8) as usize)?)
            } else {
                (rd_u32(&self.d, o as usize)? as i32 as i64, rd_u32(&self.d, (o + 4) as usize)? as u64)
            };
            out.push((FileOff(o), t, v));
        }
        Ok(out)
    }

    /// `.dynstr` 的 {off, size}：名字可用走段表，否则靠 DT_STRTAB。
    pub fn dynstr_info(&self) -> Result<Section, ElfErr> {
        if let Some(s) = self.sec_named(".dynstr") {
            return Ok(s.clone());
        }
        let ents = self.dyn_entries()?;
        let strtab = ents.iter().rev().find(|(_, t, _)| *t == DT_STRTAB).map(|(_, _, v)| *v);
        let strsz = ents.iter().rev().find(|(_, t, _)| *t == DT_STRSZ).map(|(_, _, v)| *v);
        let (Some(va), Some(sz)) = (strtab, strsz) else {
            return Err(ElfErr::NoDynstr);
        };
        Ok(Section {
            hdr: FileOff(0),
            sh_type: SHT_STRTAB,
            addr: VirtAddr(va),
            off: self.offset_of(VirtAddr(va))?,
            size: ByteLen(sz),
            has_data: true,
            name: String::new(),
            index: 0,
        })
    }

    /// 虚拟地址 → 文件偏移。
    pub fn offset_of(&self, vaddr: VirtAddr) -> Result<FileOff, ElfErr> {
        for s in self.loads()? {
            let end = s.va.0 + std::cmp::max(s.fsz.0, 1);
            if s.va.0 <= vaddr.0 && vaddr.0 < end {
                return Ok(FileOff(s.off.0 + (vaddr.0 - s.va.0)));
            }
        }
        Err(ElfErr::VaddrNotInLoad(vaddr.0))
    }

    /// 文件偏移 → 虚拟地址。
    pub fn vaddr_of(&self, offset: FileOff) -> Result<VirtAddr, ElfErr> {
        for s in self.loads()? {
            let end = s.off.0 + std::cmp::max(s.fsz.0, 1);
            if s.off.0 <= offset.0 && offset.0 < end {
                return Ok(VirtAddr(s.va.0 + (offset.0 - s.off.0)));
            }
        }
        Err(ElfErr::OffNotInLoad(offset.0))
    }

    /// `.dynstr` 内容（长度优先取 DT_STRSZ，不是段头 size —— Python 侧同注）。
    pub fn dynstr(&self) -> Result<Vec<u8>, ElfErr> {
        let sec = self.dynstr_info()?;
        let mut size = sec.size.0;
        for (_, t, v) in self.dyn_entries()? {
            if t == DT_STRSZ {
                size = if v != 0 { std::cmp::min(sec.size.0, v) } else { sec.size.0 };
                break;
            }
        }
        let a = sec.off.0 as usize;
        let b = std::cmp::min(a + size as usize, self.d.len());
        Ok(self.d.get(a..b).map(|s| s.to_vec()).unwrap_or_default())
    }

    /// 当前 DT_NEEDED 列表（按 .dynamic 顺序）。
    pub fn needed(&self) -> Result<Vec<String>, ElfErr> {
        let ds = self.dynstr()?;
        let mut out = Vec::new();
        for (_, t, v) in self.dyn_entries()? {
            if t == DT_NEEDED {
                let s = v as usize;
                if s >= ds.len() {
                    out.push(String::new());
                    continue;
                }
                let e = ds[s..].iter().position(|&c| c == 0).map(|p| s + p).unwrap_or(ds.len());
                out.push(String::from_utf8_lossy(&ds[s..e]).into_owned());
            }
        }
        Ok(out)
    }

    /// `tail` 之后第一个「有内容的东西」的起始偏移。
    pub fn next_data_start(&self, tail: FileOff) -> Result<FileOff, ElfErr> {
        let mut cands: Vec<u64> = vec![self.d.len() as u64];
        if self.shoff.0 != 0 {
            cands.push(self.shoff.0);
        }
        if self.phoff.0 != 0 {
            cands.push(self.phoff.0);
        }
        for s in &self.secs {
            if s.has_data && s.off.0 > tail.0 {
                cands.push(s.off.0);
            }
        }
        for s in self.loads()? {
            if s.off.0 > tail.0 {
                cands.push(s.off.0);
            }
        }
        Ok(FileOff(cands.into_iter().min().unwrap_or(self.d.len() as u64)))
    }

    /// 段间空隙 [(起始偏移, 长度, "A→B")]，只留被 PT_LOAD 覆盖的，按长度降序。
    pub fn gaps(&self, min_len: u64) -> Result<Vec<(FileOff, ByteLen, String)>, ElfErr> {
        let mut real: Vec<&Section> = self.secs.iter().filter(|s| s.has_data).collect();
        real.sort_by_key(|s| s.off.0);
        let mut out = Vec::new();
        for i in 0..real.len().saturating_sub(1) {
            let a = real[i];
            let b = real[i + 1];
            let g0 = a.off.0 + a.size.0;
            let g1 = b.off.0;
            if g1 < g0 || g1 - g0 < min_len {
                continue;
            }
            if !self.load_covers(FileOff(g0), ByteLen(g1 - g0))? {
                continue;
            }
            let na = if a.name.is_empty() { format!("#{}", a.index) } else { a.name.clone() };
            let nb = if b.name.is_empty() { format!("#{}", b.index) } else { b.name.clone() };
            out.push((FileOff(g0), ByteLen(g1 - g0), format!("{na}→{nb}")));
        }
        out.sort_by_key(|(_, l, _)| std::cmp::Reverse(l.0));
        Ok(out)
    }

    // ── 有界读写（Python 的 d[a:b]=… 是静默短读，这里是 Err） ──────

    /// 有界读。
    pub fn read(&self, off: FileOff, n: ByteLen) -> Result<&[u8], ElfErr> {
        let a = off.0 as usize;
        let b = a.checked_add(n.0 as usize).ok_or(ElfErr::Truncated("read"))?;
        self.d.get(a..b).ok_or(ElfErr::Truncated("read"))
    }

    /// 有界写（覆盖式）。越界拒绝。
    pub fn write(&mut self, off: FileOff, bytes: &[u8]) -> Result<(), ElfErr> {
        let a = off.0 as usize;
        let b = a.checked_add(bytes.len()).ok_or(ElfErr::Truncated("write"))?;
        if b > self.d.len() {
            return Err(ElfErr::Truncated("write"));
        }
        self.d[a..b].copy_from_slice(bytes);
        Ok(())
    }

    /// 追加（等价于 Python `d.extend(b'\0'*k)` + 写）。
    pub fn append(&mut self, bytes: &[u8]) -> FileOff {
        let at = self.d.len() as u64;
        self.d.extend_from_slice(bytes);
        FileOff(at)
    }
}

// ─────────────────────────────────────────────────────────────────────
// 单元测试（与 Python 侧对拍前的自检）
// ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// 最小 ELF（与 Python 测试的 build_elf 同形，够 parse + needed）。
    fn tiny_elf() -> Vec<u8> {
        let esz = 16usize;
        let dynstr = b"\0libc.so\0libtest.so\0";
        let ehdr_sz = 64usize;
        let str_off = ehdr_sz;
        let str_sz = dynstr.len();
        let dyn_off = (str_off + str_sz + 7) & !7usize;
        let ents: Vec<(i64, u64)> = vec![
            (1, 1),               // DT_NEEDED -> 1 ("libc.so")
            (5, 0),               // DT_STRTAB（占位）
            (10, str_sz as u64),  // DT_STRSZ
            (14, 11),             // DT_SONAME
            (0, 0), (0, 0), (0, 0),
        ];
        let dyn_sz = ents.len() * esz;
        let shstr = b"\0.dynstr\0.dynamic\0.shstrtab\0";
        let shstr_off = dyn_off + dyn_sz;
        let shdr_off = (shstr_off + shstr.len() + 7) & !7usize;
        let shnum = 4usize;
        let total = shdr_off + shnum * 64;
        let phoff = total;
        let n_ph = 2usize;
        let total = total + n_ph * 56;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[0x28..0x30].copy_from_slice(&(shdr_off as u64).to_le_bytes());
        buf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        buf[0x38..0x3A].copy_from_slice(&(n_ph as u16).to_le_bytes());
        buf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        buf[0x3C..0x3E].copy_from_slice(&(shnum as u16).to_le_bytes());
        buf[0x3E..0x40].copy_from_slice(&3u16.to_le_bytes());
        buf[str_off..str_off + str_sz].copy_from_slice(dynstr);
        // PT_LOAD
        buf[phoff..phoff + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[phoff + 4..phoff + 8].copy_from_slice(&4u32.to_le_bytes());
        buf[phoff + 0x08..phoff + 0x10].copy_from_slice(&0u64.to_le_bytes());
        buf[phoff + 0x10..phoff + 0x18].copy_from_slice(&0u64.to_le_bytes());
        buf[phoff + 0x20..phoff + 0x28].copy_from_slice(&(total as u64).to_le_bytes());
        buf[phoff + 0x28..phoff + 0x30].copy_from_slice(&(total as u64).to_le_bytes());
        // PT_DYNAMIC
        let od = phoff + 56;
        buf[od..od + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[od + 4..od + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[od + 8..od + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[od + 16..od + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[od + 0x20..od + 0x28].copy_from_slice(&(dyn_sz as u64).to_le_bytes());
        buf[od + 0x28..od + 0x30].copy_from_slice(&(dyn_sz as u64).to_le_bytes());
        // dynamic 表
        for (i, (t, v)) in ents.iter().enumerate() {
            let o = dyn_off + i * esz;
            let mut vv = *v;
            if *t == 5 {
                vv = str_off as u64; // DT_STRTAB 占位
            }
            buf[o..o + 8].copy_from_slice(&t.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&vv.to_le_bytes());
        }
        buf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
        // shdr(1)=.dynstr, shdr(2)=.dynamic, shdr(3)=.shstrtab
        let n_dynstr = shstr.windows(8).position(|w| w == b".dynstr\0").unwrap() as u32;
        let n_dyn = shstr.windows(8).position(|w| w == b".dynamic").unwrap() as u32;
        let n_shstr = shstr.windows(9).position(|w| w == b".shstrtab").unwrap() as u32;
        let mut shdr = |i: usize, nameoff: u32, typ: u32, off: usize, sz: usize| {
            let o = shdr_off + i * 64;
            buf[o..o + 4].copy_from_slice(&nameoff.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&typ.to_le_bytes());
            buf[o + 0x10..o + 0x18].copy_from_slice(&(off as u64).to_le_bytes());
            buf[o + 0x18..o + 0x20].copy_from_slice(&(off as u64).to_le_bytes());
            buf[o + 0x20..o + 0x28].copy_from_slice(&(sz as u64).to_le_bytes());
        };
        shdr(1, n_dynstr, 3, str_off, str_sz);
        shdr(2, n_dyn, 6, dyn_off, dyn_sz);
        shdr(3, n_shstr, 3, shstr_off, shstr.len());
        buf
    }

    #[test]
    fn parse_tiny() {
        let e = Elf::parse(tiny_elf()).unwrap();
        assert!(e.is64);
        assert_eq!(e.shnum, 4);
        assert_eq!(e.needed().unwrap(), vec!["libc.so".to_string()]);
        assert!(e.sec_named(".dynstr").is_some());
        assert_eq!(e.loads().unwrap().len(), 1);
        assert_eq!(e.dyn_entries().unwrap().len(), 7);
    }

    #[test]
    fn rejects_non_elf_and_bigendian() {
        assert_eq!(Elf::parse(vec![]).unwrap_err(), ElfErr::NotElf);
        let mut b = tiny_elf();
        b[5] = 2;
        assert_eq!(Elf::parse(b).unwrap_err(), ElfErr::NotLittleEndian);
    }

    #[test]
    fn bounded_write_is_err_not_short_write() {
        let mut e = Elf::parse(tiny_elf()).unwrap();
        let n = e.d.len();
        assert!(e.write(FileOff(n as u64), b"x").is_err());
        assert!(e.read(FileOff(n as u64), ByteLen(1)).is_err());
        assert!(e.write(FileOff(0), b"x").is_ok());
    }

    #[test]
    fn vaddr_offset_roundtrip() {
        let e = Elf::parse(tiny_elf()).unwrap();
        let o = FileOff(16);
        let v = e.vaddr_of(o).unwrap();
        assert_eq!(e.offset_of(v).unwrap(), o);
    }
}

// ─────────────────────────────────────────────────────────────────────
// C ABI（给 inject-needed.py 用 ctypes 调）
//
// 为什么不用 pyo3：pyo3 要 Python.h（交叉构建环境未必有）、产物绑 Python
// 具体版本。ctypes 只要一个普通 cdylib：任何 python3 都能加载，且调用点
// 仍留在 Python 侧（回落容易）。
//
// 约定：
//   · 输出缓冲由调用方分配，Rust 不返回 malloc 内存
//   · 返回 i32 / i64：0 成功 / -1 错误（或语义值，见函数文档）
//   · 句柄是 `*mut ElfHandle`（Python 侧 only 持有指针）
//
// ⚠️⚠️ **按名字写字段的 API**（noxlock 那一套之后补的，本模块独有）：
//   本文件历史上一大 bug 是 `struct.pack_into('<QQ', d, h + 0x30, 0x1000, 0x1000)`
//   —— p_align 只有 8 字节，写 16 字节**盖掉下一个程序头槽的 p_type**，
//   毁掉 `.eh_frame`（2026-12-11 实测 libjnidispatch.so）。
//   这里把 ELF64/ELF32 的偏移全部写死在 **具名字段** 里
//   （`noxin_phdr_set(p, P_ALIGN, 0x1000)`）→ 写错字段名编译不过，
//   写超长由「字段宽度表」在运行期拒绝（返回 -2，不是静默溢出）。
// ─────────────────────────────────────────────────────────────────────

/// 字段 id（给 noxin_set_u64 / noxin_set_u32 / noxin_get_u64 用）
pub const F_P_TYPE: u32 = 1;
pub const F_P_FLAGS: u32 = 2;
pub const F_P_OFFSET: u32 = 3;
pub const F_P_VADDR: u32 = 4;
pub const F_P_PADDR: u32 = 5;
pub const F_P_FILESZ: u32 = 6;
pub const F_P_MEMSZ: u32 = 7;
pub const F_P_ALIGN: u32 = 8;
pub const F_SH_NAME: u32 = 9;
pub const F_SH_TYPE: u32 = 10;
pub const F_SH_ADDR: u32 = 11;
pub const F_SH_OFFSET: u32 = 12;
pub const F_SH_SIZE: u32 = 13;

/// `kind`：1 = 程序头（phdr）字段，2 = 段头（shdr）字段
///
/// 返回该字段在 **ELF64 / ELF32** 下的 (偏移, 字节宽)。坏 kind → None。
fn field_layout(is64: bool, kind: u32, field: u32) -> Option<(u64, u64)> {
    let w = if is64 { 8u64 } else { 4u64 };
    match (kind, field) {
        // ── 程序头 ──
        (1, F_P_TYPE) => Some((0x00, 4)),
        (1, F_P_FLAGS) => Some((if is64 { 0x04 } else { 0x18 }, 4)),
        (1, F_P_OFFSET) => Some((if is64 { 0x08 } else { 0x04 }, w)),
        (1, F_P_VADDR) => Some((if is64 { 0x10 } else { 0x08 }, w)),
        (1, F_P_PADDR) => Some((if is64 { 0x18 } else { 0x0c }, w)),
        (1, F_P_FILESZ) => Some((if is64 { 0x20 } else { 0x10 }, w)),
        (1, F_P_MEMSZ) => Some((if is64 { 0x28 } else { 0x14 }, w)),
        (1, F_P_ALIGN) => Some((if is64 { 0x30 } else { 0x1c }, w)),
        // ── 段头 ──
        (2, F_SH_NAME) => Some((0x00, 4)),
        (2, F_SH_TYPE) => Some((0x04, 4)),
        (2, F_SH_ADDR) => Some((if is64 { 0x10 } else { 0x0c }, w)),
        (2, F_SH_OFFSET) => Some((if is64 { 0x18 } else { 0x10 }, w)),
        (2, F_SH_SIZE) => Some((if is64 { 0x20 } else { 0x14 }, w)),
        _ => None,
    }
}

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

/// 不透明句柄
pub struct ElfHandle {
    elf: Elf,
}

/// 解析 ELF，返回句柄；失败 → null（原因用 noxin_errmsg 取）。
#[no_mangle]
pub unsafe extern "C" fn noxin_open(data: *const u8, len: usize) -> *mut ElfHandle {
    let Some(d) = in_slice(data, len) else {
        return std::ptr::null_mut();
    };
    match Elf::parse(d.to_vec()) {
        Ok(elf) => Box::into_raw(Box::new(ElfHandle { elf })),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn noxin_free(h: *mut ElfHandle) {
    if !h.is_null() {
        drop(Box::from_raw(h));
    }
}

/// 解析失败的原因（NUL 结尾写进 out）。返回 0=没错 / -1=有错已写入。
#[no_mangle]
pub unsafe extern "C" fn noxin_errmsg(
    data: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(d), Some(o)) = (in_slice(data, len), out_slice(out, cap)) else {
        return -1;
    };
    let msg = match Elf::parse(d.to_vec()) {
        Ok(_) => return 0,
        Err(e) => e.to_string(),
    };
    let nb = msg.as_bytes();
    let m = std::cmp::min(nb.len(), cap.saturating_sub(1));
    o[..m].copy_from_slice(&nb[..m]);
    o[m] = 0;
    -1
}

// ── 句柄的标量查询 ───────────────────────────────────────────────────

#[no_mangle]
pub unsafe extern "C" fn noxin_is64(h: *const ElfHandle) -> i32 {
    if h.is_null() { -1 } else { (*h).elf.is64 as i32 }
}
#[no_mangle]
pub unsafe extern "C" fn noxin_esz(h: *const ElfHandle) -> u64 {
    if h.is_null() { 0 } else { (*h).elf.esz }
}
/// [phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx] — 7 个 u64
#[no_mangle]
pub unsafe extern "C" fn noxin_header(h: *const ElfHandle, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let e = &(*h).elf;
    let o = std::slice::from_raw_parts_mut(out, 7);
    o[0] = e.phoff.0;
    o[1] = e.phentsize;
    o[2] = e.phnum;
    o[3] = e.shoff.0;
    o[4] = e.shentsize;
    o[5] = e.shnum;
    o[6] = e.shstrndx;
    0
}

#[no_mangle]
pub unsafe extern "C" fn noxin_shnum(h: *const ElfHandle) -> u64 {
    if h.is_null() { 0 } else { (*h).elf.secs.len() as u64 }
}
#[no_mangle]
pub unsafe extern "C" fn noxin_phnum(h: *const ElfHandle) -> u64 {
    if h.is_null() { 0 } else { (*h).elf.phnum }
}
/// 文件长度
#[no_mangle]
pub unsafe extern "C" fn noxin_filesize(h: *const ElfHandle) -> u64 {
    if h.is_null() { 0 } else { (*h).elf.d.len() as u64 }
}

/// 第 idx 个段头：写 6 个 u64 进 out（hdr, sh_type, addr, off, size, has_data）。
#[no_mangle]
pub unsafe extern "C" fn noxin_shdr(h: *const ElfHandle, idx: u64, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let Some(s) = (&(*h).elf.secs).get(idx as usize) else {
        return -1;
    };
    let o = std::slice::from_raw_parts_mut(out, 6);
    o[0] = s.hdr.0;
    o[1] = s.sh_type as u64;
    o[2] = s.addr.0;
    o[3] = s.off.0;
    o[4] = s.size.0;
    o[5] = s.has_data as u64;
    0
}

/// 第 idx 个段头的段名（NUL 结尾）。返回长度 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxin_shname(
    h: *const ElfHandle,
    idx: u64,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(s) = (&(*h).elf.secs).get(idx as usize) else {
        return -1;
    };
    let nb = s.name.as_bytes();
    if nb.len() + 1 > cap {
        return -1;
    }
    let Some(o) = out_slice(out, cap) else {
        return -1;
    };
    o[..nb.len()].copy_from_slice(nb);
    o[nb.len()] = 0;
    nb.len() as i32
}

/// 按名查段 → idx / -1
#[no_mangle]
pub unsafe extern "C" fn noxin_find(h: *const ElfHandle, name: *const u8, nlen: usize) -> i64 {
    if h.is_null() {
        return -1;
    }
    let Some(nb) = in_slice(name, nlen) else {
        return -1;
    };
    let Ok(ns) = std::str::from_utf8(nb) else {
        return -1;
    };
    match (*h).elf.sec_index(ns) {
        Some(i) => i as i64,
        None => -1,
    }
}

/// 按段类型查 → idx / -1（**只认 has_data 的**，与 Python `sec_by_type` 同）
#[no_mangle]
pub unsafe extern "C" fn noxin_find_type(h: *const ElfHandle, sh_type: u32) -> i64 {
    if h.is_null() {
        return -1;
    }
    match (*h).elf.sec_by_type(sh_type) {
        Some(s) => s.index as i64,
        None => -1,
    }
}

/// 第 idx 个程序头：写 6 个 u64 进 out（hdr, p_type, p_flags, p_off, p_va, p_fsz）+ 第 7 个 p_msz
/// → 写 7 个 u64。
#[no_mangle]
pub unsafe extern "C" fn noxin_phdr(h: *const ElfHandle, idx: u64, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let Ok(segs) = (*h).elf.segments() else {
        return -1;
    };
    let Some(s) = segs.get(idx as usize) else {
        return -1;
    };
    let o = std::slice::from_raw_parts_mut(out, 7);
    o[0] = s.hdr.0;
    o[1] = s.p_type as u64;
    o[2] = s.flags as u64;
    o[3] = s.off.0;
    o[4] = s.va.0;
    o[5] = s.fsz.0;
    o[6] = s.msz.0;
    0
}

/// 第 k 条 `.dynamic`：写 3 个 u64（文件偏移, tag（i64 按位转 u64）, val）。
/// 返回项数（>=0）/-1。
#[no_mangle]
pub unsafe extern "C" fn noxin_dyn(h: *const ElfHandle, k: u64, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let Ok(ents) = (*h).elf.dyn_entries() else {
        return -1;
    };
    let Some((o0, t, v)) = ents.get(k as usize) else {
        return -1;
    };
    let o = std::slice::from_raw_parts_mut(out, 3);
    o[0] = o0.0;
    o[1] = *t as u64;
    o[2] = *v;
    0
}

#[no_mangle]
pub unsafe extern "C" fn noxin_dyncount(h: *const ElfHandle) -> i64 {
    if h.is_null() {
        return -1;
    }
    match (*h).elf.dyn_entries() {
        Ok(v) => v.len() as i64,
        Err(_) => -1,
    }
}

/// `.dynstr` 的 off/size 写 2 个 u64 进 out。0/-1。
#[no_mangle]
pub unsafe extern "C" fn noxin_dynstr_info(h: *const ElfHandle, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let Ok(s) = (*h).elf.dynstr_info() else {
        return -1;
    };
    let o = std::slice::from_raw_parts_mut(out, 2);
    o[0] = s.off.0;
    o[1] = s.size.0;
    0
}

/// `.dynstr` 内容拷进 out（cap 必须 >= 长度）。返回长度 / -1（cap 不够 → -2）。
#[no_mangle]
pub unsafe extern "C" fn noxin_dynstr(h: *const ElfHandle, out: *mut u8, cap: usize) -> i64 {
    if h.is_null() {
        return -1;
    }
    let Ok(v) = (*h).elf.dynstr() else {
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

/// 现有 NEEDED 的字符串（NUL 分隔，写进 out）。返回写入字节数 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxin_needed_list(
    h: *const ElfHandle,
    out: *mut u8,
    cap: usize,
) -> i64 {
    if h.is_null() {
        return -1;
    }
    let Ok(v) = (*h).elf.needed() else {
        return -1;
    };
    let mut buf: Vec<u8> = Vec::new();
    for s in &v {
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    if buf.len() > cap {
        return -2;
    }
    let Some(o) = out_slice(out, buf.len()) else {
        return -1;
    };
    o.copy_from_slice(&buf);
    buf.len() as i64
}

/// 虚址 → 偏移。返回 u64 / `-1`（用 `i64` 返回，-1 表示不在任何 LOAD）。
#[no_mangle]
pub unsafe extern "C" fn noxin_offset_of(h: *const ElfHandle, vaddr: u64) -> i64 {
    if h.is_null() {
        return -1;
    }
    match (*h).elf.offset_of(VirtAddr(vaddr)) {
        Ok(o) => o.0 as i64,
        Err(_) => -1,
    }
}

/// 偏移 → 虚址。
#[no_mangle]
pub unsafe extern "C" fn noxin_vaddr_of(h: *const ElfHandle, off: u64) -> i64 {
    if h.is_null() {
        return -1;
    }
    match (*h).elf.vaddr_of(FileOff(off)) {
        Ok(v) => v.0 as i64,
        Err(_) => -1,
    }
}

/// 区间是否被某条 PT_LOAD 覆盖（1/0/-1）
#[no_mangle]
pub unsafe extern "C" fn noxin_load_covers(h: *const ElfHandle, off: u64, len: u64) -> i32 {
    if h.is_null() {
        return -1;
    }
    match (*h).elf.load_covers(FileOff(off), ByteLen(len)) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// `tail` 之后第一个有内容的偏移。返回 u64，失败返回 u64::MAX。
#[no_mangle]
pub unsafe extern "C" fn noxin_next_data_start(h: *const ElfHandle, tail: u64) -> u64 {
    if h.is_null() {
        return u64::MAX;
    }
    match (*h).elf.next_data_start(FileOff(tail)) {
        Ok(o) => o.0,
        Err(_) => u64::MAX,
    }
}

// ── 有界读写 ─────────────────────────────────────────────────────────

/// 有界读：从 off 读 n 字节进 out。0/-1（越界）。
#[no_mangle]
pub unsafe extern "C" fn noxin_read(
    h: *const ElfHandle,
    off: u64,
    n: u64,
    out: *mut u8,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(o) = out_slice(out, n as usize) else {
        return -1;
    };
    match (*h).elf.read(FileOff(off), ByteLen(n)) {
        Ok(b) => {
            o.copy_from_slice(b);
            0
        }
        Err(_) => -1,
    }
}

/// 有界写（覆盖）。0/-1（越界 = -1，**不是静默短写**）。
#[no_mangle]
pub unsafe extern "C" fn noxin_write(
    h: *mut ElfHandle,
    off: u64,
    data: *const u8,
    n: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(d) = in_slice(data, n) else {
        return -1;
    };
    match (*h).elf.write(FileOff(off), d) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// 追加（0 填充到 `at` 再写 data）。返回实际偏移 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxin_append_zeroed(
    h: *mut ElfHandle,
    at: u64,
    data: *const u8,
    n: usize,
) -> i64 {
    if h.is_null() {
        return -1;
    }
    let e = &mut (*h).elf;
    if at > e.d.len() as u64 {
        let pad = (at - e.d.len() as u64) as usize;
        e.d.resize(e.d.len() + pad, 0);
    }
    let Some(d) = in_slice(data, n) else {
        return -1;
    };
    let pos = e.append(d);
    pos.0 as i64
}

/// 把整个文件拷进 out（cap 必须 >= 文件长度）。0/-1/-2(cap 不够)
#[no_mangle]
pub unsafe extern "C" fn noxin_data(h: *const ElfHandle, out: *mut u8, cap: usize) -> i32 {
    if h.is_null() {
        return -1;
    }
    let d = &(*h).elf.d;
    if cap < d.len() {
        return -2;
    }
    let Some(o) = out_slice(out, d.len()) else {
        return -1;
    };
    o.copy_from_slice(d);
    0
}

/// ⚠️ **按字段名写**：`kind`=1 程序头 / 2 段头，`field` = F_* 常量。
/// `hdr_off` 是该表项在文件里的偏移（`noxin_shdr` / `noxin_phdr` 出来的 hdr）。
///
/// 返回：0 成功 / -2 字段未知（**不猜、不越界写**）/ -1 其他错。
///
/// 这就是「p_align 写 16 字节覆盖下一个程序头槽」那个 bug 的解药：
/// 宽度由 `field_layout` 定死（p_align = 8 字节只能写 8 字节）。
#[no_mangle]
pub unsafe extern "C" fn noxin_set_field(
    h: *mut ElfHandle,
    kind: u32,
    field: u32,
    hdr_off: u64,
    val: u64,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let e = &mut (*h).elf;
    let Some((foff, width)) = field_layout(e.is64, kind, field) else {
        return -2;
    };
    let pos = hdr_off + foff;
    if pos + width > e.d.len() as u64 {
        return -1;
    }
    let p = pos as usize;
    if width == 8 {
        e.d[p..p + 8].copy_from_slice(&val.to_le_bytes());
    } else {
        e.d[p..p + 4].copy_from_slice(&(val as u32).to_le_bytes());
    }
    // 顺手把缓存的 section 字段在内存里同步（否则后续读还是旧值）。
    if kind == 2 {
        if let Some(s) = e.secs.iter_mut().find(|s| s.hdr.0 == hdr_off) {
            match field {
                F_SH_ADDR => s.addr = VirtAddr(val),
                F_SH_OFFSET => s.off = FileOff(val),
                F_SH_SIZE => s.size = ByteLen(val),
                F_SH_TYPE => s.sh_type = val as u32,
                _ => {}
            }
        }
    }
    0
}

/// 读一个字段（同样按名字）。返回 0 / -1 / -2（未知字段）。
#[no_mangle]
pub unsafe extern "C" fn noxin_get_field(
    h: *const ElfHandle,
    kind: u32,
    field: u32,
    hdr_off: u64,
    out: *mut u64,
) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let e = &(*h).elf;
    let Some((foff, width)) = field_layout(e.is64, kind, field) else {
        return -2;
    };
    let pos = hdr_off + foff;
    if pos + width > e.d.len() as u64 {
        return -1;
    }
    let p = pos as usize;
    *out = if width == 8 {
        u64::from_le_bytes(e.d[p..p + 8].try_into().unwrap())
    } else {
        u32::from_le_bytes(e.d[p..p + 4].try_into().unwrap()) as u64
    };
    0
}

/// 写一个 dynamic 项（tag/val）。0/-1。
#[no_mangle]
pub unsafe extern "C" fn noxin_set_dyn(
    h: *mut ElfHandle,
    off: u64,
    tag: i64,
    val: u64,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let e = &mut (*h).elf;
    let p = off as usize;
    if e.is64 {
        if p + 16 > e.d.len() {
            return -1;
        }
        e.d[p..p + 8].copy_from_slice(&tag.to_le_bytes());
        e.d[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
    } else {
        if p + 8 > e.d.len() {
            return -1;
        }
        e.d[p..p + 4].copy_from_slice(&(tag as i32).to_le_bytes());
        e.d[p + 4..p + 8].copy_from_slice(&(val as u32).to_le_bytes());
    }
    0
}

/// 把 `.dynamic` 表的项（tag,val）逐个写进 out（每项 2 个 u64）。
/// 返回项数 / -1（cap 不够 → -2）。
#[no_mangle]
pub unsafe extern "C" fn noxin_dyn_all(h: *const ElfHandle, out: *mut u64, cap_items: usize) -> i64 {
    if h.is_null() {
        return -1;
    }
    let Ok(v) = (*h).elf.dyn_entries() else {
        return -1;
    };
    if v.len() > cap_items {
        return -2;
    }
    let o = std::slice::from_raw_parts_mut(out, v.len() * 2);
    for (i, (_, t, val)) in v.iter().enumerate() {
        o[i * 2] = *t as u64;
        o[i * 2 + 1] = *val;
    }
    v.len() as i64
}
