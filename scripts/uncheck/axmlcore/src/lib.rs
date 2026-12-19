//! axmlcore — `axml_edit.py` 的 Rust 核心：二进制 AXML 的结构读写层。
//!
//! 干什么：Android 二进制 AndroidManifest（AXML）是 chunk 流。
//! 这个 crate 干的是「按字节读写它」——
//!   · 字符串池（UTF-8 / UTF-16 两套长度前缀编码）
//!   · chunk 遍历（type/hsize/size）
//!   · START_ELEMENT 的 ns/name/attrStart/attrSize/attrCount
//!   · 属性数组（每项 20 字节：ns name rawValue size res0 dataType data）
//!
//! 为什么放 Rust（判据沿用 nox 的 noxlock，2026-12-19）：
//!   · Python 的 `data[a:b]` 越界是**静默短读**；这里的读是 `Result`
//!   · `Off(u32)` vs `Len(u32)` 分开的类型（本文件历史上「20 还是 16」
//!     「attrStart 相对谁」这类问题踩过多次 —— 见 axml_edit.py 的注释）
//!   · 字符串池 `serialize()` 要**重算每个字符串的 offset** —— 算错就是
//!     「格式对但语义错」（系统读不出属性 / androguard 解析崩）
//!
//! ⚠️ **只搬「结构层」，不搬改写策略**（set_app_name / add_provider /
//! `_rewrite` 的 resourceId 升序插入、属性插入位置 …… 仍留在 Python）。
//! 那些是业务判断（哪条属性该插第几位），改起来要快。
//!
//! ⚠️ 这是**构建期**工具库（开发机/CI 上跑），不进 APK。

use std::fmt;

// ─────────────────────────────────────────────────────────────────────
// 常量（与 Python 侧同名同值）
// ─────────────────────────────────────────────────────────────────────

pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const RES_XML_TYPE: u16 = 0x0003;
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

/// UTF-8 字符串池的标志位（flags & 0x100）
pub const FLAG_UTF8: u32 = 0x0100;

/// 字符串池头部大小（`_rewrite` 里 `header_size = 28`）
pub const POOL_HEADER_SIZE: u32 = 28;

/// 一条属性的字节数（ns4 name4 raw4 size2 res0 1 type1 data4 = 20）
pub const ATTR_SIZE: u32 = 20;

// ─────────────────────────────────────────────────────────────────────
// 错误
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxmlErr {
    /// 「不是二进制 AXML（头不是 0x0003）」
    NotAxml,
    /// 「chunk 尺寸异常 @0x..: type=.. size=..」
    BadChunk(u32, u16, u32),
    /// 越界读
    OutOfBounds(&'static str),
    /// 「找不到字符串池」
    NoPool,
    /// 「字符串池索引越界」
    BadStringIndex(usize),
    /// 「属性尺寸不是 20」
    BadAttrSize(u32),
    /// 「找不到 <application> 元素」
    NoApplication,
    /// 「字符串池 offset 越界」
    PoolOffOutOfRange,
    /// 「字符串池的 offset 数组越界」
    OffsetTableOob,
    /// 「字符串池数据区越界」
    StringDataOob,
}

impl fmt::Display for AxmlErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AxmlErr::NotAxml => write!(f, "不是二进制 AXML（头不是 0x0003）"),
            AxmlErr::BadChunk(o, t, s) => {
                write!(f, "chunk 尺寸异常 @0x{o:x}: type=0x{t:04x} size={s}")
            }
            AxmlErr::OutOfBounds(w) => write!(f, "越界：{w}"),
            AxmlErr::NoPool => write!(f, "找不到字符串池"),
            AxmlErr::BadStringIndex(i) => write!(f, "字符串池索引越界: {i}"),
            AxmlErr::BadAttrSize(n) => write!(f, "属性尺寸不是 20（实际 {n}），不支持"),
            AxmlErr::NoApplication => write!(f, "找不到 <application> 元素"),
            AxmlErr::PoolOffOutOfRange => write!(f, "字符串池 offset 越界"),
            AxmlErr::OffsetTableOob => write!(f, "字符串池 offset 数组越界"),
            AxmlErr::StringDataOob => write!(f, "字符串池数据区越界"),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// 小工具：小端读
// ─────────────────────────────────────────────────────────────────────

#[inline]
fn u16le(d: &[u8], o: usize) -> Result<u16, AxmlErr> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(AxmlErr::OutOfBounds("u16"))
}
#[inline]
fn u32le(d: &[u8], o: usize) -> Result<u32, AxmlErr> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(AxmlErr::OutOfBounds("u32"))
}

/// 一个 chunk（`iter_chunks` 的产出）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub ctype: u16,
    pub off: u32,
    pub hsize: u16,
    pub size: u32,
}

/// `iter_chunks(data, start=8)`：**从 8 开始**（外层 RES_XML_TYPE 容器占 8 字节）。
///
/// ⚠️ 默认从 8 开始是**必须的**：从 0 开始只看得到那个容器，找不到字符串池。
pub fn iter_chunks(data: &[u8], start: usize) -> Result<Vec<Chunk>, AxmlErr> {
    let mut out = Vec::new();
    let mut off = start;
    let n = data.len();
    while off + 8 <= n {
        let ctype = u16le(data, off)?;
        let hsize = u16le(data, off + 2)?;
        let size = u32le(data, off + 4)?;
        if size < 8 || off + size as usize > n {
            return Err(AxmlErr::BadChunk(off as u32, ctype, size));
        }
        out.push(Chunk { ctype, off: off as u32, hsize, size });
        off += size as usize;
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────
// 字符串池
// ─────────────────────────────────────────────────────────────────────

/// 池的一个字符串（Rust 侧存 `String`；序列化时按 `utf8` 重新编码）。
#[derive(Debug, Clone)]
pub struct StringPool {
    pub off: usize,
    pub utf8: bool,
    pub strcount: u32,
    pub stylecount: u32,
    pub flags: u32,
    pub strstart: u32,
    pub stylestart: u32,
    pub chunk_size: u32,
    pub header_size: u16,
    pub strings: Vec<String>,
    /// 原始 style 区字节（多数 Manifest 为空）
    pub style_data: Vec<u8>,
}

impl StringPool {
    /// 与 Python `StringPool.__init__` 同规则。
    pub fn parse(data: &[u8], off: usize) -> Result<Self, AxmlErr> {
        if off + 28 > data.len() {
            return Err(AxmlErr::PoolOffOutOfRange);
        }
        let _ctype = u16le(data, off)?;
        let hsize = u16le(data, off + 2)?;
        let size = u32le(data, off + 4)?;
        let strcount = u32le(data, off + 8)?;
        let stylecount = u32le(data, off + 12)?;
        let flags = u32le(data, off + 16)?;
        let strstart = u32le(data, off + 20)?;
        let stylestart = u32le(data, off + 24)?;
        let utf8 = flags & FLAG_UTF8 != 0;

        let mut offsets = Vec::with_capacity(strcount as usize);
        for i in 0..strcount as usize {
            let p = off + 28 + i * 4;
            offsets.push(u32le(data, p).map_err(|_| AxmlErr::OffsetTableOob)?);
        }
        let base = off.checked_add(strstart as usize).ok_or(AxmlErr::PoolOffOutOfRange)?;
        let mut strings = Vec::with_capacity(strcount as usize);
        for o in &offsets {
            strings.push(read_string(data, base + *o as usize, utf8)?);
        }
        let style_data = if stylecount != 0 && stylestart != 0 {
            let a = off + stylestart as usize;
            let b = off + size as usize;
            if a <= b && b <= data.len() {
                data[a..b].to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        Ok(StringPool {
            off,
            utf8,
            strcount,
            stylecount,
            flags,
            strstart,
            stylestart,
            chunk_size: size,
            header_size: hsize,
            strings,
            style_data,
        })
    }

    pub fn index_of(&self, s: &str) -> i32 {
        for (i, v) in self.strings.iter().enumerate() {
            if v == s {
                return i as i32;
            }
        }
        -1
    }

    /// 追加字符串，返回索引；已存在直接返回其索引。
    pub fn add(&mut self, s: &str) -> i32 {
        let i = self.index_of(s);
        if i >= 0 {
            return i;
        }
        self.strings.push(s.to_string());
        self.strcount = self.strings.len() as u32;
        (self.strings.len() - 1) as i32
    }

    /// 重新序列化整个池（与 Python `StringPool.serialize` 逐字节一致）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut datas: Vec<Vec<u8>> = Vec::with_capacity(self.strings.len());
        let mut offsets: Vec<u32> = Vec::with_capacity(self.strings.len());
        let mut cur: u32 = 0;
        for s in &self.strings {
            offsets.push(cur);
            let e = encode_string(s, self.utf8);
            cur += e.len() as u32;
            datas.push(e);
        }
        let mut data_blob: Vec<u8> = datas.into_iter().flatten().collect();
        let pad = (4 - (data_blob.len() % 4)) % 4;
        data_blob.extend(std::iter::repeat(0u8).take(pad));

        let mut offsets_blob = Vec::with_capacity(offsets.len() * 4);
        for o in &offsets {
            offsets_blob.extend_from_slice(&o.to_le_bytes());
        }
        let styles_blob = &self.style_data;
        let header_size: u32 = POOL_HEADER_SIZE;
        let strings_start: u32 =
            header_size + offsets_blob.len() as u32 + styles_blob.len() as u32;
        let styles_start: u32 = if styles_blob.is_empty() {
            0
        } else {
            strings_start + data_blob.len() as u32
        };
        let size: u32 = strings_start + data_blob.len() as u32;

        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        out.extend_from_slice(&(header_size as u16).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(self.strcount as u32).to_le_bytes());
        out.extend_from_slice(&(self.stylecount as u32).to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&strings_start.to_le_bytes());
        out.extend_from_slice(&styles_start.to_le_bytes());
        out.extend_from_slice(&offsets_blob);
        out.extend_from_slice(styles_blob);
        out.extend_from_slice(&data_blob);
        out
    }
}

/// 读一条池内字符串（与 Python `_read_string` 同规则）。
fn read_string(data: &[u8], mut p: usize, utf8: bool) -> Result<String, AxmlErr> {
    if p >= data.len() {
        return Err(AxmlErr::StringDataOob);
    }
    if utf8 {
        // utf-16 长度（1 或 2 字节）—— 我们不用它，只用来跳过
        let n = data[p];
        p += if n & 0x80 != 0 { 2 } else { 1 };
        if p >= data.len() {
            return Err(AxmlErr::StringDataOob);
        }
        // utf-8 长度
        let mut n = data[p] as usize;
        if data[p] & 0x80 != 0 {
            if p + 1 >= data.len() {
                return Err(AxmlErr::StringDataOob);
            }
            n = (((data[p] & 0x7F) as usize) << 8) | data[p + 1] as usize;
            p += 2;
        } else {
            p += 1;
        }
        let end = p.checked_add(n).ok_or(AxmlErr::StringDataOob)?;
        let sl = data.get(p..end).ok_or(AxmlErr::StringDataOob)?;
        Ok(String::from_utf8_lossy(sl).into_owned())
    } else {
        let mut n = u16le(data, p)? as usize;
        p += 2;
        if n & 0x8000 != 0 {
            n = ((n & 0x7FFF) << 16) | (u16le(data, p)? as usize);
            p += 2;
        }
        let end = p.checked_add(n * 2).ok_or(AxmlErr::StringDataOob)?;
        let sl = data.get(p..end).ok_or(AxmlErr::StringDataOob)?;
        // UTF-16LE → String
        let mut units = Vec::with_capacity(n);
        let mut i = 0;
        while i + 1 < sl.len() {
            units.push(u16::from_le_bytes([sl[i], sl[i + 1]]));
            i += 2;
        }
        Ok(String::from_utf16_lossy(&units))
    }
}

/// 编码一条池内字符串（与 Python `_encode` 逐字节一致）。
///
/// ⚠️ UTF-8 模式下有**两个长度**：先是「字符数」（utf-16 length），
///    再是「字节数」（utf-8 length）。写反了 = 池解析全错。
pub fn encode_string(s: &str, utf8: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if utf8 {
        let b = s.as_bytes();
        let n_chars = s.chars().count();
        if n_chars > 0x7F {
            out.push(((n_chars & 0xFF) as u8) | 0x80);
            out.push(((n_chars >> 8) & 0xFF) as u8);
        } else {
            out.push(n_chars as u8);
        }
        if b.len() > 0x7F {
            out.push(((b.len() & 0xFF) as u8) | 0x80);
            out.push(((b.len() >> 8) & 0xFF) as u8);
        } else {
            out.push(b.len() as u8);
        }
        out.extend_from_slice(b);
        out.push(0);
    } else {
        let b: Vec<u16> = s.encode_utf16().collect();
        let n = s.chars().count();
        if n > 0x7FFF {
            out.extend_from_slice(&((((n >> 16) | 0x8000) & 0xFFFF) as u16).to_le_bytes());
        } else {
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        for u in b {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    out
}

// ─────────────────────────────────────────────────────────────────────
// START_ELEMENT / 属性
// ─────────────────────────────────────────────────────────────────────

/// 一条属性（`read_attrs` 的产出）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr {
    pub ns: u32,
    pub name: u32,
    pub raw: u32,
    /// `data[p+12]` = `Res_value.size` 的低字节（恒 8）—— axml_edit 的历史读法
    pub vtype: u8,
    pub vdata: u32,
    /// `data[p+15]` = **真正的 dataType**（0x12=BOOLEAN / 0x03=STRING / …）
    /// —— axml-read.py 的 `iter_start_elements` attrs[3] 就是这个
    pub dtype: u8,
}

/// 读一个 START_ELEMENT 的所有属性（与 Python `read_attrs` 同规则）。
///
/// ⚠️ `base = elem_off + hsize + attr_start` —— 是 **hsize + attr_start**，
///   不是 `elem_off + attr_start`（实测：chunk@5064 hsize=16 attrStart=20 →
///   5064+16+20=5100 才对，5064+20=5084 读到 ns=58 是错的）。
pub fn read_attrs(
    data: &[u8],
    elem_off: usize,
    hsize: u16,
    attr_start: u16,
    attr_count: u16,
    attr_size: u16,
) -> Result<Vec<Attr>, AxmlErr> {
    if attr_size != ATTR_SIZE as u16 {
        return Err(AxmlErr::BadAttrSize(attr_size as u32));
    }
    let base = elem_off + hsize as usize + attr_start as usize;
    let mut out = Vec::with_capacity(attr_count as usize);
    for i in 0..attr_count as usize {
        let p = base + i * attr_size as usize;
        let ns = u32le(data, p)?;
        let name = u32le(data, p + 4)?;
        let raw = u32le(data, p + 8)?;
        // ⚠️⚠️ **与 Python 侧逐字节一致**：Python 的 `read_attrs` 写的是
        //    `vtype = data[p + 12]` —— 那是 **size 字段的低字节**（典型的
        //    「读了 12 而不是 15」，但下游 `_attr_value` 等全都按这个语义在用，
        //    所以 Rust 也照抄：`data[p+12]`。
        //    （真正的 dataType 在 p+15 = `res0` 之后那个字节。）
        //    此处**不留 Python 的 bug 名**，只注明「与 Python 一致」。
        let vtype = *data.get(p + 12).ok_or(AxmlErr::OutOfBounds("attr.type"))?;
        let vdata = u32le(data, p + 16)?;
        // 真正的 dataType（Res_value.dataType，在 size(2)+res0(1) 之后的那个字节）
        let dtype = *data.get(p + 15).ok_or(AxmlErr::OutOfBounds("attr.dtype"))?;
        out.push(Attr { ns, name, raw, vtype, vdata, dtype });
    }
    Ok(out)
}

/// START_ELEMENT 的 `(off, hsize, size, attrStart, attrCount, attrSize)`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elem {
    pub off: u32,
    pub hsize: u16,
    pub size: u32,
    pub attr_start: u16,
    pub attr_count: u16,
    pub attr_size: u16,
}

/// 找 `<application>` 的 START_ELEMENT（与 Python `find_application_element` 同）。
pub fn find_application_element(data: &[u8], pool: &StringPool) -> Result<Option<Elem>, AxmlErr> {
    for c in iter_chunks(data, 8)? {
        if c.ctype != RES_XML_START_ELEMENT_TYPE {
            continue;
        }
        let o = c.off as usize;
        let name = u32le(data, o + c.hsize as usize + 4)?;
        let attr_start = u16le(data, o + c.hsize as usize + 8)?;
        let attr_size = u16le(data, o + c.hsize as usize + 10)?;
        let attr_count = u16le(data, o + c.hsize as usize + 12)?;
        let nm = pool
            .strings
            .get(name as usize)
            .ok_or(AxmlErr::BadStringIndex(name as usize))?;
        if nm == "application" {
            return Ok(Some(Elem {
                off: c.off,
                hsize: c.hsize,
                size: c.size,
                attr_start,
                attr_count,
                attr_size,
            }));
        }
    }
    Ok(None)
}

// ─────────────────────────────────────────────────────────────────────
// 单元测试
// ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// 一个最小的 AXML：RES_XML 容器 + 字符串池 + `<application>` START_ELEMENT
    fn tiny_axml() -> Vec<u8> {
        // 池：["", "android", "application", "name"]
        let strs = ["", "android", "application", "name"];
        // 用 utf8 编码手工拼一个池
        let mut offsets = Vec::new();
        let mut data_blob: Vec<u8> = Vec::new();
        for s in strs {
            offsets.push(data_blob.len() as u32);
            data_blob.extend(encode_string(s, true));
        }
        let pad = (4 - data_blob.len() % 4) % 4;
        data_blob.extend(std::iter::repeat(0u8).take(pad));
        let mut pool = Vec::new();
        let strings_start: u32 = 28 + (offsets.len() * 4) as u32;
        let size: u32 = strings_start + data_blob.len() as u32;
        pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
        pool.extend_from_slice(&28u16.to_le_bytes());     // hsize
        pool.extend_from_slice(&size.to_le_bytes());
        pool.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());      // styleCount
        pool.extend_from_slice(&FLAG_UTF8.to_le_bytes()); // flags (utf8)
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());      // stylesStart
        for o in &offsets {
            pool.extend_from_slice(&o.to_le_bytes());
        }
        pool.extend_from_slice(&data_blob);

        // START_ELEMENT: <application>
        // ⚠️ size 必须 = 8(chunk 头) + 8(node 头) + 20(body) —— 不要手写数字。
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes());      // ns
        body.extend_from_slice(&2u32.to_le_bytes());      // name = "application"
        body.extend_from_slice(&20u16.to_le_bytes());     // attrStart
        body.extend_from_slice(&20u16.to_le_bytes());     // attrSize
        body.extend_from_slice(&0u16.to_le_bytes());      // attrCount
        body.extend_from_slice(&0u16.to_le_bytes());      // id
        body.extend_from_slice(&0u16.to_le_bytes());      // class
        body.extend_from_slice(&0u16.to_le_bytes());      // style
        let mut se = Vec::new();
        se.extend_from_slice(&0x0102u16.to_le_bytes());   // type
        se.extend_from_slice(&16u16.to_le_bytes());       // hsize（含 node 头）
        se.extend_from_slice(&((8 + 8 + body.len()) as u32).to_le_bytes());
        se.extend_from_slice(&0u32.to_le_bytes());        // lineNumber
        se.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // comment
        se.extend_from_slice(&body);

        let mut out = Vec::new();
        let total: u32 = 8 + pool.len() as u32 + se.len() as u32;
        out.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&pool);
        out.extend_from_slice(&se);
        out
    }

    #[test]
    fn chunks_and_pool() {
        let d = tiny_axml();
        let cs = iter_chunks(&d, 8).unwrap();
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0].ctype, RES_STRING_POOL_TYPE);
        assert_eq!(cs[1].ctype, RES_XML_START_ELEMENT_TYPE);
        let p = StringPool::parse(&d, cs[0].off as usize).unwrap();
        assert_eq!(p.strings, vec!["", "android", "application", "name"]);
        assert!(p.utf8);
        assert_eq!(p.index_of("application"), 2);
        assert_eq!(p.index_of("nope"), -1);
    }

    #[test]
    fn serialize_roundtrips() {
        let d = tiny_axml();
        let cs = iter_chunks(&d, 8).unwrap();
        let p = StringPool::parse(&d, cs[0].off as usize).unwrap();
        let s = p.serialize();
        let p2 = StringPool::parse(&s, 0).unwrap();
        assert_eq!(p.strings, p2.strings);
        // 原池就是 serialize 出来的，应当逐字节相同
        let orig = &d[cs[0].off as usize..cs[0].off as usize + cs[0].size as usize];
        assert_eq!(s, orig.to_vec());
    }

    #[test]
    fn add_and_find_application() {
        let d = tiny_axml();
        let cs = iter_chunks(&d, 8).unwrap();
        let mut p = StringPool::parse(&d, cs[0].off as usize).unwrap();
        let idx = p.add("com.example.FakeApp");
        assert_eq!(idx, 4);
        assert_eq!(p.add("name"), 3); // 已存在 → 返回原索引
        let el = find_application_element(&d, &p).unwrap().unwrap();
        assert_eq!(el.attr_size, 20);
        assert_eq!(el.attr_count, 0);
    }

    #[test]
    fn utf16_pool_roundtrip() {
        // utf-16 模式：encode 后自身 parse 能解回
        let s = "application";
        let b = encode_string(s, false);
        let mut blob = Vec::new();
        blob.extend_from_slice(&b);
        blob.extend(std::iter::repeat(0u8).take((4 - blob.len() % 4) % 4));
        // 手工包一个池
        let mut pool = Vec::new();
        let start: u32 = 28 + 4;
        pool.extend_from_slice(&0x0001u16.to_le_bytes());
        pool.extend_from_slice(&28u16.to_le_bytes());
        pool.extend_from_slice(&(start + blob.len() as u32).to_le_bytes());
        pool.extend_from_slice(&1u32.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // flags: 无 0x100 → utf16
        pool.extend_from_slice(&start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&blob);
        let p = StringPool::parse(&pool, 0).unwrap();
        assert!(!p.utf8);
        assert_eq!(p.strings, vec![s]);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(iter_chunks(&[0u8; 4], 8).is_err() || iter_chunks(&[0u8; 4], 8).unwrap().is_empty());
        // chunk size 0 → 异常
        let bad = vec![0u8; 16];
        assert!(matches!(iter_chunks(&bad, 8), Err(AxmlErr::BadChunk(..))));
    }
}

// ─────────────────────────────────────────────────────────────────────
// C ABI（给 axml_edit.py 用 ctypes 调）
//
// 为什么不用 pyo3：pyo3 要 Python.h（交叉构建环境未必有）、产物绑 Python
// 具体版本。ctypes 只要一个普通 cdylib：任何 python3 都能加载。
//
// 约定：
//   · 输出缓冲由调用方分配（Rust 不返回 malloc 内存）
//   · 返回 i32/i64：0 成功 / -1 错误（语义值见各函数文档）
//   · 句柄是 `*mut PoolHandle`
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

/// 不透明句柄：字符串池 + 它所在的 `off`。
pub struct PoolHandle {
    pool: StringPool,
}

/// 读一段 AXML 的指定偏移处的字符串池。失败 → null。
#[no_mangle]
pub unsafe extern "C" fn axn_pool_open(
    data: *const u8,
    len: usize,
    off: usize,
) -> *mut PoolHandle {
    let Some(d) = in_slice(data, len) else {
        return std::ptr::null_mut();
    };
    match StringPool::parse(d, off) {
        Ok(p) => Box::into_raw(Box::new(PoolHandle { pool: p })),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn axn_pool_free(h: *mut PoolHandle) {
    if !h.is_null() {
        drop(Box::from_raw(h));
    }
}

/// 解析失败原因（NUL 结尾写进 out）。返回 0=没错 / -1=有错已写入。
#[no_mangle]
pub unsafe extern "C" fn axn_pool_errmsg(
    data: *const u8,
    len: usize,
    off: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(d), Some(o)) = (in_slice(data, len), out_slice(out, cap)) else {
        return -1;
    };
    let msg = match StringPool::parse(d, off) {
        Ok(_) => return 0,
        Err(e) => e.to_string(),
    };
    let nb = msg.as_bytes();
    let m = std::cmp::min(nb.len(), cap.saturating_sub(1));
    o[..m].copy_from_slice(&nb[..m]);
    o[m] = 0;
    -1
}

/// [utf8, strcount, stylecount, flags, strstart, stylestart, chunk_size, header_size] — 8 个 u64
#[no_mangle]
pub unsafe extern "C" fn axn_pool_header(h: *const PoolHandle, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let p = &(*h).pool;
    let o = std::slice::from_raw_parts_mut(out, 8);
    o[0] = p.utf8 as u64;
    o[1] = p.strcount as u64;
    o[2] = p.stylecount as u64;
    o[3] = p.flags as u64;
    o[4] = p.strstart as u64;
    o[5] = p.stylestart as u64;
    o[6] = p.chunk_size as u64;
    o[7] = p.header_size as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn axn_pool_count(h: *const PoolHandle) -> u64 {
    if h.is_null() {
        0
    } else {
        (*h).pool.strings.len() as u64
    }
}

/// 第 i 个字符串（NUL 结尾）写进 out。返回字节数 / -1（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn axn_pool_get(
    h: *const PoolHandle,
    i: u64,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(s) = (&(*h).pool.strings).get(i as usize) else {
        return -1;
    };
    let nb = s.as_bytes();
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

/// 按内容查索引（-1 = 没有）。
#[no_mangle]
pub unsafe extern "C" fn axn_pool_index_of(
    h: *const PoolHandle,
    s: *const u8,
    slen: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(sb) = in_slice(s, slen) else {
        return -1;
    };
    let Ok(ss) = std::str::from_utf8(sb) else {
        return -1;
    };
    (*h).pool.index_of(ss)
}

/// 追加一个字符串，返回它在新池里的索引。
#[no_mangle]
pub unsafe extern "C" fn axn_pool_add(
    h: *mut PoolHandle,
    s: *const u8,
    slen: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(sb) = in_slice(s, slen) else {
        return -1;
    };
    let Ok(ss) = std::str::from_utf8(sb) else {
        return -1;
    };
    (*h).pool.add(ss)
}

/// 序列化整个池。返回长度 / -1 / -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn axn_pool_serialize(
    h: *const PoolHandle,
    out: *mut u8,
    cap: usize,
) -> i64 {
    if h.is_null() {
        return -1;
    }
    let blob = (*h).pool.serialize();
    if blob.len() > cap {
        return -2;
    }
    let Some(o) = out_slice(out, blob.len()) else {
        return -1;
    };
    o.copy_from_slice(&blob);
    blob.len() as i64
}

/// chunk 遍历：填 out（每个 chunk 4 个 u64：[type, off, hsize, size]）。
/// 返回 chunk 数 / -1 / -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn axn_iter_chunks(
    data: *const u8,
    len: usize,
    start: usize,
    out: *mut u64,
    cap_chunks: usize,
) -> i64 {
    let Some(d) = in_slice(data, len) else {
        return -1;
    };
    let Ok(cs) = iter_chunks(d, start) else {
        return -1;
    };
    if cs.len() > cap_chunks {
        return -2;
    }
    if cs.is_empty() {
        return 0;
    }
    if out.is_null() {
        return -1;
    }
    let o = std::slice::from_raw_parts_mut(out, cs.len() * 4);
    for (i, c) in cs.iter().enumerate() {
        o[i * 4] = c.ctype as u64;
        o[i * 4 + 1] = c.off as u64;
        o[i * 4 + 2] = c.hsize as u64;
        o[i * 4 + 3] = c.size as u64;
    }
    cs.len() as i64
}

/// 读一个 START_ELEMENT 的属性数组：
/// 每项 6 个 u64 → [ns, name, raw, vtype, vdata, dtype]。
/// 返回属性数 / -1（错误）/ -2（cap 不够）。
///
/// ⚠️ 2026-12-19（候选① `axml-read.py` 要接进来时发现的语义分歧）：
///   `vtype` = `data[p+12]`（`Res_value.size` 的低字节，**恒为 8**）——
///            这是 `axml_edit.py` 的历史读法，本仓库两个模块都在按它用。
///   `dtype` = `data[p+15]`（**真正的 dataType**：0x12=BOOLEAN / 0x03=STRING）
///            —— `axml-read.py` 的 `iter_start_elements` 返回的 attrs[3] 就是它，
///            而 `set_boolean_attr()` 会**校验 attr type == 0x12**。
///   两者不同（实测样本 apk 70 个元素里 61 个不一致）→ 所以不能改 `vtype`
///   （会打断 axml_edit 的全部读法），只能**加一列** dtype。
#[no_mangle]
pub unsafe extern "C" fn axn_read_attrs(
    data: *const u8,
    len: usize,
    elem_off: usize,
    hsize: u16,
    attr_start: u16,
    attr_count: u16,
    attr_size: u16,
    out: *mut u64,
    cap_attrs: usize,
) -> i64 {
    let Some(d) = in_slice(data, len) else {
        return -1;
    };
    let Ok(attrs) = read_attrs(d, elem_off, hsize, attr_start, attr_count, attr_size)
    else {
        return -1;
    };
    if attrs.len() > cap_attrs {
        return -2;
    }
    if attrs.is_empty() {
        return 0;
    }
    let o = std::slice::from_raw_parts_mut(out, attrs.len() * 6);
    for (i, a) in attrs.iter().enumerate() {
        o[i * 6] = a.ns as u64;
        o[i * 6 + 1] = a.name as u64;
        o[i * 6 + 2] = a.raw as u64;
        o[i * 6 + 3] = a.vtype as u64;
        o[i * 6 + 4] = a.vdata as u64;
        o[i * 6 + 5] = a.dtype as u64;
    }
    attrs.len() as i64
}

/// 找 <application> START_ELEMENT：写 6 个 u64 → [off, hsize, size, attrStart, attrCount, attrSize]。
/// 返回 1 找到 / 0 没有 / -1 错误。
#[no_mangle]
pub unsafe extern "C" fn axn_find_application(
    data: *const u8,
    len: usize,
    pool_h: *const PoolHandle,
    out: *mut u64,
) -> i32 {
    let Some(d) = in_slice(data, len) else {
        return -1;
    };
    if pool_h.is_null() || out.is_null() {
        return -1;
    }
    match find_application_element(d, &(*pool_h).pool) {
        Ok(Some(e)) => {
            let o = std::slice::from_raw_parts_mut(out, 6);
            o[0] = e.off as u64;
            o[1] = e.hsize as u64;
            o[2] = e.size as u64;
            o[3] = e.attr_start as u64;
            o[4] = e.attr_count as u64;
            o[5] = e.attr_size as u64;
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}

/// 编码一个字符串（供校验池编码用）。返回长度 / -1 / -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn axn_encode_string(
    s: *const u8,
    slen: usize,
    utf8: i32,
    out: *mut u8,
    cap: usize,
) -> i64 {
    let Some(sb) = in_slice(s, slen) else {
        return -1;
    };
    let Ok(ss) = std::str::from_utf8(sb) else {
        return -1;
    };
    let b = encode_string(ss, utf8 != 0);
    if b.len() > cap {
        return -2;
    }
    let Some(o) = out_slice(out, b.len()) else {
        return -1;
    };
    o.copy_from_slice(&b);
    b.len() as i64
}
