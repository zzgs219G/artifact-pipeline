//! 字节读取 / LEB128 / MUTF-8 / 校验和等底层工具（纯函数，零 panic 边界由调用方与总入口兜底）。

pub(crate) fn ru16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
pub(crate) fn ru32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
pub(crate) fn wu32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
pub(crate) fn align_up(x: usize, a: usize) -> usize { if a <= 1 || x % a == 0 { x } else { x + (a - x % a) } }
pub(crate) fn read_uleb(b: &[u8], p: usize) -> Result<(u32, usize), String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    let mut q = p;
    loop {
        if q >= b.len() { return Err("uleb 越界".into()); }
        let byte = b[q];
        q += 1;
        result |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 { return Ok((result, q)); }
        shift += 7;
        if shift > 35 { return Err("uleb 过长".into()); }
    }
}
pub(crate) fn read_sleb(b: &[u8], p: usize) -> Result<(i32, usize), String> {
    let mut result = 0i32;
    let mut shift = 0u32;
    let mut q = p;
    loop {
        if q >= b.len() { return Err("sleb 越界".into()); }
        let byte = b[q];
        q += 1;
        result |= ((byte & 0x7f) as i32) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 32 && (byte & 0x40) != 0 { result |= !0 << shift; }
            return Ok((result, q));
        }
        if shift > 35 { return Err("sleb 过长".into()); }
    }
}
pub(crate) fn write_uleb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}

pub(crate) fn decode_mutf8(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let a = bytes[i];
        if a == 0 { break; }
        if a < 0x80 { out.push(a as char); i += 1; }
        else if a & 0xe0 == 0xc0 && i + 1 < bytes.len() {
            let b = bytes[i + 1];
            let cp = (((a & 0x1f) as u32) << 6) | ((b & 0x3f) as u32);
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            i += 2;
        } else if a & 0xf0 == 0xe0 && i + 2 < bytes.len() {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let cp = (((a & 0x0f) as u32) << 12) | (((b & 0x3f) as u32) << 6) | ((c & 0x3f) as u32);
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            i += 3;
        } else {
            out.push('\u{fffd}');
            i += 1;
        }
    }
    out
}

pub(crate) fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in s.as_bytes() { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}


pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 { w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1); }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d; d = c; c = b.rotate_left(30); b = a; a = temp;
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b); h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d); h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 { out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}
pub(crate) fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32; let mut b = 0u32;
    for &x in data { a = (a + x as u32) % 65521; b = (b + a) % 65521; }
    (b << 16) | a
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb_roundtrip_and_malformed() {
        for v in [0u32, 1, 127, 128, 624_485, u32::MAX] {
            let mut b = Vec::new();
            write_uleb(&mut b, v);
            let (rv, p) = read_uleb(&b, 0).unwrap();
            assert_eq!(rv, v);
            assert_eq!(p, b.len());
        }
        assert!(read_uleb(&[0x80], 0).is_err());
        assert!(read_uleb(&[], 0).is_err());
    }

    #[test]
    fn mutf8_decodes_ascii_unicode_and_mutf8_null() {
        assert_eq!(decode_mutf8(b"abc"), "abc");
        assert_eq!(decode_mutf8(&[0xe4, 0xb8, 0xad]), "中");
        assert_eq!(decode_mutf8(&[0xc0, 0x80]), "\0");
        assert_eq!(decode_mutf8(b"ok\0rest"), "ok");
    }

    #[test]
    fn hashes_match_known_vectors() {
        let d = sha1(b"abc");
        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(adler32(b"Wikipedia"), 0x11E60398);
    }

    #[test]
    fn align_up_works() {
        assert_eq!(align_up(0, 4), 0);
        assert_eq!(align_up(1, 4), 4);
        assert_eq!(align_up(4, 4), 4);
        assert_eq!(align_up(5, 1), 5);
    }
}
