#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apk-signing.py — APK 签名块解析的单一真相（2026-12-13）

═══════════════════════════════════════════════════════════════════════
覆盖什么
═══════════════════════════════════════════════════════════════════════
    · APK Signing Block 定位（EOCD → 中央目录 → block magic → size）
    · v2/v3 签名块的 ID-value pair 遍历（v3 优先，回退 v2）
    · signer 结构的嵌套长度前缀解析（signers → signer → signed_data
      → digests / certificates → 第一张证书 DER）
    · 可选：v1 兜底（从 META-INF/*.RSA|DSA|EC 解析 PKCS#7 取证书）

═══════════════════════════════════════════════════════════════════════
为什么抽出（用户：「抽成一个强大可复用的模块」）
═══════════════════════════════════════════════════════════════════════
`guard/hash/extract-cert-fp.py` 和 `uncheck/inject.py` 各写一份完全相同的
嵌套解析链（行级扫描测到 3 个重复块）。而这条链的**格式是 APK Signature
Scheme v2/v3 规范固定的**，与业务无关 —— 换个调用方答案完全一样。

═══════════════════════════════════════════════════════════════════════
设计约束（同 manifest.py：可复用而非搬代码）
═══════════════════════════════════════════════════════════════════════
① **零第三方依赖** —— 纯 stdlib（struct only）
② **输入收敛**：接受 APK 路径或已读好的 bytes
③ **输出纯数据**：只给 DER bytes，不说「该不该信任它」
④ **v1 兜底是开关**：构建期不需要（输入包必然 v2/v3 签名），
   运行时需要（用户送来的包可能是 v1-only）。默认关 ——
   默认关掉意味着「不静默做额外工作」，调用方明确要才开。

═══════════════════════════════════════════════════════════════════════
API
═══════════════════════════════════════════════════════════════════════
    find_signing_block(data)                → (block_start, size_total, pairs_end) 或 None
    iter_id_value_pairs(data, block_start, pairs_end) → (block_id, value_bytes) 迭代
    read_len_prefixed(buf, off)             → (content, next_off)
    parse_signer_certs(block_value)         → [DER, ...]   解析一条 block 的全部证书
    first_cert_der(block_value)             → DER 或 None
    extract_apk_cert(data_or_path, v1_fallback=False) → DER

═══════════════════════════════════════════════════════════════════════
⚠️ 已知边界（如实）
═══════════════════════════════════════════════════════════════════════
· **zip64 不支持**（cd_off = 0xFFFFFFFF 时报错）—— 真实 APK 不会用 zip64
  （Android 要求 zip32），但工具生成的畸形包可能出现。
· **v4 不支持**（.idsig 独立文件，不在 APK 内）。
· 只取**第一张**证书 —— 多签名者时其余被忽略。这是原实现的既有行为，
  改它会改变指纹计算结果（会与已发布的 so 内的标准答案不一致）。
"""
import struct

# APK Signing Block 的尾部魔数（16 字节，位于中央目录前）
SIG_BLOCK_MAGIC = b'APK Sig Block 42'

# 签名方案块 ID（APK Signature Scheme v2/v3 规范）
V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0

EOCD_SIG = b'PK\x05\x06'
EOCD_MIN_SIZE = 22


class SigningBlockError(ValueError):
    """签名块结构异常。继承 ValueError，调用方可用旧写的 except 兼容。"""


def find_eocd(data):
    """定位 EOCD。与 zip-format.find_eocd 同算法（此处内联以免多一层依赖）。"""
    n = len(data)
    if n < EOCD_MIN_SIZE:
        return None
    lo = max(0, n - EOCD_MIN_SIZE - 0xFFFF)
    pos = n - EOCD_MIN_SIZE
    while pos >= lo:
        pos = data.rfind(EOCD_SIG, lo, pos + 4)
        if pos < 0:
            return None
        if pos + EOCD_MIN_SIZE > n:
            pos -= 1
            continue
        comment_len = struct.unpack('<H', data[pos + 20:pos + 22])[0]
        if pos + EOCD_MIN_SIZE + comment_len == n:
            return pos
        pos -= 1
    return None


def find_signing_block(data):
    """定位 APK Signing Block。

    Returns:
        (block_start, size_total, pairs_end) 或 None（无签名块）

    Raises:
        SigningBlockError: 结构异常（zip64 / 偏移越界 / 大小不符）

    布局（从中央目录往前）：
        [pairs ...][size_total(8)][magic(16)]  ← 紧贴 central directory
        block_start = cd_off - 8 - size_total
        pairs 区间 = [block_start+8, cd_off-24)
    """
    eocd = find_eocd(data)
    if eocd is None:
        raise SigningBlockError('找不到 EOCD')
    cd_off = struct.unpack_from('<I', data, eocd + 16)[0]
    if cd_off in (0, 0xFFFFFFFF):
        raise SigningBlockError('ZIP 为空或 zip64（不支持）')
    if cd_off < 32 or cd_off > len(data):
        raise SigningBlockError('central directory 偏移异常')

    if data[cd_off - 16:cd_off] != SIG_BLOCK_MAGIC:
        return None

    size_total = struct.unpack_from('<Q', data, cd_off - 24)[0]
    if size_total + 8 > cd_off:
        raise SigningBlockError('Signing Block 大小异常')
    block_start = cd_off - 8 - size_total
    # 注：AOSP 建议头部 size-payload = size_total - 24，但部分签名工具
    # 两个字段写相同值，故不做强校验，块定位以尾部 size_total 为准。
    pairs_end = cd_off - 24
    return (block_start, size_total, pairs_end)


def iter_id_value_pairs(data, block_start, pairs_end):
    """遍历 Signing Block 里的 ID-value pairs，产出 (block_id, value_bytes)。"""
    pos = block_start + 8               # 跳过头部 size-payload
    while pos + 12 <= pairs_end:
        pair_len = struct.unpack_from('<Q', data, pos)[0]   # 含 id(4)+value
        block_id = struct.unpack_from('<I', data, pos + 8)[0]
        if pair_len < 4 or pos + 8 + pair_len > pairs_end:
            return
        yield (block_id, data[pos + 12: pos + 8 + pair_len])
        pos += 8 + pair_len


def read_len_prefixed(buf, off):
    """读一个 uint32-LE 长度前缀的字段，返回 (内容, 下一偏移)。

    APK Signature Scheme v2/v3 的 signer 结构是**层层嵌套的长度前缀**：
        signers        = length-prefixed sequence of signer
        signer         = signed data | signatures | public key
        signed data    = digests | certificates | additional attributes
        certificates   = length-prefixed sequence of X.509 DER

    Raises:
        SigningBlockError: 越界或长度异常
    """
    if off + 4 > len(buf):
        raise SigningBlockError('signer 结构越界')
    n = struct.unpack_from('<I', buf, off)[0]
    off += 4
    if off + n > len(buf):
        raise SigningBlockError('signer 结构长度异常')
    return buf[off:off + n], off + n


def parse_signer_certs(block_value):
    """解析一条 v2/v3 签名块，返回其中的证书 DER 列表。

    沿嵌套链一层层剥：
        block_value → signers → signer(第1个) → signed_data
                    → digests(跳过) → certificates → [cert...]

    多签名者时只解析**第一个** signer（与历史实现一致 ——
    改它会改变指纹，进而与已发布 so 里的标准答案不一致）。
    """
    # ⚠️ 这里**不能** catch 结构异常并返回空列表（2026-12-13 实测退化）：
    #    signer 结构截断时（长度字段声称比实际长），原实现报
    #    「signer 结构长度异常」，而 catch 成空列表后会报「证书为空」——
    #    错误归因变模糊，排障时看不出是"结构坏了"还是"证书真的空"。
    #    test-extract-cert-fp.py 的 E8 就是钉这条的。
    #    所以让 SigningBlockError 向上冒，由调用方统一包装。
    signers, _ = read_len_prefixed(block_value, 0)
    first_signer, _ = read_len_prefixed(signers, 0)
    signed_data, _ = read_len_prefixed(first_signer, 0)
    _digests, off = read_len_prefixed(signed_data, 0)
    certs, off = read_len_prefixed(signed_data, off)

    out = []

    # certificates 是一个 length-prefixed 序列：逐个剥
    pos = 0
    while pos < len(certs):
        try:
            der, pos = read_len_prefixed(certs, pos)
        except SigningBlockError:
            break
        if der:
            out.append(der)
    return out


def first_cert_der(block_value):
    """取第一条签名块里的第一张证书 DER。没有返回 None。"""
    certs = parse_signer_certs(block_value)
    return certs[0] if certs else None


def extract_apk_cert(apk, v1_fallback=False):
    """从 APK 提取第一张签名证书 DER。

    Args:
        apk:          APK 路径（str）或已读好的 bytes
        v1_fallback:  True 时，若无 Signing Block 则从 META-INF 解析
                      PKCS#7 取证书（v1 签名）。
                      **默认 False** —— 构建期不需要（输入包必然 v2/v3 签名），
                      运行时才需要（用户送来的包可能是 v1-only）。
                      默认关意味着「不静默做额外工作」。

    Raises:
        SigningBlockError / ValueError: 无法提取
    """
    if isinstance(apk, (bytes, bytearray)):
        data = bytes(apk)
        path = None
    else:
        path = apk
        with open(apk, 'rb') as f:
            data = f.read()

    located = find_signing_block(data)
    if located is None:
        if v1_fallback and path is not None:
            der = extract_v1_cert(path)
            if der is not None:
                return der
        raise SigningBlockError(
            '未找到 APK Signing Block（无 v2/v3 签名）'
            + ('，且 META-INF 里也没有可解析的 v1 证书' if v1_fallback else ''))

    block_start, _size_total, pairs_end = located
    chosen = None
    for block_id, value in iter_id_value_pairs(data, block_start, pairs_end):
        if block_id in (V2_BLOCK_ID, V3_BLOCK_ID):
            chosen = value
            if block_id == V3_BLOCK_ID:
                break                   # v3 优先
    if chosen is None:
        raise SigningBlockError('Signing Block 里没有 v2/v3 签名数据')

    der = first_cert_der(chosen)
    if der is None:
        raise SigningBlockError('证书为空')
    return der


# ── v1 兜底（从 META-INF 的 PKCS#7 里取证书）──────────────────────────
#
# ⚠️ 这是**可选**能力，只在 v1_fallback=True 且无 Signing Block 时调用。
#
# 实现来源（2026-12-13）：从 `uncheck/inject.py` 的 `_extract_cert_from_v1`
# 提取 —— 那份是**严格 TLV 解析**，比"扫描找像证书的 SEQUENCE"可靠得多。
# 我最初自己写了个粗糙版（在 DER 字节里找 0x30 SEQUENCE），实测不可靠，
# 已废弃。这里用的是经过真机验证的实现 + 它的两条踩坑注释。
#
# PKCS#7 结构（RFC 2315）：
#   ContentInfo ::= SEQUENCE {
#     contentType OID,                      -- 1.2.840.113549.1.7.2 (signedData)
#     content [0] EXPLICIT {
#       SignedData ::= SEQUENCE {
#         version INTEGER,
#         digestAlgorithms SET,
#         contentInfo SEQUENCE,
#         certificates [0] IMPLICIT {       -- ← 证书在这里（一串 SEQUENCE）
#           Certificate ::= SEQUENCE { ... }
#         },
#       }
#     }
#   }
#
# ⚠️ 两个容易搞错的点（都实际踩过）：
#   ① `_tlv` 返回的第四个值是 **header + content 总长**，
#      内容起点 = 元组第 2 项（不是拿 header 当偏移）
#   ② `[0] EXPLICIT` 里面还有一层 SignedData SEQUENCE，不能漏

def _tlv(buf, off):
    """读一个 DER TLV → (tag, content_start, content_len, total_len) 或 None。"""
    if off + 2 > len(buf):
        return None
    tag = buf[off]
    l = buf[off + 1]
    if l < 0x80:
        hdr_len, clen = 2, l
    elif l == 0x81:
        if off + 3 > len(buf):
            return None
        hdr_len, clen = 3, buf[off + 2]
    elif l == 0x82:
        if off + 4 > len(buf):
            return None
        hdr_len, clen = 4, (buf[off + 2] << 8) | buf[off + 3]
    elif l == 0x83:
        if off + 5 > len(buf):
            return None
        hdr_len, clen = 5, ((buf[off + 2] << 16) | (buf[off + 3] << 8)
                            | buf[off + 4])
    else:
        return None
    cstart = off + hdr_len
    if cstart + clen > len(buf):
        return None
    return tag, cstart, clen, hdr_len + clen


def parse_pkcs7_cert(blob):
    """从 PKCS#7 SignedData 里取第一张证书 DER。失败返回 None。"""
    t = _tlv(blob, 0)
    if not t or t[0] != 0x30:              # ContentInfo SEQUENCE
        return None
    pos = t[1]

    t2 = _tlv(blob, pos)                    # contentType OID
    if not t2 or t2[0] != 0x06:
        return None
    pos += t2[3]

    t3 = _tlv(blob, pos)                    # content [0] EXPLICIT
    if not t3 or t3[0] != 0xA0:
        return None
    pos = t3[1]

    t4 = _tlv(blob, pos)                    # SignedData SEQUENCE
    if not t4 or t4[0] != 0x30:
        return None
    pos = t4[1]

    # 跳过 version(INTEGER) / digestAlgorithms(SET) / contentInfo(SEQUENCE)
    for _ in range(3):
        tt = _tlv(blob, pos)
        if not tt:
            return None
        pos += tt[3]

    tc = _tlv(blob, pos)                    # certificates [0] IMPLICIT
    if not tc or tc[0] != 0xA0:
        return None

    first = _tlv(blob, tc[1])               # 第一张 Certificate SEQUENCE
    if not first or first[0] != 0x30:
        return None

    cert_start = first[1] - (first[3] - first[2])
    return blob[cert_start:cert_start + first[3]]


def extract_v1_cert(apk_path):
    """从 v1 签名（META-INF/*.RSA|DSA|EC）里提取第一张证书 DER。

    返回 DER bytes 或 None（找不到）。纯 stdlib，不依赖 openssl
    （Termux 上未必有）。
    """
    import zipfile
    try:
        with zipfile.ZipFile(apk_path) as z:
            cands = [n for n in z.namelist()
                     if n.startswith('META-INF/')
                     and n.upper().endswith(('.RSA', '.DSA', '.EC'))]
            if not cands:
                return None
            blob = z.read(sorted(cands)[0])
    except Exception:
        return None
    return parse_pkcs7_cert(blob)
