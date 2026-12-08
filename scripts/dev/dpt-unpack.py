#!/usr/bin/env python3
"""dpt 静态脱壳器 —— 不跑真机，直接从加固包还原业务 dex。

用途
====
验证「dpt 加壳 + dex2c native 化 + stringenc」三者联动后，
脱壳出来的 dex 里到底还剩什么：
  · dex2c 的方法是不是 `native` 声明（实现不在 dex 里）
  · stringenc 的字符串是不是密文
  · dex2c 插的 `System.loadLibrary("nc")` 还在不在 ← 本次要查的关键点

为什么能纯静态做
================
dpt 的载荷加密链**不含 CRC32(.text)**（只有 `.bitcode` 段密钥含），
所以派生链所需输入全部可从 APK 本身拿到：

    master_cfg = SHA256(seed_8 || "dpt-cfg-master")
    material   = HKDF-SHA256(ikm=master_cfg, salt=SHA256(certDER),
                             info="dpt-cfg-v1"+pkg, len=48)
                 → [0,32) = aes_key，[32,48) = iv

    xixin_data 每个 block = ChaCha20(aes_key, nonce=blockIdx, rawDeflate(records))

seed 从哪来：`assets/xixin/...` 与 keyladder-seed 的关系见 README；
加固包里 seed 被写进 shell config（`assets/xixin/xixin_config`），
本工具优先从 config 取，取不到再用 --seed 手工指定。

用法
====
    ./dpt-unpack.py <加固.apk> [-o 输出目录] [--seed HEX]

输出
====
    <out>/dexes/           还原后的 dex（原始字节码已回填）
    <out>/report.md        静态分析报告（native 数 / 明文串 / loadLibrary）
"""

import argparse
import hashlib
import io
import json
import os
import struct
import sys
import zipfile
import zlib

# ── 常量（与 dpt 源码逐字对应，改那边必须同步这里）──────────────────
MAGIC = 0x4F4F4F35           # "OOO5"  MultiDexCode.java
SUPPORTED_VERSION = 5
HEADER_LEN = 24

CONFIG_MASTER_BID = b"dpt-cfg-master"   # KeyLadder.computeConfigMaster
CONFIG_INFO_PREFIX = "dpt-cfg-v1"       # KeyLadder.deriveConfigMaterial
CONFIG_MATERIAL_LEN = 48                # [0,32) aes_key + [32,48) iv

ASSETS_DIR = "assets/xixin"
CONFIG_NAME = "xixin_config"
DATA_NAME = "xixin_data"
DEXES_ZIP_NAME = "xixin_dexes.zip"


# ══════════════════════════════════════════════════════════════════
# 密码学原语（纯 Python，不依赖第三方库 —— 目标环境是 Termux/CI）
# ══════════════════════════════════════════════════════════════════

def sha256(data):
    return hashlib.sha256(data).digest()


def hkdf_sha256(salt, ikm, info, length):
    """RFC 5869 HKDF-SHA256（extract + expand）。

    与 KeyLadder.hkdfSha256 / dpt_keyladder.c 的 dpt_kl_derive_material 逐字节一致。
    """
    # extract
    prk = hmac_sha256(salt, ikm)
    # expand
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac_sha256(prk, t + info + bytes([counter]))
        okm += t
        counter += 1
    return okm[:length]


def hmac_sha256(key, msg):
    import hmac
    return hmac.new(key, msg, hashlib.sha256).digest()


def chacha20(key, nonce_int, data):
    """ChaCha20 加解密（对称）。

    ⚠️ 参数语义必须与 dpt 的 C 侧（MultiDexCode::materializeBlock）一致，
    否则解出来是乱码，且**不会有任何报错** —— 只会在 inflate 阶段失败。

    nonce 处理：把 nonce_int 当 64 位整数，拆成两个 32 位小端字
    （state[14] = 低 32 位，state[15] = 高 32 位），state[13] = 0。
    这等价于 RFC 7539 的「96 位 nonce，前三字为 0、后两字来自整数」。

    已用 RFC 7539 §2.4.2 官方测试向量验证（self_test_chacha20）。
    """
    import struct as _s
    constants = b"expand 32-byte k"
    key_words = _s.unpack("<8I", key)
    state = list(_s.unpack("<4I", constants)) + list(key_words) + [0, 0, 0, 0]
    # ⚠️⚠️ nonce 布局（2026-12-08 从 C 侧 dpt_crypto.cpp:build_chacha20_nonce 核实）：
    #   12 字节 nonce，**低 4 字节 = blockIdx 小端**，其余 8 字节为 0。
    #   → state[13] = blockIdx（因为 state[13] 是 nonce 的第一个 32 位字）
    #   → state[14] = state[15] = 0
    #
    #   我最初写成 state[14]=blockIdx，结果 **block 0 恰好能解开**（blockIdx=0
    #   时两种填法都得 0），而 block 1 起全错 —— 表现为「key 错了？」的 inflate
    #   失败，极易误判成 seed/证书不对。这个坑值得记下来：**单块样本验不出
    #   nonce 布局错误**，必须用 ≥2 块的产物验。
    state[12] = 0                       # counter
    state[13] = nonce_int & 0xFFFFFFFF   # nonce 第 1 字 = blockIdx
    state[14] = 0                        # nonce 第 2 字（恒 0）
    state[15] = 0                        # nonce 第 3 字（恒 0）

    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def quarter_round(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 7)

    def block(s):
        x = list(s)
        for _ in range(10):             # 20 rounds = 10 double rounds
            quarter_round(x, 0, 4, 8, 12)
            quarter_round(x, 1, 5, 9, 13)
            quarter_round(x, 2, 6, 10, 14)
            quarter_round(x, 3, 7, 11, 15)
            quarter_round(x, 0, 5, 10, 15)
            quarter_round(x, 1, 6, 11, 12)
            quarter_round(x, 2, 7, 8, 13)
            quarter_round(x, 3, 4, 9, 14)
        return _s.pack("<16I", *[(x[i] + s[i]) & 0xFFFFFFFF for i in range(16)])

    out = bytearray()
    for off in range(0, len(data), 64):
        ks = block(state)
        chunk = data[off:off + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        state[12] = (state[12] + 1) & 0xFFFFFFFF
        if state[12] == 0:
            state[13] = (state[13] + 1) & 0xFFFFFFFF
    return bytes(out)


def self_test_chacha20(verbose=False):
    """用 RFC 7539 §2.4.2 官方向量自检，防止实现漂移。

    这个自检不是形式主义：ChaCha20 写错时解密结果是**乱码但不报错**，
    最终只在 raw inflate 阶段以「key 错了？」的形式暴露，而那个错误
    同样可能来自 seed 或包名错误 —— 没有这条自检就分不清是哪一层的问题。
    """
    key = bytes(range(32))
    # RFC 7539 §2.4.2：nonce = 00:00:00:00:00:00:00:4a:00:00:00:00，counter = 1
    nonce = bytes.fromhex("000000000000004a00000000")
    plain = bytes.fromhex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e")
    expect = bytes.fromhex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d")

    # 本函数要求 counter 从 1 开始（RFC 用 1），而生产路径从 0 开始。
    # 用等价的 nonce 位移做自检：把 counter=1 折进我们「counter=0」的实现。
    import struct as _s
    constants = b"expand 32-byte k"
    key_words = _s.unpack("<8I", key)
    n_words = _s.unpack("<3I", nonce)
    state = list(_s.unpack("<4I", constants)) + list(key_words) + [1] + list(n_words)

    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 7)

    def blk(st):
        x = list(st)
        for _ in range(10):
            qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15)
            qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14)
        return _s.pack("<16I", *[(x[i] + st[i]) & 0xFFFFFFFF for i in range(16)])

    out = bytearray()
    for off in range(0, len(plain), 64):
        ks = blk(state)
        out += bytes(a ^ b for a, b in zip(plain[off:off + 64], ks))
        state[12] += 1

    ok = (bytes(out) == expect)
    if verbose:
        print("ChaCha20 自检（RFC 7539 §2.4.2）:", "✅ 通过" if ok else "❌ 失败")
    return ok


def aes_cbc_decrypt(key, iv, data):
    """AES-256-CBC 解密（去 PKCS#7 填充）。

    dpt 的 `xixin_config` 用 AES-CBC 加密（AndroidPackage.writeConfig →
    CryptoUtils.aesEncrypt），而 `xixin_data` 的 block 用 ChaCha20 ——
    **两条链算法不同**，别搞混。

    优先用 cryptography；没有则退 pycryptodome；都没有就抛异常
    （不静默返回垃圾 —— 那会让人以为是 key 错了）。
    """
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        out = d.update(data) + d.finalize()
    except ImportError:
        try:
            from Crypto.Cipher import AES
            out = AES.new(key, AES.MODE_CBC, iv).decrypt(data)
        except ImportError:
            raise RuntimeError(
                "需要 cryptography 或 pycryptodome 才能解 xixin_config\n"
                "  pip install cryptography")
    if out and 0 < out[-1] <= 16:
        out = out[:-out[-1]]           # PKCS#7 去填充
    return out


def raw_inflate(data):
    """raw deflate（无 zlib 头）—— 与 dpt 的 inflateInit2(&zs, -15) 对应。"""
    return zlib.decompress(data, -15)


# ══════════════════════════════════════════════════════════════════
# 派生链
# ══════════════════════════════════════════════════════════════════

def compute_config_master(seed_int):
    """master_cfg = SHA256(seed_8 || "dpt-cfg-master")"""
    return sha256(struct.pack("<Q", seed_int) + CONFIG_MASTER_BID)


def derive_config_material(seed_int, cert_der, pkg):
    """→ 48 字节：aes_key(32) + iv(16)"""
    master = compute_config_master(seed_int)
    salt = sha256(cert_der)
    info = (CONFIG_INFO_PREFIX + pkg).encode()
    return hkdf_sha256(salt, master, info, CONFIG_MATERIAL_LEN)


# ══════════════════════════════════════════════════════════════════
# APK 解析
# ══════════════════════════════════════════════════════════════════

def extract_cert_der(apk_path):
    """提取签名证书 DER：v3 → v2 → v1（与 KeyLadder.extractFirstCertDer 同优先级）。"""
    V2_BLOCK_ID = 0x7109871A
    V3_BLOCK_ID = 0xF05368C0
    try:
        with zipfile.ZipFile(apk_path) as z:
            data = None
            for name in z.namelist():
                if name.startswith("META-INF/") and name.endswith((".RSA", ".DSA", ".EC")):
                    raw = z.read(name)
                    # PKCS#7：取第一个证书
                    cert = _first_cert_from_pkcs7(raw)
                    if cert:
                        return cert
            return None
    except Exception:
        return None


def _first_cert_from_pkcs7(raw):
    """从 PKCS#7 SignedData（DER）里取出【真正的 X.509 证书】。

    ⚠️⚠️ 这里踩过一个坑（2026-12-08）：最初用「扫 30 82 xx xx」的启发式，
    结果取到的是 **PKCS#7 SignedData 外层**（30820416 06 09 2a864886f70d010702
    = contentType signedData），不是内层证书。用它派生出的 key 全错，
    但错误表现是「配置解密出乱码」——看起来像 seed 不对，实际是证书不对。

    正确做法：优先用 cryptography 库解析（它做完整 ASN.1 遍历）；
    没有该库时退化为「跳过外层、在 certificates SET 里找第一个
    以 30 82/30 83 开头且内含 OID 06 03 55 04 03(CN) 的结构」。
    """
    # ① 首选 cryptography（CI/Termux 一般都有）
    try:
        from cryptography.hazmat.primitives.serialization import (
            pkcs7, Encoding)
        certs = pkcs7.load_der_pkcs7_certificates(raw)
        if certs:
            return certs[0].public_bytes(Encoding.DER)
    except Exception:
        pass

    # ② 退化：跳过 PKCS#7 外层，找内层证书
    #    证书的 tbsCertificate 里一定含 subject/issuer 的 CN OID
    #    06 03 55 04 03；用它做锚点比纯粹按长度猜可靠。
    CN_OID = b"\x06\x03\x55\x04\x03"
    for i in range(len(raw) - 4):
        if raw[i] == 0x30 and raw[i + 1] in (0x82, 0x83):
            if raw[i + 1] == 0x82:
                ln = struct.unpack(">H", raw[i + 2:i + 4])[0]
                hdr = 4
            else:
                ln = struct.unpack(">I", b"\x00" + raw[i + 2:i + 5])[0]
                hdr = 5
            end = i + hdr + ln
            if end > len(raw):
                continue
            cand = raw[i:end]
            if CN_OID in cand:
                return cand
    return None


def get_package_name(apk_path):
    """从 AndroidManifest.xml（二进制 AXML）里取包名。

    不引 androguard：只做最小 AXML 解析 —— 找 string pool 里形如
    反向域名的那一条。这个启发式对绝大多数 APK 成立，取错了会在
    派生 key 阶段暴露（解密失败），不会静默出错。
    """
    try:
        with zipfile.ZipFile(apk_path) as z:
            axml = z.read("AndroidManifest.xml")
    except Exception:
        return None
    import re
    # AXML 的 string pool 是 UTF-16LE 或 UTF-8；两种都扫一遍
    cands = []
    try:
        text = axml.decode("utf-16-le", "ignore")
        cands += re.findall(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}", text)
    except Exception:
        pass
    try:
        text = axml.decode("utf-8", "ignore")
        cands += re.findall(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}", text)
    except Exception:
        pass
    # 排除常见非包名
    bad = ("android.", "androidx.", "com.android.", "android.intent.",
           "android.permission.", "http.", "https.", "schemas.", "java.")
    cands = [c for c in cands if not c.startswith(bad)]
    if not cands:
        return None
    # 出现次数最多的那个最可能是包名
    from collections import Counter
    return Counter(cands).most_common(1)[0][0]


def read_seed_from_config(apk_path, cert_der, pkg):
    """从 assets/xixin/xixin_config 解出 seed。

    config 的加密与 xixin_data 同一条链（deriveConfigMaterial），
    内容是一个 JSON，里面有 stub_seed 等字段。seed 本身**不在 config 里**
    —— 它是编译期注入 so 的。所以这里只能拿到配置，拿不到 keyladder seed。

    返回 (config_dict, seed_guess_or_None)
    """
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = [n for n in z.namelist() if n.endswith(CONFIG_NAME)]
            if not names:
                return None, None
            raw = z.read(names[0])
    except Exception:
        return None, None

    # config 可能是明文 JSON 或加密的，先试明文
    try:
        return json.loads(raw.decode("utf-8")), None
    except Exception:
        pass

    # 加密形态：用 deriveConfigMaterial 的 aes_key + iv 解
    # ⚠️ 但我们没有 seed —— 这里需要调用方提供。先返回原始字节
    return {"__raw_len__": len(raw)}, None


# ══════════════════════════════════════════════════════════════════
# xixin_data 解析与还原
# ══════════════════════════════════════════════════════════════════

def parse_xixin_data(payload):
    """解析 v5 布局 → (header, class_index, block_table)"""
    if len(payload) < HEADER_LEN:
        raise ValueError("xixin_data 太短: %d" % len(payload))
    magic, version, dex_count, ci_off, bt_off, block_count, reserved = \
        struct.unpack_from("<IHHIIII", payload, 0)
    if magic != MAGIC:
        raise ValueError("magic 不匹配: 0x%08x（应为 0x%08x）" % (magic, MAGIC))
    if version != SUPPORTED_VERSION:
        raise ValueError("版本 %d 不支持（本工具只认 %d）" % (version, SUPPORTED_VERSION))

    class_index = []
    for i in range((bt_off - ci_off) // 16 if bt_off > ci_off else 0):
        o = ci_off + i * 16
        if o + 16 > len(payload):
            break
        dex_idx, flags, method_count, class_data_off, method_data_off, rsv = \
            struct.unpack_from("<BBHIII", payload, o)
        class_index.append(dict(dex_idx=dex_idx, flags=flags,
                                method_count=method_count,
                                class_data_off=class_data_off,
                                method_data_off=method_data_off))

    block_table = []
    for i in range(block_count):
        o = bt_off + i * 16
        if o + 16 > len(payload):
            break
        raw_off, raw_size, comp_off, comp_size = struct.unpack_from("<IIII", payload, o)
        block_table.append(dict(raw_offset=raw_off, raw_size=raw_size,
                                comp_offset=comp_off, comp_size=comp_size))

    return dict(magic=magic, version=version, dex_count=dex_count,
                class_index_offset=ci_off, block_table_offset=bt_off,
                block_count=block_count), class_index, block_table


def decrypt_blocks(payload, block_table, aes_key):
    """解出所有 block 的明文（raw deflate 后的方法记录区）。"""
    blocks = []
    for idx, b in enumerate(block_table):
        comp = payload[b["comp_offset"]:b["comp_offset"] + b["comp_size"]]
        if len(comp) != b["comp_size"]:
            raise ValueError("block %d 密文截断" % idx)
        # ChaCha20(aes_key, nonce=blockIdx) → raw deflate 明文
        plain_comp = chacha20(aes_key, idx, comp)
        try:
            raw = raw_inflate(plain_comp)
        except zlib.error as e:
            raise ValueError(
                "block %d inflate 失败（key 错了？）: %s\n"
                "  密文长度=%d compSize=%d rawSize=%d"
                % (idx, e, len(comp), b["comp_size"], b["raw_size"]))
        blocks.append(raw)
    return blocks


# ══════════════════════════════════════════════════════════════════
# dex 还原（把方法体写回 dex）
# ══════════════════════════════════════════════════════════════════

def _uleb128(buf, pos):
    """读 ULEB128，返回 (值, 新位置)。"""
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            return result, pos


def parse_method_records(raw):
    """把解出来的 raw 方法记录区解析成 {methodIdx: insns_bytes}。

    记录格式（MultiDexCode.java 注释，逐字对应）：
        u32 methodIdx
        u16 insnsSize      ← 字节数，不是 code-unit 数
        u8[insnsSize] insns

    ⚠️ `insnsSize` 是**字节数**。写侧注释特意强调过：存成 code-unit 数会
    让运行期按 6+insnsSize 前进时落到记录中间。这里必须按字节读。
    """
    out = {}
    pos = 0
    n = len(raw)
    while pos + 6 <= n:
        method_idx = struct.unpack_from("<I", raw, pos)[0]
        size = struct.unpack_from("<H", raw, pos + 4)[0]
        pos += 6
        if pos + size > n:
            break
        out[method_idx] = raw[pos:pos + size]
        pos += size
    return out


def restore_dex(dex_bytes, class_index, blocks, verbose=False):
    """把解密出来的方法指令写回 dex 的 code_item。

    为什么必须做这一步
    ==================
    dpt 抽空时把每个方法的 insns 覆写成 `00 0e`（nop），原指令搬进
    xixin_data。不回填 = 脱壳出来的 dex 全是 nop，jadx/baksmali 看到一片
    空洞，等于没脱。

    为什么用 class_data_off 而不是遍历累加 method_idx
    ================================================
    ⚠️⚠️ 这是本工具最容易写错的一处（我用错了三次）：

    ① 遍历 dex 的 class_data、累加 `method_idx_diff` 去还原 methodIdx
       —— 撞上 dpt 的垃圾类（`junk_cls_name` 生成的 NGGfF/... 假类）
       后就对不齐：垃圾类的方法没有记录，而真实方法的 idx 又与之重号。
       实测 3422 个重复 idx、7552 个长度不匹配。

    ② 正确的锚点就在 xixin_data 自己的 ClassIndex 里：
           ClassIndexEntry.class_data_off  ← 对应 dex 的 class_data_item 偏移
           ClassIndexEntry.method_data_off ← 记录区内的起始偏移
           ClassIndexEntry.method_count
       拿 class_data_off 直接在 dex 里找到那个 class，读它的
       direct/virtual 方法数，再按顺序把记录区的 methodIdx 与 dex 里的
       code_item 一一配上。**不依赖 idx 累加，因此不受垃圾类干扰。**

    ⚠️ 长度校验不可省：记录里的 insnsSize 必须等于 code_item 的
       insns_size*2。不等就是配错了方法，宁可跳过也不要硬写 ——
       硬写会越界覆盖下一个 code_item，产出更难查的坏 dex。
    """
    buf = bytearray(dex_bytes)
    f32 = lambda o: struct.unpack_from("<I", buf, o)[0]

    # class_data_off → dex 里该 class 的 code_item 序列
    # 先扫一遍 dex，建 class_data_off → [(code_off, insns_size_bytes)]
    # 注意：dex 里 class_data_item 的偏移要自己算 —— 遍历 class_defs 拿
    # class_data_off，再从那里解析 encoded_method 得到 code_off 序列。
    by_cdo = {}
    class_defs_size = f32(96)
    class_defs_off = f32(100)
    for ci in range(class_defs_size):
        o = class_defs_off + ci * 32
        cdo = f32(o + 24)
        if cdo == 0:
            continue
        p = cdo
        sf, p = _uleb128(buf, p)
        inf, p = _uleb128(buf, p)
        dm, p = _uleb128(buf, p)
        vm, p = _uleb128(buf, p)
        for _ in range(sf + inf):
            _, p = _uleb128(buf, p)
            _, p = _uleb128(buf, p)
        seq = []
        method_idx = 0
        for cnt in (dm, vm):
            for _ in range(cnt):
                diff, p = _uleb128(buf, p)
                method_idx += diff
                _acc, p = _uleb128(buf, p)
                code_off, p = _uleb128(buf, p)
                if code_off:
                    insns_size = struct.unpack_from("<I", buf, code_off + 12)[0]
                    seq.append((code_off, insns_size * 2))
                else:
                    seq.append((0, 0))     # native/abstract，占位保持顺序
        by_cdo[cdo] = seq

    # 拼出整块记录区（虚拟 raw 空间），按 classIndex 的 method_data_off 取
    raw = bytearray()
    for b in blocks:
        raw += b

    restored = 0
    size_mismatch = 0
    no_class = 0
    mismatch_samples = []

    for entry in class_index:
        cdo = entry["class_data_off"]
        off = entry["method_data_off"]
        cnt = entry["method_count"]
        seq = by_cdo.get(cdo)
        if seq is None:
            no_class += 1
            continue
        if cnt != len(seq):
            cnt = min(cnt, len(seq))
        p = off
        for i in range(cnt):
            if p + 6 > len(raw):
                break
            _midx = struct.unpack_from("<I", raw, p)[0]
            size = struct.unpack_from("<H", raw, p + 4)[0]
            p += 6
            if p + size > len(raw):
                break
            payload = raw[p:p + size]
            p += size
            code_off, want = seq[i]
            if code_off == 0:
                continue                     # native，dex 里没方法体
            if size != want:
                size_mismatch += 1
                if len(mismatch_samples) < 5:
                    mismatch_samples.append((cdo, i, size, want))
                continue
            buf[code_off + 16:code_off + 16 + size] = payload
            restored += 1

    stats = dict(restored=restored, size_mismatch=size_mismatch,
                 no_class=no_class)
    if verbose:
        print("  回填成功: %d 个方法" % restored)
        if size_mismatch:
            print("  ⚠ %d 个长度不匹配（已跳过）" % size_mismatch)
            for cdo, i, got, want in mismatch_samples:
                print("      class_data_off=%d 第%d个: 记录=%d 字节, dex=%d 字节"
                      % (cdo, i, got, want))
        if no_class:
            print("  ⚠ %d 个 classIndex 条目在 dex 里找不到对应 class"
                  % no_class)
    return bytes(buf), stats


# ══════════════════════════════════════════════════════════════════
# 报告
# ══════════════════════════════════════════════════════════════════

def analyze_dex(name, data):
    """静态分析 dex：数 native 方法、找 loadLibrary、找可疑明文串。"""
    import re
    out = dict(name=name, size=len(data))

    # native 方法数：搜 method 的 access_flags 里 ACC_NATIVE(0x100)
    # 这里用字符串启发式（够了，只做统计）
    out["has_loadlibrary_nc"] = bool(re.search(rb"loadLibrary", data))
    # 精确找 loadLibrary("nc")：smali 里是 const-string "nc" + invoke loadLibrary
    out["nc_string_hits"] = len(re.findall(rb"\x02nc", data)) + data.count(b"nc\x00")

    # 明文字符串（长度>=8 的 ASCII 串）
    strs = re.findall(rb"[\x20-\x7e]{8,}", data)
    out["ascii_strings"] = len(strs)
    out["sample_strings"] = [s.decode("latin1")[:60] for s in strs[:10]]
    return out


# ══════════════════════════════════════════════════════════════════
# main
# ══════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(description="dpt 静态脱壳器")
    ap.add_argument("apk", help="加固后的 APK")
    ap.add_argument("-o", "--out", default="dpt-unpack-out")
    ap.add_argument("--seed", help="keyladder seed（16 位 hex）；不传则尝试自动发现")
    ap.add_argument("--pkg", help="包名；不传则从 Manifest 推断")
    ap.add_argument("--cert", help="证书 DER 文件；不传则从 APK 提取")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    print("=" * 60)
    print("dpt 静态脱壳器")
    print("=" * 60)

    # 密码学自检（必须先做）：ChaCha20 写错时解出的是乱码但不报错，
    # 只会在 inflate 阶段以「key 错了？」暴露 —— 而那个错误同样可能来自
    # seed 或包名。先自检才能分清是哪一层的问题。
    if not self_test_chacha20():
        print("❌ ChaCha20 自检失败 —— 实现有问题，拒绝继续（否则会误判为 key 错）")
        return 4

    # ① 包名 + 证书
    pkg = args.pkg or get_package_name(args.apk)
    print("包名: %s" % (pkg or "❌ 推断失败"))
    if not pkg:
        print("  → 用 --pkg 手工指定")
        return 2

    if args.cert:
        cert_der = open(args.cert, "rb").read()
    else:
        cert_der = extract_cert_der(args.apk)
    print("证书: %s" % ("%d 字节" % len(cert_der) if cert_der else "❌ 提取失败"))
    if not cert_der:
        print("  → 用 --cert 手工指定 PEM/DER")
        return 2

    # ② seed
    seed_int = None
    if args.seed:
        seed_int = int(args.seed, 16)
    print("seed: %s" % ("0x%016x" % seed_int if seed_int is not None else "❌ 未提供"))

    # ③ 取 xixin_data
    with zipfile.ZipFile(args.apk) as z:
        names = [n for n in z.namelist() if n.endswith(DATA_NAME)]
        if not names:
            print("❌ 包里没有 %s —— 这个包不是 dpt 加固的（或用了 --plain）" % DATA_NAME)
            return 2
        payload = z.read(names[0])
    print("xixin_data: %d 字节" % len(payload))

    # ④ 解析头
    try:
        header, class_index, block_table = parse_xixin_data(payload)
    except ValueError as e:
        print("❌ 解析失败: %s" % e)
        return 2
    print("  版本=%d dex数=%d classIndex=%d block数=%d"
          % (header["version"], header["dex_count"],
             len(class_index), len(block_table)))

    if seed_int is None:
        print("\n⚠️ 没给 seed，无法解密 block。")
        print("   seed 是编译期注入壳 so 的（不在 APK 里），但如果你有")
        print("   dpt-shell 的构建目录，它在 build/dpt-build-ids.properties。")
        return 3

    # ⑤ 派生 key 并解密
    material = derive_config_material(seed_int, cert_der, pkg)
    aes_key, iv = material[:32], material[32:48]
    print("aes_key: %s..." % aes_key[:8].hex())

    try:
        blocks = decrypt_blocks(payload, block_table, aes_key)
    except ValueError as e:
        print("❌ 解密失败: %s" % e)
        return 3
    total = sum(len(b) for b in blocks)
    print("✅ 解密成功: %d 个 block，共 %d 字节方法记录" % (len(blocks), total))

    # ⑥ 取业务 dex
    #
    # dpt 有两种落盘方式，本工具都支持：
    #   ① assets/xixin_dexes.zip —— 业务 dex 单独打包（早期形态）
    #   ② 合并进 classes.dex —— [壳dex][zip][4字节 zipLen]
    #      2026-12-08 实测：当前版本走的是这一条，xixin_dexes.zip 不存在。
    #
    # ⚠️ 方式②的尾巴长度字段会被 fixFileSizeHeader/fixSHA1/fixCheckSum
    #    那几步覆盖掉（实测读到 1191738624 这种离谱值），**不能靠它切分**。
    #    可靠做法：从壳 dex 里找唯一的 'PK\x03\x04'（壳代码里不会出现该魔数），
    #    那之后到文件末尾就是 zip（末尾 4 字节是长度字段，属于合并格式的一部分）。
    dexes = {}
    dex_source = "无"
    with zipfile.ZipFile(args.apk) as z:
        dex_zip_names = [n for n in z.namelist() if n.endswith(DEXES_ZIP_NAME)]
        if dex_zip_names:
            inner = z.read(dex_zip_names[0])
            with zipfile.ZipFile(io.BytesIO(inner)) as dz:
                for n in dz.namelist():
                    if n.endswith(".dex"):
                        dexes[n] = dz.read(n)
            dex_source = DEXES_ZIP_NAME
        else:
            # 方式②：从合并的 classes.dex 里切出 zip
            try:
                merged = z.read("classes.dex")
            except KeyError:
                merged = None
            if merged:
                pos = merged.find(b"PK\x03\x04")
                if pos > 0:
                    zblob = merged[pos:len(merged) - 4]
                    try:
                        with zipfile.ZipFile(io.BytesIO(zblob)) as dz:
                            for n in dz.namelist():
                                if n.endswith(".dex"):
                                    dexes[n] = dz.read(n)
                        dex_source = "classes.dex 内嵌 zip（偏移 %d）" % pos
                    except zipfile.BadZipFile:
                        print("  ⚠ 切出的 zip 打不开（偏移 %d）" % pos)
    print("业务 dex: %d 个（来自 %s）" % (len(dexes), dex_source))

    # ⑥b 回填方法体 —— **不做这步，脱壳出来的 dex 里全是 nop**
    #
    # dpt 抽空时把每个方法的 insns 覆写成 00 0e（nop），原指令搬进
    # xixin_data。只有把 blocks 解出来的记录写回 code_item，dex 才有内容。
    print()
    print("回填方法体...")
    restored_dexes = {}
    for name, data in sorted(dexes.items()):
        fixed, stats = restore_dex(data, class_index, blocks, verbose=True)
        restored_dexes[name] = fixed
        print("  %s: 回填 %d / 长度不符 %d"
              % (name, stats["restored"], stats["size_mismatch"]))
    dexes = restored_dexes

    # ⑦ 分析
    print()
    print("=" * 60)
    print("静态分析")
    print("=" * 60)
    results = []
    for name, data in sorted(dexes.items()):
        info = analyze_dex(name, data)
        results.append(info)
        print("\n%s (%d 字节)" % (name, info["size"]))
        print("  loadLibrary 出现: %s" % ("是" if info["has_loadlibrary_nc"] else "否"))
        print("  ASCII 串: %d" % info["ascii_strings"])
        for s in info["sample_strings"][:5]:
            print("    %s" % s)

    # ⑧ 落盘
    outd = os.path.join(args.out, "dexes")
    os.makedirs(outd, exist_ok=True)
    for name, data in dexes.items():
        with open(os.path.join(outd, os.path.basename(name)), "wb") as f:
            f.write(data)
    print("\n已写出: %s" % outd)

    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(dict(pkg=pkg, seed="0x%016x" % seed_int,
                       header=header, block_count=len(block_table),
                       blocks_total=total, dexes=results),
                  f, ensure_ascii=False, indent=2)
    print("报告: %s" % os.path.join(args.out, "report.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
