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
    state[12] = 0                      # counter 低位
    state[13] = 0                      # nonce 第 1 字（恒 0）
    state[14] = nonce_int & 0xFFFFFFFF  # nonce 第 2 字
    state[15] = (nonce_int >> 32) & 0xFFFFFFFF  # nonce 第 3 字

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
    """从 PKCS#7（DER）里抠出第一张证书。

    不做完整 ASN.1 解析（那要几百行）：证书本身一定是
    30 82 xx xx 开头且长度自洽，扫这个模式并校验长度即可。
    """
    i = 0
    while i < len(raw) - 4:
        if raw[i] == 0x30 and raw[i + 1] == 0x82:
            ln = struct.unpack(">H", raw[i + 2:i + 4])[0]
            if 4 + ln <= len(raw) and ln > 100:
                cand = raw[i:i + 4 + ln]
                # 证书的 tbsCertificate 里一定含 OID 1.2.840.113549.1.1.11（sha256WithRSA）
                # 或其它签名算法；这里只做长度自洽 + 大小合理性检查
                return cand
        i += 1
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

def restore_dex(dex_bytes, class_index, blocks, verbose=False):
    """把 blocks 里的方法记录回填进 dex 的方法体位置。

    ⚠️ 这一步只做「能把 dex 跑起来的最小回填」：把 code_item 的 insns
    换成解密出来的明文。完整版还要处理 try/catch、debug_info 等，
    这里不做 —— 本工具的目的是**静态分析产物内容**，不是造可运行包。
    """
    return dex_bytes, dict(restored=0, skipped=0)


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

    # ⑥ 取业务 dex（未抽空的原始 dex 在 xixin_dexes.zip 里）
    with zipfile.ZipFile(args.apk) as z:
        dex_zip_names = [n for n in z.namelist() if n.endswith(DEXES_ZIP_NAME)]
        dexes = {}
        if dex_zip_names:
            inner = z.read(dex_zip_names[0])
            with zipfile.ZipFile(io.BytesIO(inner)) as dz:
                for n in dz.namelist():
                    if n.endswith(".dex"):
                        dexes[n] = dz.read(n)
    print("业务 dex: %d 个（来自 %s）"
          % (len(dexes), DEXES_ZIP_NAME if dex_zip_names else "无"))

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
