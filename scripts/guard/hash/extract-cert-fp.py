#!/usr/bin/env python3
"""extract-cert-fp.py — 从 APK 提取 v2/v3 签名证书的 SHA-256 指纹

不依赖 apksigner / keytool / build-tools，纯标准库解析 APK Signing Block：
  EOCD → 定位 Signing Block（magic "APK Sig Block 42"）→ 遍历 ID-value pairs
  → 取 v3 (0xf05368c0) 或 v2 (0x7109871a) 块 → 解析 signer 结构取第一张证书 DER
  → hashlib.sha256(der).hexdigest()

用法: extract-cert-fp.py <apk路径>
成功: stdout 输出 64 位小写十六进制指纹
失败: stderr 报错并 exit 1
"""
import hashlib
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(_HERE)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

SIG_BLOCK_MAGIC = b"APK Sig Block 42"
V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0


def find_eocd(data: bytes) -> int:
    """从尾部 64KB+22 范围内找 EOCD（PK\\x05\\x06），返回其偏移。"""
    search_start = max(0, len(data) - 65557)
    # 从后往前找最后一个 EOCD（comment 里出现伪 EOCD 的概率极低，
    # 且标准做法就是取最后一个）
    pos = len(data) - 22
    while pos >= search_start:
        idx = data.rfind(b"PK\x05\x06", search_start, pos + 4)
        if idx < 0:
            break
        # 校验 comment 长度字段与实际文件尾一致，防误报
        comment_len = struct.unpack_from("<H", data, idx + 20)[0]
        if idx + 22 + comment_len == len(data):
            return idx
        pos = idx - 1
    raise ValueError("未找到 EOCD（不是合法 ZIP/APK 或文件不完整）")


def extract_cert_der(apk_path: str) -> bytes:
    """取 APK 第一张签名者证书 DER。

    ⚠️ 2026-12-13：核心解析走 scripts/lib/apk-signing.py（公共模块）。
       此前本函数与 uncheck/inject.py 的 extract_cert_der 各写一份相同的
       v2/v3 嵌套解析链（行级扫描测到 3 个重复块）。

    ⚠️ **不改本文件的 `find_eocd`**：那是报错五十八（签名块解析差 1 字节
       → 全量闪退）之后逐字段核对过的实现，保持原样作为独立复核路径。
       新模块内部有自己的 find_eocd，两者在真实样本上结果一致
       （test_apk_signing.py 已对拍）。

    ⚠️ 契约不变：找不到签名块 → 抛 ValueError（不返回 None）。
       本文件服务于**构建期提取指纹**，输入包必然有 v2/v3 签名，
       所以不开 v1 兜底（那是 uncheck/inject.py 的运行时需求）。
    """
    from scripts.lib import apk_signing

    with open(apk_path, "rb") as f:
        data = f.read()

    # 用本文件的 find_eocd 先校验一次（保持「这条独立路径存在」的意义），
    # 再交给公共模块做完整解析。
    eocd_off = find_eocd(data)
    if eocd_off < 0:
        raise ValueError("未找到 EOCD（不是合法 ZIP/APK 或文件不完整）")

    try:
        return apk_signing.extract_apk_cert(data, v1_fallback=False)
    except apk_signing.SigningBlockError as e:
        raise ValueError(str(e))

def main() -> int:
    if len(sys.argv) != 2:
        print(f"用法: {sys.argv[0]} <apk路径>", file=sys.stderr)
        return 1
    try:
        der = extract_cert_der(sys.argv[1])
    except (OSError, ValueError) as e:
        print(f"❌ 提取证书失败: {e}", file=sys.stderr)
        return 1
    print(hashlib.sha256(der).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
