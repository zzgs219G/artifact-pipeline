#!/usr/bin/env python3
"""test-attest-prebuilt.py — Key Attestation 预编译静态库回归

覆盖：
  ① prebuilt_hash.py --check 通过（源码/标志指纹匹配，两个 ABI 的 .a 存在）
  ② 两个 ABI 的 .a 是合法 ar 归档，包含固定 57 个编译单元对应成员，
     不包含每包变的 attest_entry.o
  ③ 反向验证：篡改 BUILD_INFO 指纹后 --check 必须失败
  ④ 接线断言：protect.sh 优先用预编译库（混淆/VMP 回落）、lib-ndk.sh 链接 .a

用法: python3 scripts/guard/attest/tests/test-attest-prebuilt.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
PRE = os.path.join(ROOT, "scripts", "guard", "attest", "prebuilt")
HASH = os.path.join(ROOT, "scripts", "guard", "attest", "prebuilt_hash.py")
PROTECT = os.path.join(ROOT, "scripts", "pipelines", "protect.sh")
LIBNDK = os.path.join(ROOT, "scripts", "lib", "lib-ndk.sh")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def ar_members(path):
    """读 GNU/BSD ar 归档成员名（不依赖外部 ar 工具，支持 GNU 长名表）。"""
    data = open(path, "rb").read()
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("不是 ar 归档")
    pos = 8
    names = []
    longnames = b""
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("utf-8", "replace").strip()
        size = int(hdr[48:58].decode("ascii").strip() or "0")
        body = data[pos + 60:pos + 60 + size]
        if name == "//":
            longnames = body
        elif name in ("/", "/SYM64/"):
            pass
        elif name.startswith("/") and name[1:].isdigit():
            off = int(name[1:])
            end = longnames.find(b"/\n", off)
            if end < 0:
                end = len(longnames)
            names.append(longnames[off:end].decode("utf-8", "replace"))
        else:
            names.append(name.rstrip("/"))
        pos += 60 + size + (size % 2)
    return names


def main():
    r = subprocess.run([sys.executable, HASH, "--check", PRE], capture_output=True, text=True)
    chk("prebuilt_hash --check 通过", r.returncode == 0, r.stderr.strip())

    for abi in ("armeabi-v7a", "arm64-v8a"):
        p = os.path.join(PRE, abi, "libnc_attest_pre.a")
        ok = os.path.isfile(p) and os.path.getsize(p) > 100000
        chk(f"{abi} 预编译库存在且非空", ok, p)
        if ok:
            try:
                members = ar_members(p)
                chk(f"{abi} 含 attest_verify.o", "attest_verify.o" in members)
                chk(f"{abi} 含 attest_keystore2.o", "attest_keystore2.o" in members)
                chk(f"{abi} 含 mbedtls x509_crt.o", "x509_crt.o" in members)
                chk(f"{abi} 含 aidl Algorithm.o", "Algorithm.o" in members)
                chk(f"{abi} 不含 attest_entry.o（每包单独编）",
                    not any("attest_entry" in m for m in members))
                chk(f"{abi} 成员数 >= 57", len(members) >= 57, f"members={len(members)}")
            except Exception as e:
                chk(f"{abi} ar 解析", False, str(e))

    # 反向验证：改坏指纹必须失败
    with tempfile.TemporaryDirectory(prefix="prebuilt-neg-") as td:
        cp = os.path.join(td, "prebuilt")
        shutil.copytree(PRE, cp)
        bi = os.path.join(cp, "BUILD_INFO")
        txt = open(bi, encoding="utf-8").read()
        lines = []
        for line in txt.splitlines():
            if line.startswith("source_hash="):
                lines.append("source_hash=" + "0" * 64)
            else:
                lines.append(line)
        open(bi, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        r2 = subprocess.run([sys.executable, HASH, "--check", cp], capture_output=True, text=True)
        chk("反向：篡改 source_hash 后 --check 必须失败", r2.returncode != 0)
    with tempfile.TemporaryDirectory(prefix="prebuilt-neg2-") as td:
        cp = os.path.join(td, "prebuilt")
        shutil.copytree(PRE, cp)
        ap = os.path.join(cp, "arm64-v8a", "libnc_attest_pre.a")
        data = bytearray(open(ap, "rb").read())
        data[-1] ^= 0xFF
        open(ap, "wb").write(data)
        r3 = subprocess.run([sys.executable, HASH, "--check", cp], capture_output=True, text=True)
        chk("反向：篡改 .a 字节后 --check 必须失败", r3.returncode != 0)

    p = open(PROTECT, encoding="utf-8").read()
    l = open(LIBNDK, encoding="utf-8").read()
    chk("protect.sh 校验 prebuilt_hash 后导出 ATTEST_PREBUILT_DIR",
        "prebuilt_hash.py" in p and "ATTEST_PREBUILT_DIR" in p)
    chk("protect.sh 混淆/VMP 时回落全源码",
        "WANT_OBFUSCATE -eq 0 && $WANT_VMP -eq 0" in p)
    chk("protect.sh 预编译分支加 C++ 锚点（链接 libc++_static）",
        "nc_cxx_anchor.cpp" in p)
    chk("lib-ndk.sh 链接 libnc_attest_pre.a（whole-archive）",
        "libnc_attest_pre.a" in l and "ATTEST_PRE_LIB" in l and "--whole-archive" in l)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-attest-prebuilt.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
