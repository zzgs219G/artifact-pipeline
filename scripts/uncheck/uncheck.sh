#!/usr/bin/env bash
# uncheck.sh — 去签名校验总控（configs/v2 卡片的执行端）
#
# 契约：<输入.apk> <输出_未签名.apk> [--uncheck]
#
#   --uncheck   唯一的参数。存在即执行，不需要任何子开关 ——
#               用这条流水线就是要去校验，没有"要不要"的问题。
#
# 与 protect.sh 的关系：**完全独立的两条流水线**。
#   protect.sh  → 加固（configs/v1，7 个模块，需要 NDK/Amice/nox）
#   uncheck.sh  → 去校验（configs/v2，1 个动作，纯 Python）
# 刻意不合并：方向相反、依赖天差地别、失败面要隔离。
#
# ⚠️ 产物【一律不签名】。本脚本不接触 keystore。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

WANT_UNCHECK=0
JAVA_ONLY=0
HOOK_LEVEL=6

log_info() { printf '\033[32m[uncheck]\033[0m %s\n' "$*"; }
log_warn() { printf '\033[33m[uncheck]\033[0m %s\n' "$*"; }
log_err()  { printf '\033[31m[uncheck]\033[0m %s\n' "$*" >&2; }

usage() {
  cat >&2 <<'EOF'
用法: uncheck.sh <输入.apk> <输出_未签名.apk> --uncheck

  --uncheck       执行去校验（必填）
  --hook-level N  native hook 分层 1~6（默认 6，需 native 层生效）
                    1 核心(open/fopen/access/stat)
                    2 = 1 + at 家族 + readlink（防 fd 反查）
                    3 = 2（兼容旧值）
                    4 = 3 + openat2
                    5 = 4 + statx
                    6 = 5 + opendir/exec（默认，覆盖最广）
  --java-only     只做 Java 层（不投放 libusign.so）
                  默认是「Java + native」两层。若个别 App 出现网络/图片
                  加载异常，可先试 --hook-level 1 或 --java-only 排障
                  （JMComic 2.1.17 已复测默认 6 正常）。

  （原 --full-origin 全量副本参数已于 2026-11-24 移除：origin 固定为
    原始输入 APK 的完整逐字节副本；U3 起纯 dex/zip 装配，不需要 apktool）
EOF
  exit 2
}

if [[ $# -lt 2 ]]; then usage; fi

IN_APK="$1"; OUT_APK="$2"; shift 2
[[ -f "$IN_APK" ]] || { log_err "输入 APK 不存在: $IN_APK"; exit 1; }
IN_APK="$(cd "$(dirname "$IN_APK")" && pwd)/$(basename "$IN_APK")"
mkdir -p "$(dirname "$OUT_APK")"
OUT_APK="$(cd "$(dirname "$OUT_APK")" && pwd)/$(basename "$OUT_APK")"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uncheck) WANT_UNCHECK=1; shift ;;
    --java-only) JAVA_ONLY=1; shift ;;
    --hook-level) HOOK_LEVEL="${2:-}"; shift 2 ;;
    *) log_err "未知参数: $1"; usage ;;
  esac
done

if [[ $WANT_UNCHECK -eq 0 ]]; then
  log_err "缺少 --uncheck（这条流水线只有这一个动作，不加参数等于什么都不做）"
  exit 1
fi

if [[ $JAVA_ONLY -eq 1 ]]; then
  log_info "注入签名伪造载荷（仅 Java 层：不投放 libusign.so）"
  export USIGN_NO_NATIVE=1
else
  log_info "注入签名伪造载荷（Java + native 两层，hookLevel=$HOOK_LEVEL）"
  export USIGN_HOOK_LEVEL="$HOOK_LEVEL"
fi
python3 "$_HERE/run.py" "$IN_APK" "$OUT_APK"

# ── 产物自检（不签名，只验证结构合法）──────────────────────────────────
log_info "产物自检"
_ROOT="$(cd "$_HERE/../.." && pwd)"
python3 - "$OUT_APK" "$IN_APK" "$_HERE/payload" "$_ROOT" <<'PY'
import base64
import hashlib
import json
import os
import struct
import sys
import tempfile
import zipfile
import zlib

apk, in_apk, payload_dir, root = sys.argv[1:5]
sys.path.insert(0, root)
import importlib.util as _u
spec = _u.spec_from_file_location('_axml', os.path.join(root, 'scripts/uncheck/axml_edit.py'))
AE = _u.module_from_spec(spec); spec.loader.exec_module(AE)


def fail(msg):
    print('❌ ' + msg, file=sys.stderr)
    sys.exit(1)


with zipfile.ZipFile(apk) as z, zipfile.ZipFile(in_apk) as zi:
    names = z.namelist()
    dups = sorted({n for n in names if names.count(n) > 1})
    if dups:
        fail(f'产物含重复条目: {dups}')
    dexes = sorted(n for n in names if n.startswith('classes') and n.endswith('.dex'))
    if not dexes:
        fail('产物里没有任何 classes*.dex')
    blobs = {}
    for n in dexes:
        blob = z.read(n)
        blobs[n] = blob
        if blob[:4] != b'dex\n':
            fail(f'{n} magic 非法')
        ck, = struct.unpack_from('<I', blob, 8)
        if ck != (zlib.adler32(blob[12:]) & 0xFFFFFFFF):
            fail(f'{n} checksum 不自洽')
        if blob[12:32] != hashlib.sha1(blob[32:]).digest():
            fail(f'{n} SHA-1 签名不自洽')

    # 引导 dex 必须来自 payload/boot.dex，且恰好一个新 dex
    boot_src = open(os.path.join(payload_dir, 'boot.dex'), 'rb').read()
    boot_dex = [n for n in dexes if blobs[n] == boot_src]
    if len(boot_dex) != 1:
        fail(f'引导 dex 应恰好 1 个且等于 payload/boot.dex，实际 {boot_dex}')
    if b'com/nc/uncheck/SigFixApp' not in boot_src or b'com/nc/uncheck/SigFix;' not in boot_src:
        fail('boot.dex 缺 SigFixApp/SigFix')
    in_dexes = sorted(n for n in zi.namelist()
                      if n.startswith('classes') and n.endswith('.dex'))
    for n in in_dexes:
        if n not in blobs or blobs[n] != zi.read(n):
            fail(f'原包 dex 被改写或丢失: {n}')
    if len(dexes) != len(in_dexes) + 1:
        fail(f'产物 dex 数量不对：原包 {len(in_dexes)} 个 + 1 个引导 dex，实际 {dexes}')
    if boot_dex[0] in in_dexes:
        fail(f'引导 dex 覆盖了原包已有 dex: {boot_dex[0]}')

    # origin / payload.dex 必须和源文件逐字节一致
    in_bytes = open(in_apk, 'rb').read()
    if z.read('assets/nc_sigfix/origin.apk') != in_bytes:
        fail('assets/nc_sigfix/origin.apk 不是输入 APK 的逐字节副本')
    payload_src = open(os.path.join(payload_dir, 'payload.dex'), 'rb').read()
    if z.read('assets/nc_sigfix/payload.dex') != payload_src:
        fail('assets/nc_sigfix/payload.dex 与 payload/payload.dex 不一致')

    # Manifest android:name → SigFixApp + 按需 extractNativeLibs=true
    mf_bytes = z.read('AndroidManifest.xml')
    with tempfile.NamedTemporaryFile(suffix='.xml', delete=False) as tf:
        tf.write(mf_bytes); mf_path = tf.name
    try:
        app_name = AE.get_app_name(mf_path)
        if app_name != 'com.nc.uncheck.SigFixApp':
            fail(f'Manifest android:name = {app_name!r}（应 com.nc.uncheck.SigFixApp）')
        # 读 extractNativeLibs 布尔值
        data = mf_bytes
        pool = None
        for (ct, off, hs, sz) in AE.iter_chunks(data):
            if ct == AE.RES_STRING_POOL_TYPE:
                pool = AE.StringPool(data, off); break
        native_val = None
        if pool is not None:
            found = AE.find_application_element(data, pool)
            if found:
                eo, hs, _sz, astart, acount, asz = found
                for (ns, name, raw, vtype, vdata) in AE.read_attrs(data, eo, hs, astart, acount, asz):
                    if pool.strings[name] == 'extractNativeLibs':
                        native_val = bool(vdata)
        # 原包 Application 名 → sigfix.json originalApp
        with tempfile.NamedTemporaryFile(suffix='.xml', delete=False) as tf2:
            tf2.write(zi.read('AndroidManifest.xml')); in_mf = tf2.name
        try:
            orig_manifest = AE.parse_manifest(in_mf)
        finally:
            os.unlink(in_mf)
        orig_app = ''
        _ac = orig_manifest.get('app_class') or ''
        if _ac.startswith('L') and _ac.endswith(';'):
            orig_app = _ac[1:-1].replace('/', '.')
        cfg = json.loads(z.read('assets/nc_sigfix/sigfix.json').decode('utf-8'))
        if set(('cert', 'originalApp', 'hookLevel')) - set(cfg):
            fail('sigfix.json 缺字段')
        if cfg.get('originalApp', '') != orig_app:
            fail(f"sigfix.json originalApp={cfg.get('originalApp')!r}，应为 {orig_app!r}")
        if not isinstance(cfg.get('hookLevel'), int) or not (1 <= cfg['hookLevel'] <= 6):
            fail(f"sigfix.json hookLevel 非法: {cfg.get('hookLevel')!r}")
        if os.environ.get('USIGN_NO_SIGFIX') != '1':
            from scripts.lib import apk_signing as _signing
            want_cert = base64.b64encode(
                _signing.extract_apk_cert(in_apk, v1_fallback=True)).decode('ascii')
            if cfg.get('cert', '') != want_cert:
                fail('sigfix.json cert 与输入 APK 原证书不一致')
        # libusign 投放 & extractNativeLibs / sha 对齐
        libs = sorted(n for n in names
                      if n.startswith('lib/') and n.endswith('/libusign.so'))
        so_map = {'lib/arm64-v8a/libusign.so': 'libusign_arm64.so',
                  'lib/armeabi-v7a/libusign.so': 'libusign_armv7.so'}
        for n in libs:
            if n not in so_map:
                fail(f'未知 ABI 的 libusign.so: {n}')
            want = open(os.path.join(payload_dir, 'lib', so_map[n]), 'rb').read()
            if z.read(n) != want:
                fail(f'{n} 与 payload/lib/{so_map[n]} 不一致')
        if libs and native_val is not True:
            fail('投放了 libusign.so 但 extractNativeLibs 不是 true')
    finally:
        os.unlink(mf_path)

    # resources.arsc：STORED + 4 字节对齐
    if 'resources.arsc' in names:
        info = z.getinfo('resources.arsc')
        if info.compress_type != zipfile.ZIP_STORED:
            fail('resources.arsc 必须 STORED')
        off = info.header_offset
        nl = struct.unpack_from('<H', mf_raw := open(apk, 'rb').read(), off + 26)[0]
        el = struct.unpack_from('<H', mf_raw, off + 28)[0]
        if (off + 30 + nl + el) % 4 != 0:
            fail('resources.arsc 数据偏移未 4 字节对齐')

print(f'✅ {len(dexes)} 个 dex 结构均合法')
print(f'   引导器载荷在 {boot_dex[0]}（新建 dex = payload/boot.dex，原 dex 逐字节未改）')
print(f'   Manifest=SigFixApp / origin==输入 / payload.dex 一致 / sigfix.json 校验通过')
print(f'   dex 清单: {", ".join(dexes)}')
PY

log_info "完成: $OUT_APK"
log_info "产物未签名 —— 请自行签："
log_info "  apksigner sign --ks <你的.jks> --out <最终.apk> $OUT_APK"
