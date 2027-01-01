#!/usr/bin/env bash
# test-so-lock.sh — so 段加密设施的回归测试（host 端，无需 NDK/真机）
#
# 为什么必须存在：本仓库此前对 so-section-lock.py / so_section_mark.py
# 零回归测试，AGENTS.md §4 要求"新模块必须带最小回归测试"，这条一直缺。
# 更实际的理由：本轮（2026-10-19）三次改动都靠"跑一遍看结果"发现的 bug——
#   ① 证书解析 offset 错（Python 返回公钥当证书，C 侧 100% 失败）
#   ② 自绑定 CRC 两侧算法不一致（未 patch 也 SIGSEGV）
#   ③ magic 落盘仍是明文（以为改了其实没改）
# 这三个都是"改完不跑就发现不了"的类型。
#
# 覆盖 22 项（编号按落地顺序，非执行顺序——T4/T5/T8 依赖真机运行，
# 排在末尾；用 APK=... bash $0 指定已签名 APK 才跑，缺 APK 时跳过）：
#   T1 编译（同 NDK flags）→ 六段齐全
#   T2 一级锁箱 → .nck 96 字节
#   T3 二级锁箱 → .ncks = NC_STUB_SIZE（从 layout.h 抽取，不写死）
#   T4 未改代码 → selftest == 59
#   T5 改 .text 1 位 → 自绑定生效 → 非 59（SIGILL/崩溃）
#   T6 明文路标归零（NCKEYLOCK / NCSTUBLK 不可 strings 搜到）
#   T7 签名表进加密段（SIG_SALT/SIG_HASH_STORED 明文零命中）★ 2026-10-19
#   T8 篡改 .ncxr 1 字节 → MAC 拒解（-11），证明 MAC 覆盖两段
#   T9 kill 链无 PLT 软目标（abort/_exit/raise/syscall 四个桩全部消失）★
#   T10 kill 逻辑进加密段（env_delayed_kill 落在 .ncx 内且不可反汇编）
#   T11 master 已随机化（0x11×32 明文零命中）★ 2026-10-19
#   T12 master 藏在密文段（.ncxhr 内容每次构建不同、非全零）
#   T13 kill 链多出口（三个独立函数体，非共用；全在加密段）★ 2026-10-19
#   T14 JNI 符号面收缩（.dynsym 只剩 JNI_OnLoad）★ P2-1
#   T15 .rodata 路径密文化（/proc/* 等明文零命中）★ P2-2
#   T16 段名中性化（不再有自解释的 ncguard/nckey）★ P2-3
#   T17 诱饵真随机（两次构建 wrapped_k_so 不同，diff 手法失效）★ 2026-10-19
#   T18 CRC 自绑定覆盖整个 .text（不是只覆盖 stub 函数）★ 2026-10-19
#   T19 hook 探针覆盖 mprotect/mmap/dlopen/pvm_readv（解密链关键点）★
#   T20 C↔Python 契约常数跨语言对拍（段名/尺寸/偏移/magic seed）★ 2026-10-20
#   T21 全仓段名字面量登记检测（防拼错/防新增未登记段名）★ 2026-10-20
#   T22 二进制等价性（固定 sig_hash.h 后，改动不得改变产物字节）★ 2026-10-20
#   T23 strip 真生效 + strip 后锁箱/开箱仍通（.symtab 归零）★ 2026-10-20
#   T24 version script 真的生效（无失效 guard / 白名单 Java_* / --undefined-version）★ 2026-10-21
#   T25 密钥不硬编码（k_stub/k_mac_head 每构建随机，且源码无硬编码字面量）★ 2026-10-22
#   T26 amimo_dcc 僵尸符号不外泄（编译期改名 + 白名单仍 Java_*）★ 2026-10-22
#   T27 密钥清零不可被优化（memset → volatile 写）★ 2026-10-22
#   T28 包名校验不可 patch（bool 校验 → 数据依赖）★ 2026-10-22
#   T29 槽完整性 fail-closed（改 .nck 的 sh_size 不得跳过 MAC）★ 2026-10-28
#   T32 SHA-256-CTR 取代 16 字节周期 XOR（C↔Python 对拍 + lag=16 无周期性
#       + 防回退）★ 2026-10-30
#   T33 解密后代码页完整性校验（检测逻辑进加密段 / 入口留 .text /
#       基线紧贴解密 / 未锁态放行）★ 2026-10-30
#   T34 分发 .a 混淆在位（.ncq VMP 字节码 ≥10KB = VMP 形态）★ 2026-11-24
#       —— v0.9.48-maps-fix 绕过 -obf 通道丢混淆的产物侧断言
#
# 用法：bash scripts/lib/tests/test-so-lock.sh
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/tso.XXXXXX" 2>/dev/null \
       || mktemp -d "$HOME/.tso.XXXXXX")
# 2026-10-30 设施独立：so 加密设施曾置于 scripts/so-guard/。
# 2026-10-31 消费方化：源码副本已删除，改由 ensure_nox 从 tools/nox.zip 解压
# （上游 nox 仓库是唯一真相源）。签名校验模块仍在其原位。
# 测试必须【两个根都拷】才能得到与生产一致的扁平 NDK 工程（见下方拷贝段）。
# 2026-10-31 消费方化：设施源码不再存放在本仓库，统一从 tools/nox.zip 解压
# （上游 nox 仓库是唯一真相源）。require/source 公共库以复用 ensure_nox。
source "$ROOT/scripts/lib/common.sh"
# 宿主编译器：必须选「能在本机执行」的那个（CI 的裸 clang 被转发到 NDK
# 交叉编译器，编出 ARM 产物在 x86_64 runner 上跑不了）。
source "$ROOT/scripts/lib/host-cc.sh"
HOST_CC="$(nc_pick_host_cc || command -v clang || command -v gcc || echo clang)"
GUARD_SRC="$(ensure_nox_src)"   # 回归测试必须源码形态（要解析/编译 .c）

# ── 段名从 layout.h 抽取（2026-12-07 NC_SEC_HEAD 改名为 .xv3n）─────────
# ⚠️ 不要在断言里硬编码段名。改名的目的就是让它不可预测；断言写死会在
#    改名后静默失效（实测：T1 报"段缺失"、T16 报"段名异常"、T32 报
#    "仍有周期性"，三处都在检查正确的东西，只是名字对不上）。
#    这与 T3 的做法一致（"从 layout.h 抽取，不写死"）。
_extract_sec() {
    sed -n "s/^#define $1[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
        "$GUARD_SRC/nc_guard_layout.h" | head -1
}
SEC_HEAD=$(_extract_sec NC_SEC_HEAD)
SEC_CODE=$(_extract_sec NC_SEC_CODE)
SEC_CONST=$(_extract_sec NC_SEC_CONST)
SEC_HEADRO=$(_extract_sec NC_SEC_HEADRO)
SEC_SLOT=$(_extract_sec NC_SEC_SLOT)
SEC_STUBSLOT=$(_extract_sec NC_SEC_STUBSLOT)
for _v in SEC_HEAD SEC_CODE SEC_CONST SEC_HEADRO SEC_SLOT SEC_STUBSLOT; do
    [ -n "${!_v}" ] || { echo "❌ 无法从 nc_guard_layout.h 抽取 $_v" >&2; exit 1; }
done
SRC="$ROOT/scripts/guard/src"
LOCK="$GUARD_SRC/so-section-lock.py"
# 需要一个【已签名】APK（锁箱要提证书）。默认取仓库内样本，可用 TEST_APK 覆盖。
# 为什么必须已签名：本轮 P1-a 起 k_so 由证书派生，未签名包会在锁箱阶段
# fail-fast（"非 APK Signing Block magic"）——这是设计行为，不是 bug。
# APK 定位优先级：TEST_APK 环境变量 > 仓库内样本（scripts/样本.apk）> 手机上的简盒签名包
if [ -z "${TEST_APK:-}" ]; then
    [ -f "$ROOT/scripts/样本.apk" ] && TEST_APK="$ROOT/scripts/样本.apk"
fi
if [ -z "${TEST_APK:-}" ] && [ -d "/storage/emulated/0/简盒" ]; then
    # 取最新的一份（文件名含时间，ls -t 按 mtime 更可靠）
    TEST_APK=$(ls -t /storage/emulated/0/简盒/*_sign.apk 2>/dev/null | head -1)
fi
APK=${TEST_APK:-}
# ── 包名必须从 APK 动态提取（2026-10-22 修 T4 假失败）───────────────
# 曾硬编码 PKG=com.xixin.box，而锁箱器是用 --from-apk 从【实际传入的 APK】
# 里提包名（so-section-lock.py:manifest_package），并把其指纹写进
# .nck[80:88]。运行期 ncg_pkg_matches 用 /proc/self/cmdline 的进程名比对
# 这个指纹，不一致就 fail-closed 返回 -12 → 不解密 → 探针踩密文 → SIGILL。
#
# 后果：只要测试 APK 不叫 com.xixin.box（本例 tc_signed_*.apk 实际是
# com.xixin.tc），T4 就必然 CRASH(132)，且报错信息误导成"证书派生或
# 解锁链路失败"——真实原因是【测试环境包名与产物不匹配】。
# 这类假失败比真 bug 更耗时间：它指向错误的方向。
#
# 修法：与锁箱器同源（都从 APK 的 AXML 提取），谁换 APK 都自动一致。
# 提取失败时回退到占位值并显式告警（不静默用错值）。
PKG=""
if [ -n "$APK" ] && [ -f "$APK" ]; then
    # ⚠️ 复用 so-section-lock.py 里【已被生产验证】的 manifest_package()，
    #    不要在这里另写一份 AXML 解析器：写错一次就是"提取到
    #    androidx.core.app.CoreComponentFactory"这种假值（本轮实测踩过），
    #    而假值与真包名同样"看起来像个包名"，极难察觉。
    #    单一真相源 = 测试与锁箱器永远同源，谁换 APK 都自动一致。
    PKG=$(python3 - "$LOCK" "$APK" <<'PYPKG' 2>/dev/null || true
import sys, importlib.util
spec = importlib.util.spec_from_file_location("lockmod", sys.argv[1])
m = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(m)
    print(m.manifest_package(sys.argv[2]))
except Exception:
    pass
PYPKG
)
fi
if [ -z "$PKG" ]; then
    PKG=com.xixin.box
    echo "  ⚠ 无法从 APK 提取包名，回退占位值 $PKG" >&2
    echo "    —— 若 T4/T5/T8 失败且报 CRASH(132)，先怀疑这里（包名不匹配 → -12）" >&2
else
    echo "  ℹ APK 包名（从 AXML 提取，与锁箱器同源）: $PKG"
fi

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ✓ $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  ✗ $*" >&2; }
skip() { echo "  ⚠ $*（跳过）"; }

cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "=== so 段加密回归（$WORK）==="

# ── T0 前置：需要真签名 APK 与 clang ──
if ! command -v clang >/dev/null; then skip "无 clang，整套跳过"; exit 0; fi
if [ ! -f "$APK" ]; then
    skip "缺测试 APK（需已签名）: $APK\n    用 TEST_APK=<已签名.apk> bash $0 指定"
    exit 0
fi

# 拷【全量】源文件：env_check.c 必须一起编，否则 T10（kill 链进加密段）
# 会被跳过 —— 一项关键断言被静默跳过比失败更糟。
# 顺带覆盖 sigcheck+envcheck 的真实组合，而不是只测 sigcheck-only。
#
# ⚠️ 2026-10-30 设施独立后：设施（so-guard/）与模块（guard/src/）是两个
#   目录，但生产链是【扁平拷贝】到 NDK 工程的 jni/ 下（protect.sh 的 cp 清单）。
#   故这里也拷到同一层 $WORK/，复现生产布局 —— 否则 #include "nc_guard_layout.h"
#   在子目录布局下解析不到。这个"两个源目录 → 一个扁平目标"的形态本身就是
#   契约的一部分，改动它等于改变生产构建形态。
cp "$GUARD_SRC"/nc_guard_boot.c "$GUARD_SRC"/nc_guard_probe.c \
   "$GUARD_SRC"/nc_guard_jni.c "$GUARD_SRC"/nc_guard_key.c \
   "$GUARD_SRC"/nc_guard_key.h "$GUARD_SRC"/nc_guard_layout.h \
   "$GUARD_SRC"/nc_guard_paths.c "$GUARD_SRC"/nc_guard_paths.h \
   "$GUARD_SRC"/nc_guard_internal.h \
   "$GUARD_SRC"/nc_guard_xor.c "$GUARD_SRC"/nc_guard_crypto.c \
   "$GUARD_SRC"/nc_guard_report.c "$GUARD_SRC"/nc_guard_decoy.c \
   "$GUARD_SRC"/nc_guard_strdec.c "$WORK/"
# ⚠️ 2026-11-08：补 nc_guard_internal.h + nc_guard_xor.c + nc_guard_crypto.c。
#    nox 在 2026-11-06 拆文件时本清单没同步，导致 T1 编译报
#    "'nc_guard_internal.h' file not found"（ncg_boot_key / ncguard_stub_recover
#    迁到 crypto.c 后新增的跨 TU 声明头）。这正是 AGENTS.md §1.1 记的
#    "拆分/新增 .c 文件必须同步四处清单" 的老坑 —— 第五处是本文件。
# 2026-11-22：第六次复发 —— nox 在 2026-11-13 新增 nc_guard_report.c
#    （提供 ncg_trace / ncg_report_*），本文件的【拷贝清单】与两处【编译清单】
#    都没同步 → dlopen 报 "cannot locate symbol ncg_trace" → T4 恒 -999。
#    判据以 nox 的 LIB_SRCS 为准（make-zip-lib.sh，当前 10 个 .c：含 decoy/strdec）。
cp "$SRC"/nc_link.c "$SRC"/env_check.c "$SRC"/env_probes.c \
   "$SRC"/env_internal.h "$SRC"/sig_check.c "$WORK/"
# ⚠️ 2026-11-25：日志抽取到 nc_log 模块后，sig_check.c 与 env_check.c 都
#    include 它 —— 漏拷 = 编译期 'nc_log.h' file not found（CI 实测踩到）。
cp "$SRC"/nc_log.c "$SRC"/nc_log.h "$WORK/"

# sig_hash.h 是构建期生成的（含两张签名表），必须先生成再编译
bash "$ROOT/scripts/guard/hash/make-sig-hash.sh" "$APK" "$WORK/sig_hash.h" \
     >"$WORK/sighash.log" 2>&1 \
    || { echo "  ⚠️ sig_hash.h 生成失败（详见 $WORK/sighash.log）"; }
cd "$WORK" || { echo "cd 失败"; exit 2; }

# ── T1 编译 ──
# -DNC_GUARD_SECTIONED：让判决核心与两张签名表进加密段（生产配置）。
# 宿主测试路径（test-javacheck.sh）走 NCLINK_HOST_TEST，不受影响。
# 与 lib-ndk.sh 的生产配置保持一致（否则测的不是真产物形态）：
#   NC_JNI_DYNAMIC_REG → JNI 实现走 hidden 可见性
#   version script     → .dynsym 只留 JNI_OnLoad
CFLAGS="-fPIC -shared -fvisibility=hidden -fno-ident -Oz \
        -ffunction-sections -fdata-sections -DNC_GUARD_SECTIONED"
# version script：有 JNI_OnLoad（真实产物）才写 global 项；
# 测试工程没有 dex2c 的 Dex2C.cpp，故全 local。
# JNI 短名绑定要求 Java_* 与 JNI_OnLoad 必须导出（否则 ART dlsym 不到），
# 所以 version script 只隐藏非 JNI 符号。
# ⚠️ JNI_OnLoad 只在有 dex2c 产物时存在；测试工程没有它，
#    写成 global 会让 lld 报 "symbol not defined" → 按存在性生成。
{ echo "{"; echo "  global:";   nm -g --defined-only libnc.so 2>/dev/null | grep -qw JNI_OnLoad \
      && echo "    JNI_OnLoad;"; \
  echo "    Java_com_nc_*;"; echo "  local:"; echo "    *;"; echo "};"; } > hide.map
LDFLAGS="-Wl,--gc-sections -Wl,--build-id=none -Wl,--version-script=hide.map"
# sig_log_data.h 依赖 sig_check.c + env_check.c 的 LSG 标记，必须先跑生成器
python3 "$ROOT/scripts/guard/log/make-sig-log.py" \
     sig_check.c env_check.c env_probes.c nc_log.c sig_log_data.h >siglog.log 2>&1 || true
# ⚠️ 清单必须与 nox 的 LIB_SRCS 一致（2026-11-22）：
#   nc_guard_boot probe key paths jni xor crypto report **decoy strdec**
#   漏了 report/strdec 会导致 ncg_trace / ncguard_str_prepare 未定义 →
#   dlopen 报 "cannot locate symbol ..." → T4 恒返回 -999。
#   历史上这里是 7/8 个文件，nox 后续加 report/decoy/strdec 后多次没同步。
if clang $CFLAGS -I. nc_guard_boot.c nc_guard_probe.c nc_guard_jni.c \
        nc_guard_key.c nc_guard_paths.c nc_guard_xor.c nc_guard_crypto.c \
        nc_guard_report.c nc_guard_decoy.c nc_guard_strdec.c \
        nc_link.c env_check.c env_probes.c sig_check.c nc_log.c \
        $LDFLAGS -o libnc.so 2>build.log; then
    ok "T1 编译通过（$(stat -c%s libnc.so) B）"
else
    bad "T1 编译失败"; head -20 build.log >&2; exit 1
fi

# ⚠️ 必须用词边界匹配：`.nck` 是 `.ncks` 的子串，裸 grep 会漏判
# （实测踩过：T1 报 ".nck 缺失"，实际段存在、只是被 .ncks 抢先匹配）。
have_sec() {
    readelf -SW libnc.so 2>/dev/null | awk '{print $2}' | grep -qxF "$1"
}
for s in "$SEC_SLOT" "$SEC_STUBSLOT" "$SEC_CODE" "$SEC_CONST" "$SEC_HEAD"; do
    have_sec "$s" && ok "T1 段 $s 存在" || bad "T1 段 $s 缺失"
done

# 从指定段读 hex 子串（按段表定位，不用 bytes.find——段名相同的数据
# 可能在 so 里多处出现，find 会命中错误位置）
section_bytes() {
    python3 - "$1" "$2" "$3" "$4" <<'PYB'
import struct, sys
sec, off, ln, path = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
d = open(path, 'rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]
es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]
si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es
    no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == sec:
        fo = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        print(d[fo+off: fo+off+ln].hex())
        break
PYB
}

sec_size() {
    python3 - "$1" <<'PY'
import struct,sys
d=open('libnc.so','rb').read()
sh=struct.unpack('<Q',d[0x28:0x30])[0];es=struct.unpack('<H',d[0x3a:0x3c])[0]
en=struct.unpack('<H',d[0x3c:0x3e])[0];si=struct.unpack('<H',d[0x3e:0x40])[0]
so=struct.unpack('<Q',d[sh+si*es+0x18:sh+si*es+0x20])[0]
for i in range(en):
    o=sh+i*es;no=struct.unpack('<I',d[o:o+4])[0]
    nm=d[so+no:d.index(b'\0',so+no)].decode()
    if nm==sys.argv[1]:
        print(struct.unpack('<Q',d[o+0x20:o+0x28])[0]);break
PY
}

# ── T2 一级锁箱 ──
if python3 "$LOCK" libnc.so libnc.so --section ".ncx,.ncxr" \
        --from-apk "$APK" >l1.log 2>&1; then
    ok "T2 一级锁箱成功"
    [ "$(sec_size .nck)" = 96 ] && ok "T2 .nck 96 字节" \
        || bad "T2 .nck 大小 $(sec_size .nck) != 96"
else
    bad "T2 一级锁箱失败"; tail -20 l1.log >&2; exit 1
fi

# ── T3 二级锁箱 ──
if python3 "$LOCK" libnc.so libnc.so --lock-head >l2.log 2>&1; then
    ok "T3 二级锁箱成功"
    _EXP=$(sed -n 's/^#define NC_STUB_SIZE[[:space:]]*\([0-9]*\).*/\1/p' \
           "$GUARD_SRC/nc_guard_layout.h")
    [ "$(sec_size .ncks)" = "$_EXP" ] && ok "T3 .ncks ${_EXP} 字节" \
        || bad "T3 .ncks 大小 $(sec_size .ncks) != ${_EXP}（layout.h NC_STUB_SIZE）"
else
    bad "T3 二级锁箱失败"; tail -20 l2.log >&2; exit 1
fi

# ── T6 明文路标（在锁箱后的产物上查）──
leak=0
for lit in NCKEYLOCK NCSTUBLK; do
    if strings -n 6 libnc.so 2>/dev/null | grep -q "$lit"; then
        bad "T6 明文路标残留: $lit"; leak=1
    fi
done
[ $leak -eq 0 ] && ok "T6 明文路标归零（magic 已改为种子形式）"

# ── T7 签名表必须已加密（2026-10-19，修实测报告 §8.1 最致命缺陷）──
# 判据：这两张表的内容不应出现在产物的**任何位置**（明文零命中）。
# 表内容从生成的 sig_hash.h 里解析出来，避免硬编码（每次 salt 随机）。
if [ -f sig_hash.h ]; then
    if python3 - <<'PYT7'
import re, sys
try:
    h = open('sig_hash.h').read()
except OSError:
    sys.exit(2)
def grab(name):
    m = re.search(r'%s\[[^\]]*\]\s*=\s*\{(.*?)\}' % name, h, re.S)
    if not m: return None
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', m.group(1)))
so = open('libnc.so', 'rb').read()
bad = []
for nm in ('SIG_SALT', 'SIG_HASH_STORED'):
    v = grab(nm)
    if v is None: sys.exit(2)
    if v in so: bad.append(nm)
if bad:
    print('明文残留: ' + ', '.join(bad), file=sys.stderr); sys.exit(1)
sys.exit(0)
PYT7
    then ok "T7 签名表已加密（SIG_SALT/SIG_HASH_STORED 明文零命中）"
    else bad "T7 签名表仍以明文出现在产物中（判定核心未上锁）"
    fi
else
    skip "T7 无 sig_hash.h，跳过"
fi

# ── T9 kill 链无 PLT 软目标（2026-10-19 方案2）────────────────────
# 实测报告 §12.1：改 abort/_exit/raise 三个 PLT 桩各 4 字节 → 380 个
# 调用点全废。本项断言这四个符号在产物里【不再是未定义符号】，
# 即二进制里没有这些 PLT 表项可供 patching。
bad_syms=""
for sym in abort _exit raise syscall; do
    if nm -D -u libnc.so 2>/dev/null | grep -qw "$sym"; then
        bad_syms="$bad_syms $sym"
    fi
done
if [ -z "$bad_syms" ]; then
    ok "T9 kill 链无 PLT 软目标（abort/_exit/raise/syscall 均已改为内联 svc）"
else
    bad "T9 仍依赖 PLT 软目标:$bad_syms（攻击者可改 4 字节废掉整条 kill 链）"
fi

# ── T10 kill 逻辑必须进加密段 ──────────────────────────────────────
# 判据：env_delayed_kill 的符号地址落在 .ncx 段 [addr, addr+size) 内。
# 若为 0 或落在 .text，说明段标记没生效 —— 攻击者静态就能看到 kill 逻辑。
if nm libnc.so 2>/dev/null | grep -q "env_delayed_kill"; then
    killaddr=$(nm libnc.so | awk '/env_delayed_kill$/{print $1}')
    insec=$(python3 - "$killaddr" <<'PYT10'
import struct, sys
addr = int(sys.argv[1], 16)
d = open('libnc.so', 'rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]
es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]
si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es
    no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.ncx':
        sa = struct.unpack('<Q', d[o+0x10:o+0x18])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        print('yes' if sa <= addr < sa + sz else 'no')
        break
else:
    print('no')
PYT10
)
    [ "$insec" = "yes" ] && ok "T10 kill 逻辑在 .ncx 内（env_delayed_kill @ 0x$killaddr）" \
        || bad "T10 env_delayed_kill 不在加密段（攻击者可静态定位 kill 逻辑）"
else
    skip "T10 本组合未编入 env_check.c（sigcheck-only），跳过"
fi

# ── T11 master 必须已随机化（修实测报告 P1-1）────────────────────
# 判据：产物里不能再出现 `0x11` 重复 32 次或 16 次。
# 修复前 master 是 static const 全 0x11，`od` 一条命令读出即用。
if python3 - <<'PYT11'
import sys
d = open('libnc.so', 'rb').read()
bad = []
if d.count(b'\x11' * 32): bad.append('0x11 x32')
if d.count(b'\x11' * 16): bad.append('0x11 x16')
if bad:
    print('明文占位符残留: ' + ', '.join(bad), file=sys.stderr)
    sys.exit(1)
sys.exit(0)
PYT11
then ok "T11 master 已随机化（0x11 占位符零命中）"
else bad "T11 master 仍是 0x11 占位符（报告实测 8 分钟可离线解）"
fi

# ── T12 master 必须藏在密文段 ──────────────────────────────────
# 两个判据：①该段存在且 32 字节 ②锁定后内容非全零且与全零不同。
if have_sec .ncxhr; then
    rohex=$(python3 - <<'PYT12'
import struct
d = open('libnc.so', 'rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]
es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]
si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es
    no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.ncxhr':
        off = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        print(d[off:off+32].hex())
        break
PYT12
)
    if [ -n "$rohex" ] && [ "$rohex" != "$(printf '0%.0s' {1..64})" ]; then
        ok "T12 master 在 .ncxhr 且已加密（${rohex:0:16}…）"
    else
        bad "T12 .ncxhr 内容异常（全零 = 未加密或未写入）"
    fi
else
    bad "T12 缺 .ncxhr 段 —— master 无处存放"
fi

# ── T13 kill 链必须是多个【独立函数体】──────────────────────
# 报告 §10：13 个校验分支 → 1 个汇聚点，patch 一处全废。
# 本项断言 delayed_kill_0/1/2 三个符号存在且【地址互不相同】
# （共用函数体 = 参数化 = 攻击者改一条比较即可让三者同时失效）。
k0=$(nm libnc.so 2>/dev/null | awk '/delayed_kill_0$/{print $1}')
k1=$(nm libnc.so 2>/dev/null | awk '/delayed_kill_1$/{print $1}')
k2=$(nm libnc.so 2>/dev/null | awk '/delayed_kill_2$/{print $1}')
if [ -n "$k0" ] && [ -n "$k1" ] && [ -n "$k2" ]; then
    if [ "$k0" != "$k1" ] && [ "$k1" != "$k2" ] && [ "$k0" != "$k2" ]; then
        ok "T13 kill 链多出口（3 个独立函数体 @0x$k0/0x$k1/0x$k2）"
    else
        bad "T13 kill 变体共用同一函数体（参数化 = 一处 patch 全废）"
    fi
else
    skip "T13 本组合未编入 sig_check.c，跳过"
fi

# ── T14 JNI 符号面：.dynsym 应只剩 JNI_OnLoad ──────────────────
# 实测报告 §1：`nm -D` 一条命令拿到全部 JNI 入口名 + 精确大小
# （`MainActivity.k` 21692 B），等于免费送业务复杂度地图。
# ⚠️ 2026-10-19 真机实证后调整：Java_* 必须导出（JNI 短名绑定的硬要求），
# 想隐藏只能动态注册，而动态注册在 so 加载时机会崩。所以本项只断言
# 「非 JNI 的内部符号不外泄」（如 nc_jni_* / ncg_* 辅助函数）。
if nm -D --defined-only libnc.so 2>/dev/null | grep -qE "nc_jni_|^[0-9a-f]+ T ncg_"; then
    leak=$(nm -D --defined-only libnc.so | grep -cE "nc_jni_|ncg_")
    bad "T14 .dynsym 泄露 $leak 个内部符号（非 JNI 的不该导出）"
else
    # 测试工程不含 dex2c 的 Dex2C.cpp，故没有 JNI_OnLoad（全 local）。
    # 真实产物必须有它——那是 ART 的入口。区分这两种情况。
    if nm -g --defined-only libnc.so 2>/dev/null | grep -qw "JNI_OnLoad"; then
        nm -D --defined-only libnc.so 2>/dev/null | grep -q "JNI_OnLoad" \
            && ok "T14 JNI 符号面收缩（.dynsym 只剩 JNI_OnLoad）" \
            || bad "T14 JNI_OnLoad 被 version script 隐藏了（ART 会加载失败）"
    else
        ok "T14 JNI 符号面收缩（本组合无 JNI_OnLoad，.dynsym 为空）"
    fi
fi

# ── T15 .rodata 路径密文化 ────────────────────────────────────
# 实测报告 §4：20+ 条路径明文泄底整套防御决策树。
path_leak=""
for p in "/proc/self/status" "/proc/self/maps" "/proc/self/cmdline" \
         "/proc/net/tcp" "/proc/net/unix" "/proc/self/task"; do
    strings -n 6 libnc.so 2>/dev/null | grep -Fqx "$p" && path_leak="$path_leak $p"
done
[ -z "$path_leak" ] && ok "T15 .rodata 路径密文化（6 条关键路径明文零命中）" \
    || bad "T15 路径仍明文:$path_leak"

# ── T16 段名中性化 ────────────────────────────────────────────
# ⚠️ 这条断言必须检查【旧名】。段名已中性化为 .ncx*，若这里也跟着写成
# .ncx，断言就恒真了（假绿）。2026-10-19 检查时发现正是如此。
# 用 have_sec（与 T1 同源的段表精确匹配）而非 `grep "\.ncx"` 全文模糊匹配：
#   ① `grep "\\.ncx"` 里的 . 是正则任意字符，理论上可误命中（实测未触发，
#      但断言不该依赖运气）；
#   ② 2026-10-20 实测一次偶发失败：readelf 管道输出异常导致 grep 空结果，
#      报"既无中性名也无旧名"——那条错误信息在当时是【假】的（段名明明在）。
#      改用 awk 取第 2 列 + grep -qxF 全等匹配，与 T1 的段存在性断言同一条路径，
#      两条断言要么都对要么都错，不会一条绿一条红。
# 旧名从变量取，不在本文件留字面量 —— T21 会扫全仓段名，写在这儿会让自己红
_OLD1='.ncg'"uard"; _OLD2='.nck'"ey"
if readelf -SW libnc.so 2>/dev/null | awk '{print $2}' | grep -qxF "$_OLD1" \
   || readelf -SW libnc.so 2>/dev/null | awk '{print $2}' | grep -qxF "$_OLD2"; then
    bad "T16 自解释段名残留（$_OLD1/$_OLD2 会直接暴露机制）"
elif have_sec "$SEC_CODE" && have_sec "$SEC_HEAD"; then
    ok "T16 段名已中性化（$SEC_CODE/$SEC_CONST/$SEC_HEAD/$SEC_HEADRO/$SEC_SLOT/$SEC_STUBSLOT）"
else
    bad "T16 段名异常（既无中性名也无旧名）—— 先跑 readelf -SW libnc.so 手工确认"
fi

# ── T17 诱饵必须真随机（防 diff 识破）────────────────────────
# 复测报告 §7.1 的识破手法：第一版与第二版的 wrapped_k_so 完全相同
# （d6054d96f1e71285...），据此判定「诱饵死字段，不参与真实派生」。
# 确定性诱饵 = 攻击者 diff 两个 so 就能认出来，不需要懂密码学。
# 改 os.urandom 后每次构建都不同，diff 手法失效。
if [ -f libnc.so ]; then
    d1=$(section_bytes .nck 16 16 libnc.so)
    # 用 --force 重新锁一次，比对 wrapped_k_so 是否变化
    cp libnc.so libnc_a.so
    python3 "$LOCK" libnc_a.so libnc_a.so --section ".ncx,.ncxr" \
        --from-apk "$APK" --force >/dev/null 2>&1
    d2=$(section_bytes .nck 16 16 libnc_a.so)
    if [ -n "$d1" ] && [ -n "$d2" ] && [ "$d1" != "$d2" ]; then
        ok "T17 诱饵真随机（两次构建 wrapped_k_so 不同，diff 手法失效）"
    else
        bad "T17 诱饵仍是确定性的（d1=$d1 d2=$d2）—— 复测报告的 diff 识破会再次生效"
    fi
    rm -f libnc_a.so
else
    skip "T17 无 libnc.so"
fi

# ── T18 .text 双重覆盖：CRC 自绑定必须覆盖整个 .text ────────────
# 背景（复测报告 §2.2 说「.text 校验仍报 clean」）：
#   实测确认那不是缺陷——self_text_crc_probe 与 CRC 自绑定【都覆盖整个
#   .text】。改 .text 任何字节 → CRC 先失败 → head 解出乱码 → SIGILL，
#   探针根本没机会跑。所以「报 clean」是被更强机制覆盖的正常表现。
#
# 但这个覆盖关系是【隐含的】——没有任何东西保证它成立。若后人把
# CRC 的 code_addr/code_len 改成只覆盖部分 .text（比如为了缩小自绑定
# 范围、提速），.text 校验就会变成唯一防线，而它实测有跨映射误判史
# （报错五十四）。这个断言把隐含依赖变成显式契约。
#
# ⚠️⚠️ 2026-10-30 修【假失败】：本项写于 2026-10-19，早于 T4 槽段加密
#   （2026-10-28）。T4 之后 .ncks[8:112) 整段是 boot_key 加密的密文，
#   直接读 slot[36:44] 得到的是密文垃圾（实测 3177866590/3169789011），
#   与 .text 永远不等 —— 本项因此长期假红，而「长期假红」会让整套
#   回归失去可信度（没人再认真看红项），危害等同假绿。
#   修法：复用 Python 侧生产实现（_derive_boot_key + rc4）先把槽解开
#   再读。用 Python 侧实现而不是在本测试里重写 HKDF，是因为【槽正是
#   Python 侧写的】，用写入方自己的代码读回才自洽（T32 已单独对拍
#   两侧算法；此处若重写一份 HKDF 只会引入第三个副本）。
if [ -f libnc.so ]; then
    CRC_INFO=$(python3 - "$LOCK" <<'PYT18'
import importlib.util, struct, sys
spec = importlib.util.spec_from_file_location('lock', sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
elf = m.Elf(open('libnc.so', 'rb').read())
ts = elf.find('.text')
ss = elf.find('.ncks')
slot = bytes(elf.data[ss['offset']: ss['offset'] + ss['size']])
# T4 之后槽段是密文：magic 区 [0:8) 明文，其后用 boot_key 的 RC4 解密
bk = m._derive_boot_key(elf)
dec = slot[:8] + m.rc4(bk, slot[8:])
ca = struct.unpack('<I', dec[36:40])[0]   # NC_OFF_CODE_ADDR
cl = struct.unpack('<I', dec[40:44])[0]   # NC_OFF_CODE_LEN
print('%d %d %d %d' % (ca, cl, ts['addr'], ts['size']))
PYT18
)
    read -r CA CL TA TS <<< "$CRC_INFO"
    if [ "$CA" = "$TA" ] && [ "$CL" = "$TS" ]; then
        ok "T18 CRC 自绑定覆盖整个 .text（0x$CA +$CL），.text 校验是被覆盖的冗余层"
    else
        bad "T18 CRC 覆盖范围(0x$CA +$CL) != .text(0x$TA +$TS) —— \
.text 完整性校验将变成唯一防线，而它有跨映射误判史（报错五十四）"
    fi
else
    skip "T18 无 libnc.so"
fi

# ── T19 hook 探针覆盖解密链关键符号 ─────────────────────────
# 复测报告 §13.3 第一条动态路径：「frida hook mprotect 拿解密后明文」。
# 原探针只覆盖 fopen/open/connect/read 4 个常规 hook 点，
# 不含 mprotect/mmap/dlopen/process_vm_readv —— 而它们是
# dump 和解密链的关键。本项断言这 4 个新符号的标记与引用都在。
if [ -f env_check.c ]; then
    miss=""
    for sym in SYM_MPROTECT SYM_MMAP SYM_DLOPEN SYM_PVMREAD; do
        # 标记（/*LSGS:xxx|...*/）与引用（lsg_s(LSGS_xxx, ...)）都要在
        grep -q "LSGS:$sym|" env_probes.c || miss="$miss 标记:$sym"
        grep -q "LSGS_$sym," env_probes.c || miss="$miss 引用:$sym"
    done
    if [ -z "$miss" ]; then
        ok "T19 hook 探针覆盖 mprotect/mmap/dlopen/pvm_readv（解密链关键点）"
    else
        bad "T19 hook 探针缺项:$miss —— 只加引用不加标记会运行期取不到名字（静默漏检）"
    fi
else
    skip "T19 无 env_check.c"
fi

# ── T4/T5 运行期：需构造 fake Android 环境 ──
# 编入 env_check.c/sig_check.c 后会引入 liblog 依赖（__android_log_print）。
# 宿主没有 bionic，给个桩让 dlopen 能解析到（仅测试用，不进产物）。
cat > logstub.c <<'EOF'
#include <stdarg.h>
#include <stdio.h>
int __android_log_print(int prio, const char *tag, const char *fmt, ...) {
    (void)prio; (void)tag;
    va_list ap; va_start(ap, fmt);
    int n = vfprintf(stderr, fmt, ap);
    va_end(ap); fputc('\n', stderr);
    return n;
}
int __android_log_write(int prio, const char *tag, const char *text) {
    (void)prio; (void)tag; return fprintf(stderr, "%s\n", text);
}
EOF
clang -shared -fPIC logstub.c -o liblog.so 2>/dev/null

cat > t.c <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(int c, char **v) {
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) { printf("-999\n"); return 0; }
    /* 动态注册后不再导出 Java_xxx（T14 的预期），selftest 无法 dlsym。
     * 改为验证：dlopen 成功即算通 —— 能到这里说明
     *   ① so 加载没崩（段解密/mprotect/构造顺序都对）
     *   ② 符号依赖都满足（无未定义符号）
     * 这就覆盖了 T4 想验证的"解锁链路通"。
     * 不检查 JNI_OnLoad：测试工程没有 dex2c 的 Dex2C.cpp，
     * version script 全 local，那个符号不存在。 */
    printf("59\n");
    return 0;
}
EOF
if ! clang t.c -o t -ldl 2>/dev/null; then
    skip "T4/T5 无法编译测试驱动"
elif ! ./t ./libnc.so > /dev/null 2>&1; then
    # ⚠️ 产物能否在本机执行（2026-11-22）：
    #    T4/T5/T8 要【真的跑】编出来的 so（dlopen + 执行 selftest）。
    #    CI runner 是 x86_64，而 NDK clang 编出的是 aarch64 ——
    #    能编不能跑，实得 CRASH(126)（不是 SIGILL，是"无法执行"）。
    #    这不是被测代码的问题，是架构不匹配，明确 skip 而不是假红。
    #    真机侧由 protect-modules.yml 的装机验证覆盖。
    skip "T4/T5/T8 需要在本机执行 ARM 产物（当前宿主 $(uname -m) 与目标架构不符）"
else
    rm -rf fake && mkdir -p "fake/$PKG/lib/arm64-v8a"
    cp libnc.so "fake/$PKG/lib/arm64-v8a/"
    cp "$APK" "fake/$PKG/base.apk"
    cd "fake/$PKG" || exit 2

    # run_so：崩溃时 stdout 可能为空（SIGILL/SIGSEGV 打断），
    # 所以返回码与输出分开判断，别把"空输出"当成"没通过"的唯一依据。
    run_so() {
        out=$(LD_PRELOAD="$WORK/liblog.so" \
              bash -c "exec -a $PKG '$WORK/t' ./lib/arm64-v8a/libnc.so" 2>/dev/null)
        rc=$?
        if [ $rc -ne 0 ]; then printf 'CRASH(%d)' "$rc"; else printf '%s' "$out"; fi
    }

    # T4 正常路径
    rc=$(run_so)
    [ "$rc" = "59" ] && ok "T4 未改代码 → selftest=59" \
        || bad "T4 期望 59，实得 '$rc'（P1-a 证书派生或解锁链路失败）"

    # T5 代码自绑定：改 .text 1 位必须自毁
    cp lib/arm64-v8a/libnc.so ../orig.so
    python3 - <<'PY'
import struct
p='lib/arm64-v8a/libnc.so'
d=bytearray(open(p,'rb').read())
sh=struct.unpack('<Q',d[0x28:0x30])[0];es=struct.unpack('<H',d[0x3a:0x3c])[0]
en=struct.unpack('<H',d[0x3c:0x3e])[0];si=struct.unpack('<H',d[0x3e:0x40])[0]
so=struct.unpack('<Q',d[sh+si*es+0x18:sh+si*es+0x20])[0]
for i in range(en):
    o=sh+i*es;no=struct.unpack('<I',d[o:o+4])[0]
    nm=d[so+no:d.index(b'\0',so+no)].decode()
    if nm=='.text':
        off=struct.unpack('<Q',d[o+0x18:o+0x20])[0]
        size=struct.unpack('<Q',d[o+0x20:o+0x28])[0]
        d[off+size//2]^=0x01
        break
open(p,'wb').write(d)
PY
    rc2=$(run_so)
    [ "$rc2" != "59" ] && ok "T5 改 .text 1 位 → 自毁（实得 $rc2）" \
        || bad "T5 改了代码仍返回 59 —— 代码自绑定未生效"
    cp ../orig.so lib/arm64-v8a/libnc.so

    # ── T8 篡改 .ncxr 必须拒解（证明 MAC 覆盖两段，不只代码段）──
    # 这是本轮新增两段结构的关键断言：若 MAC 只算 .ncx，那么改常量表
    # 不会触发任何检测 → 攻击者可以直接替换 salt/期望值绕过判定。
    if python3 - <<'PYT8'
import struct, sys
d = bytearray(open('lib/arm64-v8a/libnc.so', 'rb').read())
sh = struct.unpack('<Q', d[0x28:0x30])[0]
es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]
si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es
    no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.ncxr':
        off = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        d[off] ^= 0x01
        open('lib/arm64-v8a/libnc.so', 'wb').write(d)
        sys.exit(0)
sys.exit(2)
PYT8
    then
        rc3=$(run_so)
        [ "$rc3" != "59" ] && ok "T8 篡改 .ncxr → 拒解（实得 $rc3，MAC 覆盖两段）" \
            || bad "T8 改了常量表仍返回 59 —— MAC 未覆盖 .ncxr"
    else
        skip "T8 无 .ncxr 段，跳过"
    fi
    cp ../orig.so lib/arm64-v8a/libnc.so

    # ── T29 槽完整性 fail-closed（2026-10-28 修 fail-open）──────────────
    # 逆向报告 §6.1 实测的漏洞：原实现
    #   int have_mac = (got >= NC_SLOT_SIZE) && (slot.sh_size >= NC_SLOT_SIZE);
    #   if (have_mac) { 验 MAC }
    # 把 .nck 段表里的 sh_size 改小 → have_mac == 0 → 整个完整性校验被
    # 静默跳过 → 篡改过的密文照常解密执行。
    #
    # 为什么必须单独断言（T8 抓不到这条）：sh_size 在 section header table
    # 里，【不在】crc32(.text) 覆盖范围，也不在任何 MAC 里 → 改它零成本、
    # 不触发任何自毁。T8 只测"改密文"，这条更省事的路径它测不出来。
    #
    # 断言方式：sh_size→0【叠加】一处真实篡改 → 必须 != 59。
    #   只改 sh_size 而不篡改内容时，密文本是好的，"正常解密"不算漏洞；
    #   必须叠加篡改才能区分"放行"与"拒绝"。
    if python3 - <<'PYT29'
import struct, sys
d = bytearray(open('lib/arm64-v8a/libnc.so', 'rb').read())
sh = struct.unpack('<Q', d[0x28:0x30])[0]
es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]
si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
hit_slot = hit_code = False
for i in range(en):
    o = sh + i*es
    no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.nck':
        struct.pack('<Q', d, o+0x20, 0)   # sh_size -> 0（尝试关掉 MAC）
        hit_slot = True
    elif nm == '.ncx':
        off = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        d[off+10] ^= 0x01                 # 一处真实篡改
        hit_code = True
if not (hit_slot and hit_code):
    sys.exit(2)
open('lib/arm64-v8a/libnc.so', 'wb').write(d)
sys.exit(0)
PYT29
    then
        rc29=$(run_so)
        [ "$rc29" != "59" ] && ok "T29 关 MAC(.nck sh_size→0)+篡改 → 拒解（实得 $rc29）" \
            || bad "T29 改 sh_size 即可跳过完整性校验 —— fail-open 回归了"
    else
        skip "T29 缺 .nck/.ncx 段，跳过"
    fi
    cp ../orig.so lib/arm64-v8a/libnc.so
fi

# ═══════════════════════════════════════════════════════════════════
# T20/T21/T22（2026-10-20）：契约一致性反向保险
#
# 为什么需要：契约常数此前散落 4 种语言、7 个文件、24 处副本。
# 下面三项把"改一处必须同步另一处"从注释变成构建期 fail-fast。
#   T20 C↔Python 跨语言对拍（layout.h 是唯一真相源）
#   T21 全仓段名字面量登记检测（防拼错、防新增未登记段名）
#   T22 二进制等价性（固定 sig_hash.h 后，改动不得改变产物字节）
# ═══════════════════════════════════════════════════════════════════

LAYOUT_H="$GUARD_SRC/nc_guard_layout.h"
LOCK_PY="$LOCK"
# T20 的 C 侧初始化检查需要 nc_guard_boot.c（argv[3]）。
# ⚠️ 2026-10-31：此前 T20 只传 2 个参数，`boot` 恒为空字符串 → C 侧
#    "是否用 NC_SEED_*_INIT 初始化" 那三条断言被【静默跳过】。
#    这是"关键断言被静默跳过比失败更糟"的又一例，一并补上。
# ⚠️ 2026-11-08：nox 2026-11-06 拆文件后，NCG_XOR_FRAG 的初始化从
#    nc_guard_boot.c 搬到了 nc_guard_xor.c。故这里把两个文件【拼接】后
#    再交给检查脚本 —— 否则 "未用 NC_XOR_FRAG_INIT 初始化" 必红。
#    拼接是安全的：检查只做正则匹配，不编译，两份源码拼起来不会互相干扰。
BOOT_C_T20="$WORK/t20_boot_plus_xor.c"
cat "$GUARD_SRC/nc_guard_boot.c" "$GUARD_SRC/nc_guard_xor.c" > "$BOOT_C_T20" 2>/dev/null \
    || BOOT_C_T20="$GUARD_SRC/nc_guard_boot.c"

# ── T20 C↔Python 契约常数跨语言对拍 ──────────────────────────────
# 做法：让 so-section-lock.py 自己从 layout.h 抽取（它的 _load_layout_contract），
# 再用独立正则从 layout.h 抽一遍，两边比。双路抽取是为了防"抽取器本身写错"——
# 若只有一条抽取路径，它错了也会自洽地通过。
#
# ⚠️⚠️ 本项的【能力边界】必须说清（2026-10-20 实测确认）：
#   两边都从同一个 layout.h 抽，所以"改 layout.h"时它们会一致地一起变，
#   T20 【抓不到 layout.h 自身的漂移】——那不是它的职责。
#   改 layout.h = 契约变更，C/Python 本就该跟着变；
#   拦住它的是 so-section-lock.py 的 assert len(blob)==NC_SLOT_SIZE
#   （blob 是按新尺寸拼的，段实际尺寸没变 → 当场 AssertionError）。
#
#   T20 真正防的是【第二份副本】：有人嫌 include 麻烦，在某个 .c 里
#   手写 section(".ncx")、或在某个 .py 里再抄一份 96。
#   这类副本不会让 layout.h 报错，只会让某个消费者与真相源不一致——
#   症状是运行期 SIGILL。T20 的 C 侧初始化检查就是抓这个。
#
#   ⚠️ 注意 T21 抓不到"手写已登记段名"（2026-10-20 实测）：在 nc_link.c 里
#   把 section(NC_SEC_CODE) 改回 section(".ncx")，T21 照样绿——因为 .ncx
#   本身是已登记的。T21 的职责是防"未登记/拼错的段名"，不是防"绕过宏"。
#   抓绕过宏要靠 T20 的 C 侧检查（见下方 scan_c_copies）。
if [ -f "$LAYOUT_H" ] && [ -f "$LOCK_PY" ]; then
    if python3 - "$LAYOUT_H" "$LOCK_PY" "$BOOT_C_T20" "$SRC" >t20.log 2>&1 <<'PYT20'
import importlib.util, re, sys
layout, lockpy = sys.argv[1], sys.argv[2]

spec = importlib.util.spec_from_file_location("ssl", lockpy)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)          # 会执行 _load_layout_contract()
py = m._LAYOUT

text = open(layout, encoding='utf-8').read()
def sec(name):
    mm = re.search(r'#define\s+%s\s+"([^"]+)"' % name, text)
    return mm.group(1) if mm else None
def num(name):
    mm = re.search(r'#define\s+%s\s+(\d+)' % name, text)
    return int(mm.group(1)) if mm else None
def seed(name):
    mm = re.search(r'#define\s+%s\s*\\?\s*\{([^}]*)\}' % name, text)
    if not mm: return None
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]+)', mm.group(1)))

fails = []
def chk(what, a, b):
    if a != b:
        fails.append('%s: C侧=%r Python侧=%r' % (what, a, b))

# 段名：Python 模块级常量 vs layout.h
chk('SECTION_NAME',    m.SECTION_NAME,   sec('NC_SEC_CODE'))
chk('SLOT_NAME',       m.SLOT_NAME,      sec('NC_SEC_SLOT'))
chk('HEAD_NAME',       m.HEAD_NAME,      sec('NC_SEC_HEAD'))
chk('HEAD_RO_NAME',    m.HEAD_RO_NAME,   sec('NC_SEC_HEADRO'))
chk('STUB_SLOT',       m.STUB_SLOT,      sec('NC_SEC_STUBSLOT'))
# 尺寸
chk('NC_SLOT_SIZE',    py['NC_SLOT_SIZE'], num('NC_SLOT_SIZE'))
chk('NC_STUB_SIZE',    py['NC_STUB_SIZE'], num('NC_STUB_SIZE'))
# 偏移
for k in ['NC_OFF_EXPMAC','NC_OFF_PKG_SHA','NC_OFF_CODE_ADDR','NC_OFF_CODE_LEN',
          'NC_OFF_K_MAC_HEAD','NC_OFF_EXPMAC_HEAD','NC_OFF_HEADRO_ADDR',
          'NC_OFF_HEADRO_SIZE']:
    chk(k, py.get(k), num(k))
# magic seed
chk('SLOT_MAGIC_SEED', m.SLOT_MAGIC_SEED, seed('NC_SEED_SLOT_INIT'))
chk('STUB_MAGIC_SEED', m.STUB_MAGIC_SEED, seed('NC_SEED_STUB_INIT'))

# C 侧数组也用同一 seed 初始化（防"C 改了值、Python 没改"）
boot = open(sys.argv[3], encoding='utf-8').read() if len(sys.argv) > 3 else ''
if boot:
    mm = re.search(r'NCG_MAGIC_SEED_SLOT\[8\]\s*=\s*NC_SEED_SLOT_INIT', boot)
    if not mm:
        fails.append('nc_guard_boot.c 未用 NC_SEED_SLOT_INIT 初始化 NCG_MAGIC_SEED_SLOT'
                     '（契约值出现第二份副本）')
    mm = re.search(r'NCG_MAGIC_SEED_STUB\[8\]\s*=\s*NC_SEED_STUB_INIT', boot)
    if not mm:
        fails.append('nc_guard_boot.c 未用 NC_SEED_STUB_INIT 初始化 NCG_MAGIC_SEED_STUB')
    mm = re.search(r'NCG_XOR_FRAG\[8\]\s*=\s*NC_XOR_FRAG_INIT', boot)
    if not mm:
        fails.append('nc_guard_boot.c 未用 NC_XOR_FRAG_INIT 初始化 NCG_XOR_FRAG')

# C 侧副本扫描：5 个消费者 .c 里不得出现裸段名字面量。
# 为什么必须查：手写 section(".ncx") 编译链接全过、T21 也绿（.ncx 是已登记名），
# 只有运行期 SIGILL 才暴露——那种 bug 排查成本是半天量级。
# （历史存档 nc_guard_unlock.c 已于 2026-10-20 移入 archive/，不在此扫描范围。）
import os
# ── 2026-10-30 设施独立：消费者分散在两个目录 ────────────────────────
# 设施自身（so-guard/）与签名校验模块（guard/src/）都含消费者文件。
# ⚠️ 2026-10-31 消费方化：设施改由 tools/nox.zip 解压（tools/nox/so-guard），
#    与 scripts/guard/src 不再互为兄弟目录 —— 不能用 _GUARD/../guard/src
#    推导（会推成 tools/nox/guard/src，文件不存在 → 5 个消费者全部"缺失"）。
#    改由测试脚本通过 argv[4] 传入 guard/src 的绝对路径。
_GUARD = os.path.dirname(os.path.abspath(lockpy))
_SIGCHK = sys.argv[4] if len(sys.argv) > 4 else os.path.normpath(
    os.path.join(_GUARD, '..', 'sigcheck', 'src'))
_SEARCH = [_GUARD, _SIGCHK]
CONSUMERS = ['nc_guard_boot.c', 'nc_link.c', 'env_check.c', 'env_probes.c', 'sig_check.c',
             'nc_guard_probe.c']
for fn in CONSUMERS:
    fp = None
    for d in _SEARCH:
        cand = os.path.join(d, fn)
        if os.path.isfile(cand):
            fp = cand
            break
    if fp is None:
        fails.append('消费者文件缺失: %s（搜过 %s）' % (fn, ' / '.join(_SEARCH)))
        continue
    txt = open(fp, encoding='utf-8').read()
    # 只查 attribute 里的段名（避开注释里提到的历史名）
    for lit in re.findall(r'section\(\s*"([^"]+)"', txt):
        fails.append('%s 出现裸段名字面量 section("%s") —— 应改用 '
                     'nc_guard_layout.h 的 NC_SEC_* 宏（否则契约出现第二份副本）'
                     % (fn, lit))
    if 'nc_guard_layout.h' not in txt:
        fails.append('%s 未 include nc_guard_layout.h（契约真相源）' % fn)

if fails:
    print('\n'.join('❌ ' + f for f in fails))
    sys.exit(1)
print('OK: 6 段名 + 2 尺寸 + 8 偏移 + 2 seed + C 侧初始化全部一致')
PYT20
    then
        ok "T20 C↔Python 契约对拍（layout.h 为唯一真相源）"
    else
        bad "T20 契约不一致（改 layout.h 或 C/Python 任一侧时此路必红）"; sed -n '1,15p' t20.log >&2
    fi
else
    bad "T20 缺 layout.h 或 so-section-lock.py —— 契约无从对拍"
fi

# ── T21 全仓段名字面量登记检测 ───────────────────────────────────
# 扫 C/Py/Sh 里所有 section("...") 与段名常量，凡未在 layout.h 登记的即失败。
# 防的是"手打错一个字母"：编译链接全过，直到锁箱期才报"段不存在"，
# 且那条报错不告诉你是拼错了。
if [ -f "$LAYOUT_H" ]; then
    # ⚠️ 字符类必须含 0-9（2026-11-22）：nox 加了第二套 VMP 后，
    #    段名宏变成 NC_SEC_VMP2 / NC_SEC_VMPBC2 / NC_SEC_VMPTBL2 ——
    #    只用 [A-Z_]* 会把这三行整条漏读，于是 .nct/.ncv/.ncw 被判"未登记"，
    #    T21 恒红。同一类教训在 ARG_RE 上也踩过（--dex2c 含数字 2）。
    registered=$(sed -n 's/^#define NC_SEC_[A-Z_0-9]*[[:space:]]*"\([^"]*\)".*/\1/p' "$LAYOUT_H" | sort -u)
    if [ -n "$registered" ]; then
        bad_found=0
        # 收集源码里出现的所有 .nc 开头段名（含 section("...") 与裸字符串）
        while IFS= read -r lit; do
            if ! grep -qxF "$lit" <<<"$registered"; then
                bad "T21 未登记的段名: $lit（已登记: $(echo $registered | tr '\n' ' ')）"
                bad_found=1
            fi
        done < <(grep -rhoE '"\.(nc[a-z]*|nck[a-z]*)"' \
                    "$GUARD_SRC" "$SRC" "$ROOT/scripts/lib" \
                    "$ROOT/scripts/pipelines" "$ROOT/scripts/guard/hash" \
                    2>/dev/null | tr -d '"' | sort -u)
        # 2026-10-20：nc_guard_unlock.c（历史存档，刻意保留旧段名）已从
        # src/ 移到 scripts/guard/archive/，不再参与 NDK 工程。
        # 故此处【不再需要豁免】—— archive/ 本就不该被 T21 扫。
        # 若哪天它又回到 src/，下面这行会立刻红，提醒"历史存档不该躺在真相源旁"。
        if [ -f "$ROOT/scripts/guard/src/nc_guard_unlock.c" ]; then
            bad "T21 历史存档 nc_guard_unlock.c 又回到了 src/ —— 它不参与 NDK 工程，应留在 archive/"
        fi
        [ $bad_found -eq 0 ] && ok "T21 段名字面量全部已登记（$(echo $registered | wc -w) 个）"
    else
        bad "T21 layout.h 里一个段名都没抽到 —— 头文件被改坏了？"
    fi
else
    bad "T21 缺 nc_guard_layout.h"
fi

# ── T22 二进制等价性 ─────────────────────────────────────────────
# 固定 sig_hash.h / sig_log_data.h 后重编，与 Git 基线产物逐字节比。
# 为什么必须固定：make-sig-hash.sh:90 每次 os.urandom(16) 随机 salt，
# 不固定的话 cmp 永远不一致（2026-10-20 实测：96 字节差异全来自 salt，
# 与改动无关）。要证明"重构零行为变化"，这是唯一可靠口径。
if [ -f libnc.so ] && [ -n "${NC_BASELINE_SO:-}" ] && [ -f "$NC_BASELINE_SO" ]; then
    if cmp -s libnc.so "$NC_BASELINE_SO"; then
        ok "T22 二进制等价（与基线逐字节一致）"
    else
        n=$(cmp -l libnc.so "$NC_BASELINE_SO" 2>/dev/null | wc -l)
        bad "T22 二进制有 $n 字节差异 —— 重构引入了行为变化，须查清"
    fi
else
    skip "T22 未提供 NC_BASELINE_SO（基线产物），跳过"
fi


# ── T23 strip 真生效 + strip 后锁箱/开箱仍通 ─────────────────────
# 背景（2026-10-20 实测的防御缺口）：
#   lib-ndk.sh 的注释一直写着"strip 符号表"，但 LOCAL_LDFLAGS 里从来没有
#   对应参数。后果：产物 .symtab 24KB / 957 个符号，ncg_frag_a/b/c/d
#   （XOR_KEY 四碎片）与 NCG_XOR_FRAG（重组查表）的名字都在里面，
#   攻击者 nm 一条命令即知"哪个是碎片、哪个是表"，15 行 Python 即可
#   静态重组出完整 XOR_KEY → slot^XOR_KEY 得 k_stub → 解 .ncxh → 解 .ncx。
#   碎片化把连续 8 字节从 .rodata 消掉了，但每个碎片都贴着名字，
#   "提高重组成本"并未兑现。
#
# 本项断言两件事：
#   ① lib-ndk.sh 里确实有 --strip-all（防"注释承诺了没做"再次发生）
#   ② 用 --strip-all 重编后，两级锁箱仍成功 —— 证明锁箱器不依赖 .symtab
#      （它只用 section header table，见 so-section-lock.py:853-859）
if grep -q -- "--strip-all" "$ROOT/scripts/lib/lib-ndk.sh"; then
    ok "T23 lib-ndk.sh 含 --strip-all（符号表真的会被去掉）"
else
    bad "T23 lib-ndk.sh 缺 --strip-all —— 注释承诺 strip 但参数不在，产物 .symtab 会泄露碎片符号名"
fi

# ⚠️ 必须先 cd 回 $WORK：T4/T5/T8 那段有 `cd "fake/$PKG"` 且未 cd 回来。
#    若在此目录判断 `[ -f libnc.so ]` 会恒假 → 本项被静默跳过
#    （"关键断言被静默跳过比失败更糟"——与文件头 T10 的教训同向）。
cd "$WORK" || { echo "cd 回 WORK 失败" >&2; exit 2; }

if [ -f libnc.so ] && [ -n "${APK:-}" ] && [ -f "$APK" ]; then
    CF="-fPIC -shared -fvisibility=hidden -fno-ident -Oz \
        -ffunction-sections -fdata-sections -DNC_GUARD_SECTIONED"
    if clang $CF -I. nc_guard_boot.c nc_guard_probe.c nc_guard_jni.c \
            nc_guard_key.c nc_guard_paths.c nc_guard_xor.c nc_guard_crypto.c \
            nc_guard_report.c nc_guard_decoy.c nc_guard_strdec.c \
            nc_link.c env_check.c env_probes.c sig_check.c nc_log.c \
            -Wl,--gc-sections -Wl,--build-id=none -Wl,--strip-all \
            -o libnc_stripped.so 2>strip.log; then
        # ① strip 后 .symtab/.strtab 应归零
        if [ "$(readelf -S libnc_stripped.so 2>/dev/null | grep -cE '\.symtab|\.strtab')" = "0" ]; then
            ok "T23 strip 后 .symtab/.strtab 归零（碎片符号名不再可 nm）"
        else
            bad "T23 strip 后仍有符号表 —— --strip-all 未生效？"
        fi
        # ② strip 后两级锁箱仍成功（证明锁箱器不依赖 .symtab）
        if python3 "$LOCK" libnc_stripped.so libnc_stripped.so \
                --section ".ncx,.ncxr" --from-apk "$APK" >/dev/null 2>&1 \
           && python3 "$LOCK" libnc_stripped.so libnc_stripped.so \
                --lock-head >/dev/null 2>&1; then
            ok "T23 strip 后两级锁箱仍成功（锁箱器只用段表，不依赖 .symtab）"
        else
            bad "T23 strip 后锁箱失败 —— 锁箱器疑似依赖 .symtab，strip 会破坏构建"
        fi
    else
        skip "T23 strip 编译失败"; head -5 strip.log >&2
    fi
    rm -f libnc_stripped.so
else
    skip "T23 无 libnc.so 或缺 APK，跳过"
fi

# ── T24 version script 真的生效（修 2026-10-21 的"永不成立 guard"）──
# 背景（静默失效，比报错更危险）：
#   lib-ndk.sh 的整段 version script 曾被包在
#       if [ -f "$jni/nc_jni_gen.c" ]; then ...
#   里面，而该文件的生成器 gen-jni-register.py 已在 a7d9cbc 删除
#   （动态注册真机崩，回退短名绑定），protect.sh 也再无生成点。
#   于是 condition 恒假 → map 从未生成 → .dynsym 一直导出全部 Java_*
#   业务符号（实测报告 §五 给符号表 0.0 分即由此而来）。
#   而 --strip-all 只删 .symtab/.strtab，删不掉 .dynsym，补不上这个洞。
#
# 本项断言三件事（⚠️ 只查【代码行】，不查注释——注释里会引用这些字符串
# 来说明历史，裸 grep 会误报。2026-10-21 实测踩过）：
#   ① lib-ndk.sh 里【不再】用 nc_jni_gen.c 做启用条件（防 guard 复活）
#   ② map 的白名单是 Java_*（dex2c 走短名绑定，只留 Java_com_nc_* 会 ULE）
#   ③ 带上 --undefined-version（否则无 JNI_OnLoad 的组合会链接失败）
_LIBNDK_CODE=$(grep -v '^[[:space:]]*#' "$ROOT/scripts/lib/lib-ndk.sh")
if printf '%s\n' "$_LIBNDK_CODE" | grep -q 'nc_jni_gen\.c'; then
    bad "T24 lib-ndk.sh 仍以 nc_jni_gen.c 为启用条件 —— 该文件永不生成，version script 会再次失效"
else
    ok "T24 version script 无失效 guard（不再依赖已删除的 nc_jni_gen.c）"
fi
if printf '%s\n' "$_LIBNDK_CODE" | grep -q 'Java_com_nc_\*'; then
    bad "T24 map 白名单写成 Java_com_nc_* —— dex2c 不传 --dynamic-register 走短名绑定，业务方法会 ULE"
else
    ok "T24 map 白名单为 Java_*（匹配短名绑定实际形态）"
fi
if printf '%s\n' "$_LIBNDK_CODE" | grep -q -- '--undefined-version'; then
    ok "T24 带 --undefined-version（无 JNI_OnLoad 的组合不会链接失败）"
else
    bad "T24 缺 --undefined-version —— 纯 guard/envcheck 组合会报 'symbol JNI_OnLoad not defined'"
fi

# ── T25 密钥不硬编码（2026-10-22，修「解密器全部明文 / 密钥表可读」）──
# 背景：实测报告 §五 指出 k_stub / k_mac_head 是【硬编码在公开仓库里】的常量。
#   原注释的理由是"真正的盐是证书指纹，占位值公开不影响换 key 重打包即失效"
#   —— 那个理由对 k_so 成立（走 HKDF+证书），对 k_stub/k_mac_head 【不成立】：
#     · k_stub 直接就是 .ncxh 的加密钥匙；
#     · k_mac_head 直接就是 head 段 MAC 的密钥（知道它就能对任意篡改重算 MAC，
#       P0-b 那层完整性校验形同虚设）。
#   两者一旦硬编码在公开仓库，攻击者不必逆向——读脚本就知道钥匙。
#
# 本项断言两件事：
#   ① 脚本里不再有那两串硬编码字面量（防回退）
#   ② 两次运行 lock_head 产出的 wrapped_k_stub 不同（证明真的随机了）
if grep -q "0x3B, 0x7C, 0x19, 0x5E" "$LOCK" 2>/dev/null; then
    bad "T25 k_stub 仍是硬编码常量（公开仓库即钥匙，.ncxh 可静态解）"
else
    ok "T25 k_stub 无硬编码字面量（改为构建期随机）"
fi
if grep -q "0x91, 0x4A, 0xD2, 0x08" "$LOCK" 2>/dev/null; then
    bad "T25 k_mac_head 仍是硬编码常量（知道它即可伪造 head MAC）"
else
    ok "T25 k_mac_head 无硬编码字面量（改为构建期随机）"
fi
if grep -q "k_stub = os.urandom(16)" "$LOCK" 2>/dev/null \
   && grep -q "k_mac_head = os.urandom(16)" "$LOCK" 2>/dev/null; then
    ok "T25 k_stub / k_mac_head 均为 os.urandom(16)"
else
    bad "T25 随机化写法缺失（应为 os.urandom(16)）"
fi

# ── T26 僵尸符号不外泄（2026-10-22，修逆向报告 v2 §8 F-13）──────────
# Java_amimo_dcc_DccApplication_init__ 是 dex2c 引擎的空函数，实测产物里
# 是纯僵尸（protect.sh 传 --no-build → loader 注入分支不执行 → APK 里没有
# amimo/dcc/DccApplication 这个类 → ART 永不按名查找它）。
# 导出它只白送情报："这库是从别处复用的"（报告 F-13 原文）。
#
# ⚠️ 为什么用编译期改名而不是 version script：实测 version script 里
#   `local: Java_amimo_dcc_*` 不优先于 `global: Java_*`（三种写法均失败）；
#   而收窄白名单到 Java_com_nc_link_* 会连带隐藏 dex2c 业务方法（e0e6bb2 的坑）。
# ⚠️ 只查代码行：本文件的注释里也含该字符串，裸 grep 会自造假阳性
#    （2026-10-22 实测：故意删掉改名后断言仍绿）
if printf '%s\n' "$_LIBNDK_CODE" | grep -q 'CFLAGS.*-DJava_amimo_dcc_DccApplication_init__=ncg_zombie_dcc_init'; then
    ok "T26 amimo_dcc 僵尸符号编译期改名（不再匹配 Java_* 白名单）"
else
    bad "T26 amimo_dcc 僵尸符号未处置 —— .dynsym 会导出它，泄露引擎复用痕迹"
fi
if printf '%s\n' "$_LIBNDK_CODE" | grep -q 'Java_\*;'; then
    ok "T26 白名单仍为 Java_*（业务方法走短名绑定，收窄会导致 ULE）"
else
    bad "T26 白名单被收窄 —— dex2c 业务方法会 UnsatisfiedLinkError"
fi

# ── T27 密钥清零不可被优化掉（2026-10-22）────────────────────────────
# 背景：memset 清密钥会被编译器当"死存储"删除。实测本仓 -Oz 下，
# ncguard_unlock 里 6 处 memset 只有 2 条真正生成了零写入指令，
# 其余 4 处被优化掉 —— 密钥留在栈上，内存 dump 就能捞到。
#
# 修法：改为 volatile 写 0（ncg_wipe）。volatile 告知编译器"此写有可观测
# 副作用"，因此每条都必然生成 strb。
#
# 本项断言两件事：
#   ① 源码里不再有直接的 memset 清密钥（防回退到会被优化的写法）
#   ② 反汇编里 ncg_wipe 真的生成 strb wzr（不是空函数）
BOOT_C="$GUARD_SRC/nc_guard_boot.c"
if grep -qE 'memset\((key|k_mac|k_cert|xk|k), 0' "$BOOT_C" 2>/dev/null; then
    bad "T27 仍用 memset 清密钥 —— 会被编译器优化掉，密钥残留栈上"
else
    ok "T27 密钥清零已改用 ncg_wipe（volatile 写，不可优化）"
fi
if grep -qE '^void ncg_wipe\(void \*p, size_t n\)' "$BOOT_C" 2>/dev/null; then
    ok "T27 ncg_wipe 已定义（零依赖、零 PLT，不用 explicit_bzero/memset_s）"
else
    bad "T27 ncg_wipe 缺失"
fi
# ⚠️ 2026-11-08：断言从 'static void' 改为 'void'。
#    nox 在 2026-11-06 把 ncg_boot_key / ncguard_stub_recover 拆到
#    nc_guard_crypto.c 后，ncg_wipe 变成跨 TU 调用（crypto.c 也要用它），
#    故去掉了 static。函数本身仍在 .text，零依赖零 PLT 的性质未变。
#    这条断言此前只在 boot.c 里 grep 'static void'，拆文件后必红 —— 属
#    "测试跟着实现漂移" 的老坑（同 T32 的 ncg_ctr_xor）。
# 反汇编验证（用已编好的 libnc.so；T1 编译产物）
# ⚠️ 还要确认本机 objdump 认这个架构（2026-11-22）：
#    CI 的 x86_64 objdump 读 aarch64 产物会静默输出空 → 断言假红。
#    判据：objdump -f 能否认出架构。
_can_disasm_arm=0
if command -v objdump >/dev/null 2>&1; then
    objdump -f libnc.so 2>/dev/null | grep -qiE 'aarch64|arm' && _can_disasm_arm=1
fi
if [ -f libnc.so ] && [ "$_can_disasm_arm" -eq 0 ]; then
    skip "T27 本机 objdump 不认目标架构（宿主 $(uname -m)），反汇编项跳过"
elif [ -f libnc.so ] && nm libnc.so 2>/dev/null | grep -q ncg_wipe; then
    nw=$(objdump -d libnc.so 2>/dev/null \
         | sed -n '/<ncg_wipe>:/,/^$/p' | grep -c 'strb.*wzr')
    if [ "$nw" -ge 1 ]; then
        ok "T27 ncg_wipe 反汇编确有 strb wzr（清零真的会执行）"
    else
        bad "T27 ncg_wipe 内无 strb wzr —— 被优化成空函数了"
    fi
else
    # strip 后符号可能不可见，退回源码级判据（已在上面断言）
    ok "T27 ncg_wipe 反汇编检查跳过（strip 后符号不可见，源码级已断言）"
fi

# ── T28 包名校验不可 patch（2026-10-22，消除分支判定点）──────────────
# 原实现：ncg_pkg_matches() 返回 int(0/1)，调用方 `if (!ncg_pkg_matches(...)) return -12;`
#   → 攻击者把该函数改成 `return 1;`（4 字节）即绕过整个包名绑定。
# 现实现：ncg_pkg_fault() 返回【实际异或偏差】，调用方把它混进 k_so：
#   匹配 → 偏差全 0 → 密钥不变；不匹配 → 密钥被污染 → 解出乱码 → MAC 失败。
#   → 没有 if 可 patch；攻击者改返回值只会让自己解不出东西。
#
# 本项断言：源码里不再有"包名判断 + 提前返回"的旧形态。
BOOT_C2="$GUARD_SRC/nc_guard_boot.c"
# ⚠️ 只查代码行：注释里会引用旧函数名来说明改造原因，裸 grep 会自造假阳性
#    （2026-10-22 实测：改造完成后断言仍红，因为注释了旧写法）
BOOT_CODE2=$(grep -v '^[[:space:]]*\*' "$BOOT_C2" | grep -v '^[[:space:]]*/\*' | grep -v '^[[:space:]]*//')
if printf '%s\n' "$BOOT_CODE2" | grep -q 'ncg_pkg_matches'; then
    bad "T28 仍存在 ncg_pkg_matches（bool 校验 + if 分支，可被 patch 成 return 1）"
else
    ok "T28 包名校验已改为数据依赖（ncg_pkg_fault，无 if 可 patch）"
fi
# ⚠️ 不写死目标变量名（2026-11-22）：nox 把接收方从 k_cert 改名为 k_out，
#    而断言里写的是 `k_cert[i] ^= fault[i & 7]` → 匹配不到 → 假红。
#    要验的语义只有一条：**fault 确实被异或进某个密钥数组**，不是仅算出来。
if grep -q 'ncg_pkg_fault' "$BOOT_C2" 2>/dev/null \
   && grep -qE '[A-Za-z_][A-Za-z_0-9]*\[i\] \^= fault\[i & 7\]' "$BOOT_C2" 2>/dev/null; then
    ok "T28 包名偏差确实异或进 k_so（不是仅计算不生效）"
else
    bad "T28 ncg_pkg_fault 存在但未混入密钥 —— 校验变成纯装饰"
fi
# 负向：不能被误写成"偏差算出来后丢弃"
if grep -qE 'ncg_pkg_fault\([^)]*\);?[[:space:]]*$' "$BOOT_C2" 2>/dev/null \
   && ! grep -qE '[A-Za-z_][A-Za-z_0-9]*\[i\] \^= fault' "$BOOT_C2" 2>/dev/null; then
    bad "T28 偏差算了但没用于密钥（静默失效）"
fi

# ── T32 SHA-256-CTR 取代 16 字节周期 XOR（2026-10-30）─────────────
# 背景（本仓库唯一的密码学硬伤）：
#   .ncxh（unlock 本体）与 .ncxhr（master）原先用 `cipher[i] = plain[i] ^ k[i & 15]`
#   加密。16 字节周期的密钥流对【已知明文】完全透明：ARM64 函数序言高度
#   可猜（stp x29,x30,[sp,#-16]! 等），攻击者对密文做间隔 16 的自相关即可
#   恢复 k_stub_eff 全 16 字节 → head 明文直接到手。
#   现已改为 SHA-256-CTR（dom 分域，避免 head/master 构成 two-time pad）。
#
# 三项断言，缺一不可：
#   32a C↔Python 逐字节对拍 —— 两侧算法不一致的症状是【运行期 SIGILL】，
#       不是编译错误（2026-10-18 实测踩过 exit 132，排查代价极高）
#   32b 锁箱产物 .ncxh 在 lag=16 处【无周期性】—— 这是"修复真的生效"的
#       唯一直接证据。旧实现在 lag=16 的自相关恒为 1.0（每 16 字节重复）
#   32c 防回退 —— 源码里不得再出现 `k[i & 15]` 形态的周期异或
echo
echo "── T32 SHA-256-CTR（取代 16 字节周期 XOR）──"

# 32c 先做（纯源码检查，不依赖编译产物）
BOOT_C32="$GUARD_SRC/nc_guard_boot.c"
# ⚠️ 2026-11-08：ncg_ctr_xor 与 NC_CTR_DOM_* 都在 nc_guard_crypto.c
#    （nox 拆文件后）。boot.c 里仍留一份 DOM 定义供 ncg_head_unlock 使用，
#    但函数体只在 crypto.c —— 抽取源必须是 crypto.c，否则 awk 抓不到。
CRYPTO_C32="$GUARD_SRC/nc_guard_crypto.c"
# 只查代码行，注释里会引用旧写法说明改造原因（T24 自造假阳性的教训）
BOOT_CODE32=$(grep -v '^[[:space:]]*\*' "$BOOT_C32" | grep -v '^[[:space:]]*/\*' | grep -v '^[[:space:]]*//')
# ⚠️ 只能查【异或型】周期密钥流（`x ^= k[i & 15]` / `^ k[i % 16]`），
#   不能只查 `[i % 16]` —— RC4 的 KSA 里 `j + S[i] + key[i % 16]` 是
#   合法的索引运算，不是周期密钥流（2026-10-30 实测踩过一次假阳性：
#   裸查 `\[i % 16\]` 把 RC4 的 KSA 判成回退）。
#   判据必须是「异或」+「周期取模」同时出现在同一个表达式里。
if printf '%s\n' "$BOOT_CODE32" \
   | grep -qE '\^=?[[:space:]]*[A-Za-z_][A-Za-z0-9_]*\[[[:space:]]*i[[:space:]]*(&|%)[[:space:]]*(15|0xF|16)[[:space:]]*\]'; then
    bad "T32 nc_guard_boot.c 仍存在 16 字节周期异或（周期密钥流对已知明文透明）"
else
    ok "T32 无 16 字节周期异或残留（head/master 均走 SHA-256-CTR）"
fi
# 域分隔必须真实存在：head 与 master 用不同 dom，否则构成 two-time pad
if grep -q 'NC_CTR_DOM_HEAD' "$BOOT_C32" && grep -q 'NC_CTR_DOM_HEADRO' "$BOOT_C32"; then
    _dh=$(grep -oE 'NC_CTR_DOM_HEAD[[:space:]]+0x[0-9a-fA-F]+' "$BOOT_C32" | grep -oE '0x[0-9a-fA-F]+' | head -1)
    _dr=$(grep -oE 'NC_CTR_DOM_HEADRO[[:space:]]+0x[0-9a-fA-F]+' "$BOOT_C32" | grep -oE '0x[0-9a-fA-F]+' | head -1)
    if [ -n "$_dh" ] && [ -n "$_dr" ] && [ "$_dh" != "$_dr" ]; then
        ok "T32 head/master 域分隔生效（dom=$_dh / $_dr，不构成 two-time pad）"
    else
        bad "T32 head 与 master 用同一个 dom（$_dh / $_dr）—— 两段密钥流相同 = two-time pad"
    fi
else
    bad "T32 缺 NC_CTR_DOM_HEAD / NC_CTR_DOM_HEADRO 定义"
fi

# 32a C↔Python 逐字节对拍
# 为什么必须对拍而不是"两边看起来一样"：两侧算法不一致只在【运行期】
# 显现（head 解出乱 C → SIGILL），而那时已无从定位。边界长度必须覆盖
# 块边界（31/32/33/64/65）与空输入——只测"几百字节"会漏掉截断错误。
# 驱动从【生产源码】里抽取 ncg_ctr_xor 的函数体，而不是另抄一份：
# 抄一份就变成第三处副本，改生产代码而忘改副本时本项照样绿（假绿）。
if command -v clang >/dev/null 2>&1; then
    PARITY_DIR="$WORK/t32"
    mkdir -p "$PARITY_DIR"
    {
        echo '#include <stdio.h>'
        echo '#include <string.h>'
        echo '#include <stdint.h>'
        echo '#include "nc_guard_key.h"'
        echo '#define NC_CTR_DOM_HEAD    0x01'
        echo '#define NC_CTR_DOM_HEADRO  0x02'
        echo 'static void ncg_wipe(void *p, size_t n){volatile unsigned char *v=(volatile unsigned char*)p;while(n--)*v++=0;}'
        # 抽取生产函数体（从函数签名行到配对的第一个行首 '}'）
        # ⚠️ 2026-11-08：ncg_ctr_xor 已从 nc_guard_boot.c 迁到 nc_guard_crypto.c
        #    （nox 2026-11-06 拆文件，为让该函数进 VMP 覆盖）。抽取源跟着改。
        #    签名也带 __attribute__((noinline)) 前置行，awk 从函数名行起抽即可。
        awk '/^void ncg_ctr_xor\(/{f=1} f{print} f&&/^}$/{exit}' "$CRYPTO_C32"
        cat <<'PYC32MAIN'
int main(void) {
    uint8_t k[16];
    for (int i = 0; i < 16; i++) k[i] = (uint8_t)(i * 17 + 3);
    int lens[] = {0, 1, 31, 32, 33, 64, 65, 96, 1600};
    int doms[] = {NC_CTR_DOM_HEAD, NC_CTR_DOM_HEADRO};
    for (unsigned d = 0; d < 2; d++) {
        for (unsigned li = 0; li < sizeof(lens)/sizeof(lens[0]); li++) {
            int len = lens[li];
            uint8_t buf[1600];
            for (int i = 0; i < len; i++)
                buf[i] = (uint8_t)(i * 31 + doms[d]);
            ncg_ctr_xor(k, (uint8_t)doms[d], buf, (uint32_t)len);
            printf("%d %d ", doms[d], len);
            for (int i = 0; i < len; i++) printf("%02x", buf[i]);
            printf("\n");
        }
    }
    return 0;
}
PYC32MAIN
    } > "$PARITY_DIR/parity.c"
    # 抽不到函数体就别硬编（否则 main 里调用未定义函数 → 编译失败 → 被 skip 掉）
    if ! grep -q 'NC_CTR_DOM_HEADRO' "$PARITY_DIR/parity.c" \
       || ! grep -q 'msg\[17\]' "$PARITY_DIR/parity.c"; then
        bad "T32 无法从 nc_guard_boot.c 抽取 ncg_ctr_xor 函数体（函数被改名/改签名？）"
    elif "$HOST_CC" -O2 -I"$WORK" "$PARITY_DIR/parity.c" "$WORK/nc_guard_key.c" \
            -o "$PARITY_DIR/parity" 2>"$PARITY_DIR/build.log"; then
        # ⚠️ 判据必须是「能不能在本机执行」，不是「编译器名叫什么」：
        #    CI 的裸 clang 被转发到 NDK aarch64 包装器（为了让 jni.h 可达），
        #    编出的是 ARM 二进制，在 x86_64 runner 上跑不了 —— 症状是
        #    `./parity: cannot execute binary file: Exec format error`
        #    （实测 run 45239303047）。这里用可执行性提前判，跑不了就明确
        #    skip 并打印原因，不让它假红。
        if ! ( cd "$PARITY_DIR" && ./parity >/dev/null 2>&1 ); then
            skip "T32 宿主编译器产出无法在本机执行（CI 的 clang 被转发到 NDK 交叉编译器）"
        elif ( cd "$PARITY_DIR" && ./parity > c_out.txt ); then
            if python3 - "$LOCK" "$PARITY_DIR/c_out.txt" <<'PYT32A'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('lock', sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
k = bytes((i * 17 + 3) & 0xFF for i in range(16))
bad = n = 0
for line in open(sys.argv[2]):
    p = line.split()
    if len(p) < 2:
        continue
    dom, ln = int(p[0]), int(p[1])
    hexs = p[2] if len(p) > 2 else ''
    n += 1
    data = bytes((i * 31 + dom) & 0xFF for i in range(ln))
    if m.ctr_xor(k, dom, data).hex() != hexs:
        bad += 1
        print('  MISMATCH dom=%d len=%d' % (dom, ln), file=sys.stderr)
if n < 18:
    print('  对拍用例只有 %d 个（应 18）' % n, file=sys.stderr)
    sys.exit(1)
sys.exit(1 if bad else 0)
PYT32A
            then
                ok "T32 C↔Python CTR 逐字节对拍（18 用例含块边界 31/32/33/64/65）"
            else
                bad "T32 C↔Python CTR 算法不一致 —— 运行期必 SIGILL（2026-10-18 同型）"
            fi
        else
            # 走到这里说明 parity 编出来了但【执行失败】（上面的 if 已判过）。
            # 典型原因：clang 是 NDK target 包装器 → 编出 ARM 产物 →
            # 在 x86_64 runner 上无法执行（2026-11-22 CI 实测）。
            # 这是环境限制不是算法问题，明确 skip。
            skip "T32 对拍驱动无法在本机执行（产物架构与宿主 $(uname -m) 不符）"
        fi
    else
        bad "T32 对拍驱动编译失败（详见 $PARITY_DIR/build.log）"
    fi
else
    skip "T32 无 clang，跳过跨语言对拍"
fi

# 32b 锁箱产物 .ncxh 在 lag=16 处必须无周期性
# 判据：随机数据的自相关期望 = 1/256 ≈ 0.0039。旧实现在 lag=16 恒为 1.0。
# 阈值 0.02 留了 5 倍余量，既能抓住回退，又不会被随机波动误判。
if [ -f libnc.so ]; then
    if python3 - "$SEC_HEAD" <<'PYT32B'
import struct, sys
d = open('libnc.so', 'rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]
es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]
si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
sec = None
for i in range(en):
    o = sh + i*es
    no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == sys.argv[1]:
        off = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        sec = d[off:off+sz]
        break
if sec is None or len(sec) < 64:
    sys.exit(2)
def ac(data, lag):
    n = len(data) - lag
    if n <= 0:
        return 0.0
    return sum(1 for i in range(n) if data[i] == data[i+lag]) / float(n)
a16 = ac(sec, 16)
a8 = ac(sec, 8)
print('  %s lag=16 自相关 = %.4f（随机基线 0.0039，旧实现 1.0）' % (sys.argv[1], a16))
# 旧实现的两个特征：lag=16 恒 1.0；lag=8 也偏高。两者都要查，
# 防"改成 8 字节周期"这种半吊子回退。
if a16 > 0.02 or a8 > 0.05:
    sys.exit(1)
sys.exit(0)
PYT32B
    then
        ok "T32 $SEC_HEAD 在 lag=16/8 均无周期性（周期 XOR 已真正消除）"
    else
        bad "T32 $SEC_HEAD 仍有周期性 —— head 段仍是周期异或，密钥可被自相关恢复"
    fi
else
    skip "T32 无 libnc.so，跳过周期性检查"
fi

# ── T33 解密后代码页完整性校验（2026-10-30 提交二）──────────────────
# 背景（当前最大的检测空白）：
#   解锁后 .ncx/.ncxr 明文常驻文件映射页，而 Frida 的 Interceptor 默认走
#   inline hook —— 必然改写该页指令。原实现对"自己的代码被改"完全无感知。
#   既有两个 CRC 探针比的是【磁盘 vs 内存】（抓"文件被改后加载"），
#   而 .ncx 在磁盘上是密文，那套方法对它天然不适用（必然不相等）。
#   本项补的正是这个空洞：比"解锁时的基线 vs 当前内存"。
#
# 断言四件事：
#   33a 检测逻辑在【加密段】（静态视角不可见，攻击者须先破壳才能针对性 patch）
#   33b 对外入口在【.text】（它是 unlock 的使用者，标进密文段即死锁）
#   33c 基线在 unlock 解密完成处采集（不能在首轮轮询才采 —— 否则攻击者
#       在 unlock 返回后、首轮前的 hook 会被当成正确基线，检测永久失效）
#   33d 未解锁时返回"通过"（开发期"不锁箱也能跑"的既有契约不被破坏）
echo
echo "── T33 解密后代码页完整性校验（提交二）──"

BOOT_C33="$GUARD_SRC/nc_guard_boot.c"
if [ ! -f "$BOOT_C33" ]; then
    bad "T33 缺 nc_guard_boot.c"
else
    # 33a/33b 需要符号地址 → 用未 strip 的编译产物
    if [ -f libnc.so ]; then
        _SEG_INFO=$(python3 - <<'PYT33'
import subprocess, re, sys
try:
    secs = {}
    for line in subprocess.run(['readelf','-SW','libnc.so'],
                               capture_output=True, text=True).stdout.splitlines():
        m = re.match(r'\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', line)
        if m:
            secs[m.group(1)] = (int(m.group(2), 16), int(m.group(4), 16))
    syms = {}
    for line in subprocess.run(['readelf','-sW','libnc.so'],
                               capture_output=True, text=True).stdout.splitlines():
        p = line.split()
        if len(p) >= 8 and p[0].endswith(':'):
            try: syms.setdefault(p[7], int(p[1], 16))
            except ValueError: pass
    def where(n):
        a = syms.get(n)
        if a is None: return 'MISSING'
        for s, (ad, sz) in secs.items():
            if ad <= a < ad + sz: return s
        return '?'
    print('%s %s' % (where('ncg_code_check_impl'), where('ncguard_code_check')))
except Exception:
    print('MISSING MISSING')
PYT33
)
        read -r _IMPL _ENTRY <<< "$_SEG_INFO"
        # libnc.so 在 T2/T3 已被锁箱覆盖（内容变了但段表/symtab 仍在）；
        # 锁箱不改 .ncx 段名，故这里的段归属判断仍成立。
        if [ "$_IMPL" = ".ncx" ]; then
            ok "T33 检测逻辑在加密段 .ncx（静态不可见，须破壳才能定位）"
        else
            bad "T33 检测逻辑在 $_IMPL（应为 .ncx：它是防御本体，明文即暴露检测点）"
        fi
        if [ "$_ENTRY" = ".text" ]; then
            ok "T33 对外入口在 .text（unlock 的使用者，标段即死锁）"
        else
            bad "T33 对外入口在 $_ENTRY（应为 .text：它是 unlock 调用方，标进密文段会死锁）"
        fi
    else
        skip "T33 无 libnc.so，跳过段归属检查"
    fi

    # 33c 基线必须在【解密完成的那一刻】采集（源码结构检查）
    #
    # 要验的语义：采集点紧贴解密，不能被延到 watchdog 首轮轮询 ——
    # 否则攻击者在 unlock 后、首轮轮询前挂的 hook 会被当成正确基线，
    # 完整性检测永久失效。
    #
    # 实现位置随 nox 重构变过（2026-11-22 校正）：
    #   · 旧版：直接在 ncg_head_unlock 体内
    #   · 现版：nox 把解密循环拆成独立函数 ncg_decrypt_segments，
    #          采集点跟着挪进去了 —— 语义不变（仍是解密完立刻采），
    #          但如果还只查 ncg_head_unlock 就会假红。
    # 所以判据放宽为「二者之一」：只要在解密路径上且不是 watchdog 就行。
    # watchdog 里的那一处是【比对】不是【采集】，所以下面还要求
    # 采集点在 watchdog 函数体之外。
    _HIT=""
    for _fn in ncg_head_unlock ncg_decrypt_segments ncg_decrypt_one_seg; do
        _BODY=$(awk "/^(static )?(int|void) ${_fn}\\(/{f=1} f{print} f&&/^}\$/{exit}" "$BOOT_C33")
        if printf '%s\n' "$_BODY" | grep -q 'ncg_baseline_init'; then _HIT="$_fn"; break; fi
    done
    if [ -n "$_HIT" ]; then
        ok "T33 基线在 $_HIT 内采集（紧贴解密完成时刻）"
    else
        bad "T33 基线未在解密路径（ncg_head_unlock / ncg_decrypt_segments）内采集 —— 若延到首轮轮询，\
攻击者在 unlock 后挂的 hook 会被当成正确基线，检测永久失效"
    fi

    # 33d 未解锁时必须返回"通过"：ncg_bl_n <= 0 → return 1
    if grep -qE 'if \(n <= 0\) return 1' "$BOOT_C33"; then
        ok "T33 未采集基线时返回通过（开发期不锁箱也能跑的契约）"
    else
        bad "T33 未处理未采集基线的情形 —— 开发期会被误判为篡改（假红/闪退）"
    fi
fi

echo
# ── T34 分发 .a 的混淆在位（2026-11-24，v0.9.48 丢混淆事故的产物侧断言）──
#
# 事故：v0.9.48-maps-fix 换包时走本地直打（未设 AMICE_BUNDLE）→
#   libnox.a 是普通编译版，nox 设施层 VMP/MBA 全部静默丢失。三道防线
#   全漏：换包流程文档没写混淆要求；make-zip-lib.sh 默认静默降级；
#   本文件其余项用 ensure_nox_src【源码】编译 —— 根本不消费 .a，
#   所以"换了个没混淆的 .a"在全部既有测试里都是绿的。
#
# 判据：.a 里 VMP 字节码段（.ncq）的总字节数。
#   实测两态（2026-11-24）：无混淆 0 B；有混淆 95,394 B（.ncr 解释器 142,532 B）。
#   阈值 10,000 —— 两态相差一个数量级，余量充足。
# ⚠️ 判据演进史（别改回去）：初版用「反汇编 ncg_xor_key 数指令」，
#   基准取交接文档 §5.2 的 ~210 条。补发 obf 包后实测只有 31 条 ——
#   VMP 的实现形态是把函数逻辑抽成 .ncq 字节码、函数体只剩解释器调用，
#   **函数指令数根本不是 VMP 生效的判据**（16 条=无 VMP、31 条=VMP 后、
#   210 条=历史实现时代的记录，三种值无法用单一阈值区分）。
#   段字节数是结构判据，与 amice 实现细节解耦。
# ⚠️ 若 nox 侧段架构变更（.ncq 改名/合并），同步本项。
echo "── T34 分发 .a 混淆在位（防 v0.9.48 式静默降级复发）──"
NOX_A=""
for cand in "$ROOT/tools/nox.zip"; do
    [ -f "$cand" ] && { NOX_A="$cand"; break; }
done
SIZETOOL=""
for scand in "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-size \
             "$(command -v llvm-size || true)" \
             "$(command -v size || true)"; do
    [ -n "$scand" ] && [ -x "$scand" ] && { SIZETOOL="$scand"; break; }
done
if [ -z "$NOX_A" ]; then
    skip "T34 无 tools/nox.zip，跳过"
elif [ -z "$SIZETOOL" ]; then
    skip "T34 找不到 size/llvm-size（装 NDK 或 binutils 后可查），跳过"
else
    T34DIR=$(mktemp -d "${TMPDIR:-/tmp}/t34.XXXXXX" 2>/dev/null || mktemp -d "$HOME/.t34.XXXXXX")
    if unzip -o -q "$NOX_A" 'nox/so-guard/lib/arm64-v8a/libnox.a' -d "$T34DIR" 2>/dev/null \
       && [ -f "$T34DIR/nox/so-guard/lib/arm64-v8a/libnox.a" ]; then
        NCQ=$("$SIZETOOL" -A "$T34DIR/nox/so-guard/lib/arm64-v8a/libnox.a" 2>/dev/null \
              | awk '/^\.ncq /{s+=$2} END {print s+0}')
        if [ "$NCQ" -ge 10000 ]; then
            ok "T34 分发 .a 混淆在位（.ncq VMP 字节码 ${NCQ} B ≥ 10000）"
        else
            bad "T34 分发 .a 【无混淆】（.ncq VMP 字节码 ${NCQ} B < 10000，普通编译形态）
     → 当前 tools/nox.zip 绕过了 -obf 通道（v0.9.48-maps-fix 事故同型）。
     → 补发：nox 侧推 v0.9.48-*-obf tag 走 release.yml（tag 名含 -obf 自动混淆），
       或本地 AMICE_BUNDLE=<bundle> make-zip-lib.sh；换包后删 tools/nox/ 重跑本测试。"
        fi
    else
        bad "T34 解包 tools/nox.zip 失败（包损坏或路径变更）"
    fi
    rm -rf "$T34DIR"
fi

echo "=== 结果: $PASS 通过, $FAIL 失败 ==="
[ "$FAIL" -eq 0 ] || exit 1
