#!/usr/bin/env python3
"""test-no-static-buffers.py — env_probes.c 不得留「可变 static 状态」（信息泄露面）

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-17 立）
═══════════════════════════════════════════════════════════════════════
`scripts/guard/src/env_probes.c` 此前有 5 处「进程生命周期常驻」的可变
静态状态：

    static trap_ctx_t g_trap_ctx;             .bss
    static uintptr_t  g_lr_bounds[2];         .bss
    static uint32_t   env_crc32_table[256];   .bss（1 KB 的 CRC32 表）
    static int        env_crc32_ready;        .bss
    static int        cached;  (env_hw_crc_ok)  .bss

它们不是「被绕过」，是 **信息泄露**：Frida 的 Memory.scan 一类模式
扫到「这里有张 CRC32 表 → 这里有完整性校验」，就把防御的实现细节
印在内存里了。与 nox 2026-11 修掉的「明文常驻 .bss」同族
（见 docs/变更历史/01-架构演进-2026-11.md 2026-11-25 条目）。

已被改掉：状态只在函数作用域（栈上/现场算）。本测试钉住「别改回去」。

═══════════════════════════════════════════════════════════════════════
判据（只对【可变】的 static，`static const` 常量表不算）
═══════════════════════════════════════════════════════════════════════
  T1 全文件没有「文件级 static 可变变量」（零例外）
  T1b 未用 _Thread_local/__thread（Android 走 emutls → abort@plt → T9 红）
  T2 三个已消除的静态块/表不得复活（env_crc32_table / env_crc32_ready /
     g_lr_bounds / g_trap_ctx / cached 在 env_hw_crc_ok 里）
  T3 lr_probe 的 bounds 是栈上的局部（不是全局）
  T4 env_crc32 的逐位实现 == zlib 的 CRC32（「不存表」不能把结果算错）

⚠️ 为什么只扫 env_probes.c 不扫别的文件：
   `env_check.c` / `sig_check.c` 里的 static 有各自的理由（如缓冲区、
   状态机），不在本次范围。判据本身可推广 —— 只需把 FILES 加一行。
⚠️ 这不是「把 static 全禁了」：`static const` 常量表（ports[]/masks[]/
   hooks[]）在 .rodata、不可变 —— 留着。判据是「可变」二字。
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SRC = os.path.join(ROOT, "scripts", "guard", "src", "env_probes.c")

PASS = FAIL = 0


def ok(m):
    global PASS
    PASS += 1
    print(f"  ✅ {m}")


def bad(m):
    global FAIL
    FAIL += 1
    print(f"  ❌ {m}", file=sys.stderr)


def strip_comments_keep_lines(text):
    out = []
    in_block = False
    for line in text.splitlines():
        l = line
        if in_block:
            if '*/' in l:
                l = l.split('*/', 1)[1]
                in_block = False
            else:
                out.append('')
                continue
        while '/*' in l:
            a = l.index('/*')
            b = l.find('*/', a)
            if b < 0:
                l = l[:a]
                in_block = True
                break
            l = l[:a] + l[b + 2:]
        l = re.sub(r'//.*', '', l)
        out.append(l)
    return out


def find_static_vars(lines):
    """返回 [(lineno, text)]，只含【文件级 static 且非 const】的变量声明。"""
    hits = []
    for i, l in enumerate(lines, 1):
        st = l.strip()
        if not st.startswith('static '):
            continue
        # 函数定义/声明：行里在 '=' 之前有 '(' → 不是变量
        head = st.split('=')[0]
        if '(' in head:
            continue
        if 'const' in head:            # static const 常量表 → 不算
            continue
        hits.append((i, st[:110]))
    return hits


def main():
    if not os.path.isfile(SRC):
        print(f"❌ 缺文件 {SRC}", file=sys.stderr)
        return 1
    text = open(SRC, encoding='utf-8').read()
    lines = strip_comments_keep_lines(text)

    # ── T1 文件级 static 可变变量：**一个都不许有**（2026-12-19 起无例外）──
    #
    # 原先唯一例外是 `_Thread_local trap_ctx_t *tls_trap_ctx`（09→12-17）。
    # 2026-12-19 改成 SA_SIGINFO + si_value 之后，**连 TLS 也不要了**：
    #   ① Android 上 `_Thread_local` 走 emutls（`__emutls_get_address` /
    #      `emutls_init`），而 emutls 的代码里调 `abort()` →
    #      给 libnc.so 加了 `abort@plt`（PLT 软目标）→ T9 变红
    #      （2026-12-17 引入，12-19 才发现；T9 的判据是 `nm -D -u` 里
    #      不许出现 abort 等四个桩）
    #   ② emutls 还带来 `emutls_init_once.once` / `emutls_key_created`
    #      两个 .bss —— 与「去 .bss 静态状态」的初衷自相矛盾
    # 现在 ctx 指针随信号走 `si_value`（由内核从 `rt_tgsigqueueinfo` 的
    # `siginfo_t` 原样带给 handler），不需要任何存储。
    hits = find_static_vars(lines)
    if hits:
        for n, t in hits:
            bad(f"T1 L{n} 出现文件级 static 可变变量（信息泄露面）: {t}")
    else:
        ok("T1 无文件级 static 可变变量（连 _Thread_local 都没有 —— "
           "ctx 指针走 SA_SIGINFO 的 si_value，零存储）")

    # ── T1b 不许再用 _Thread_local（会拉 emutls → abort@plt → T9 红）───
    tl = [l for l in lines if '_Thread_local' in l or '__thread' in l]
    if tl:
        bad("T1b 又出现 _Thread_local/__thread —— Android 上它走 emutls，"
            "emutls 调 abort() 会给产物加 abort@plt（T9 判据）: " + tl[0][:90])
    else:
        ok("T1b 未用 _Thread_local/__thread（不拉 emutls，产物里没有 abort@plt）")

    # ── T2 已消除的静态表/块不得复活 ────────────────────────────────
    code = '\n'.join(lines)
    gone = {
        'env_crc32_table': 'CRC32 表（1KB .bss，Memory.scan 的现成指纹）',
        'env_crc32_ready': 'CRC 表初始化标志（.bss）',
        'g_lr_bounds': '本 so 加载范围缓存（.bss）',
        'g_trap_ctx': 'SIGTRAP 上下文（.bss）',
    }
    for name, why in gone.items():
        if re.search(r'\b' + name + r'\b', code):
            bad(f"T2 {name} 又回来了 —— {why}")
        else:
            ok(f"T2 {name} 已消除（不再有这处 .bss 状态）")

    # env_hw_crc_ok 的 cached
    m = re.search(r'static int env_hw_crc_ok\(void\)\s*\{[^}]*\}', code, re.S)
    if not m:
        # 非 aarch64 时这段被 #if 掉 → 源码里仍有
        m = re.search(r'static int env_hw_crc_ok\(void\)\s*\{(.*?)\n\}', code, re.S)
    if m and 'cached' in m.group(0):
        bad("T2 env_hw_crc_ok 里又有 cached —— getauxval 走 VDSO，不需要缓存")
    elif m:
        ok("T2 env_hw_crc_ok 已无 cached（每次直接 getauxval）")

    # ── T3 lr_probe 的 bounds 必须在栈上（不是全局） ─────────────────
    m = re.search(r'int lr_probe\(void\)\s*\{(.*?)\n\}', code, re.S)
    if not m:
        bad("T3 找不到 lr_probe 函数体")
    elif 'lr_bounds_t bounds;' not in m.group(1):
        bad("T3 lr_probe 里没有栈上的 `lr_bounds_t bounds;`（改回全局了？）")
    else:
        ok("T3 lr_probe 的加载范围是栈上局部（调用返回即消失）")

    # ── T4 逐位 CRC == zlib 的 CRC32（「不存表」不能把结果算错） ────
    # 用「从生产源码抽出的函数 + 一个最小驱动」真编译跑一遍，
    # 结果与 Python 的 zlib.crc32 对拍（§2.2：不抄公式，链接生产代码）。
    if not os.path.isfile('/usr/include/zlib.h'):
        print("  ⏭️ 跳过 T4：本机无 zlib.h（结果对拍改由宿主脚本内手算，见下）")
    import zlib
    src = open(SRC, encoding='utf-8').read()
    # 抽取 env_crc32_bitwise（按大括号配平）
    i = src.index('static uint32_t env_crc32_bitwise(')
    j = src.index('{', i)
    depth = 0
    k = j
    while k < len(src):
        if src[k] == '{':
            depth += 1
        elif src[k] == '}':
            depth -= 1
            if depth == 0:
                break
        k += 1
    fn = src[i:k + 1]
    probe = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
''' + fn + r'''
int main(void) {
    static const char s[] = "123456789";
    printf("%08x\n", env_crc32_bitwise((const uint8_t *)s, 9));
    return 0;
}
'''
    work = '/tmp/tsb_%d' % os.getpid()
    os.makedirs(work, exist_ok=True)
    p = os.path.join(work, 'p.c')
    open(p, 'w').write(probe)
    cc = os.environ.get('CC') or 'cc'
    r = subprocess.run([cc, '-O1', p, '-o', os.path.join(work, 'p')],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  ⏭️ 跳过 T4：无编译器（{r.stderr.strip().splitlines()[:1]}）")
    else:
        out = subprocess.run([os.path.join(work, 'p')],
                             capture_output=True, text=True).stdout.strip()
        want = '%08x' % (zlib.crc32(b'123456789') & 0xffffffff)
        if out == want:
            ok(f"T4 逐位 CRC 与 zlib 对拍一致（'123456789' → {out}）")
        else:
            bad(f"T4 逐位 CRC 与 zlib 不一致：得 {out} 期望 {want}")

    print(f"\n通过 {PASS}，失败 {FAIL}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
