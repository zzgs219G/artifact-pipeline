#!/usr/bin/env python3
"""inject-javacheck.py — Java 层判决式签名校验注入器(非冻结,签名校验模块成员)

CLI 契约:
  inject-javacheck.py <解包目录> [--so-name nc] [--wrapper-name Lcom/x/Guard;]
  inject-javacheck.py clean <解包目录>

设计(docs/流程文档.md §3.11,与用户逐条对齐):
  - 判决式:Java 只"量"(PackageManager → SHA256 → SHA256)并执行杀;
    标准值与比对全在 so(nc_link.c),指纹永不过境进 dex。
  - fail-closed:so 缺失(UnsatisfiedLinkError)→ 杀 —— loadLibrary 成为承重墙,
    "删开关静默绕过"这个 sigcheck-only 最大缺口由此关闭。
  - 测量环境异常(其他 Throwable)→ 静默跳过(so 独立校验仍是权威,防误杀)。
  - 固定桥接类 Lcom/nc/link/NcLink;(JNI 短名绑定要求,同 StrDec 工具命名先例)
    + 自适应命名逻辑类(R8 混淆包 → 短名风格;普通包 → app 包名派生,用户拍板)。
  - 幂等:类文件带 # nc-javacheck-applied v1 标记 + javacheck-components.json;
  - 零寄存器手术:调用点只插 `invoke-static {p0}, ...`(p0 为现成参数寄存器,
    且写入前校验其物理编号 ≤ v15,否则弃用该调用点);新类 .locals 全部自持
    —— 从构造上规避报错二十一/二十二/三十四整类寄存器炸弹。
  - 插入点:LAUNCHER 与 Application 的 onCreate(均各插一份,双保险);
    方法不存在则新建 onCreate 覆写(super 调用 + 本调用,应用类/启动页合法形态)。

⚠️ smali 由本文件按 stub-src/*.java 语义手工生成(宿主无 d8 链路,偏离
   报错二十六 D3 决策的替代纪律):每个生成文件过三道渲染防线(占位符残留 /
   类体顶层裸指令 / so 名字符合法性),并由 tests/test-javacheck.sh 做
   SmaliBuilder 真汇编 + androguard 读回闭环;完整链路由 CI workflow 兜底。
"""
import json
import os
import re
import sys
import importlib.util

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(_HERE)))   # javalink → sigcheck → scripts → 仓库根
# 依赖加载统一走 scripts/lib（2026-12-13：从 6 行 bootstrap 收敛到此）。
# ⚠️ 加载器无法自举：这 2 行 sys.path 必须写在 import 之前 —— 唯一允许的
# 重复，含义统一（都是"把仓库根加进搜索路径"）。见 AGENTS.md §2.9。
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from scripts.lib import (loader as _LL, apk as _apk_common, manifest as _manifest,
                         smali as _SMALI, smali_params as _SMALI_PARAMS)   # noqa: E402
# ⚠️ 2026-12-21：**smali 文本解析统一走 lib-smali / lib-smali-params**。
#    本文件原先自己写了一份 `_param_words`（与 count_param_slots 逐行相同，
#    且 J/D 少算 1 槽）+ `.registers/.locals` 正则 + `index('(')`/`rindex(')')`
#    取 proto（R8 合成方法名带括号时会切错，报错十形态）。
#    见 `scripts/lib/README.md` 的「先找有没有现成的」表。


def _load_dex_capacity():
    """加载 dex 容量模块（文件名带连字符，不能常规 import）。"""
    return _LL.import_by_relpath('dex_capacity',
                                 'scripts/repack/dex-capacity.py',
                                 repo_root=_ROOT)


dex_capacity = _load_dex_capacity()

MARKER = '# nc-javacheck-applied v1'
CALL_MARKER = '# nc-javacheck-call'
COMPONENTS_JSON = 'javacheck-components.json'
BRIDGE_DESC = 'Lcom/nc/link/NcLink;'
# ⚠️ 2026-10-17 回归教训：曾为 .ncx 自检单独造 Lcom/nc/guard/NcGuard;
# 类,只在 smali 模板里加了【调用】却忘了【生成类】→ selftest() 抛
# UnsatisfiedLinkError → 被 catch(Throwable) 静默吞掉 → 连带跳过后面的
# heartbeat()/startHeartbeat() → 心跳停喂 → watchdog 误杀（复现报错四十九）。
# 现改为【挂到已注入的 NcLink 上】:零新类、零新链路,selftest 与 ncVerify/
# heartbeat 同源。native 侧对应 Java_com_nc_link_NcLink_selftest。
SO_NAME_RE = re.compile(r'^[A-Za-z0-9_]{1,30}$')
# ⚠️ 2026-12-13：原来这里是一份独立副本（注释写着「改动须 grep 三处」）。
# 现统一到 scripts/lib/apk-common.py —— 单一真相，不再需要 grep。
_apk_common = _LL.import_by_path(
    'apk_common', os.path.join(_ROOT, 'scripts/lib/apk-common.py'))
SMALI_DIR_RE = _apk_common.SMALI_DIR_RE
_find_smali_file = _apk_common.find_smali_file

_AG_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                        '..', '..', '..', 'tools', 'Dex2C'))



def _ensure_dcc_dir():
    """androguard 供应目录缺失时从 dex2c.zip 幂等解压。

    ⚠️ 2026-12-13：实现合并到 apk-common.py（原 3 份副本之一）。
    """
    return _apk_common.ensure_dcc_dir(_AG_DIR)


# ───────────────────────── Manifest 解析 ─────────────────────────

def _read_manifest_text(decompiled_dir):
    """二进制 AXML → AXMLPrinter 转文本;文本 XML 原样读。失败返回 None。"""
    path = os.path.join(decompiled_dir, 'AndroidManifest.xml')
    if not os.path.isfile(path):
        return None
    with open(path, 'rb') as fp:
        raw = fp.read()
    if len(raw) < 8:
        return None
    if raw[:4] == b'\x03\x00\x08\x00':          # 二进制 AXML(报错五:全程保持二进制)
        # ⚠️ 2026-12-21：改走 `scripts/lib/manifest.py` 的 `axml_to_text`
        #    （纯 stdlib）。原先是 androguard AXMLPrinter（依赖 lxml）。
        try:
            from scripts.lib import manifest as _manifest_mod
            text = _manifest_mod.axml_to_text(raw)
        except Exception as e:
            print(f'❌ AXML 解析失败: {type(e).__name__}: {e}', file=sys.stderr)
            return None
        if text is None:
            print('❌ AXML 解析失败: manifest.axml_to_text 返回 None', file=sys.stderr)
            return None
        return text
    return raw.decode('utf-8', 'replace')        # 文本 XML(调试/旧流程)


def _complete_class(name, package):
    """相对类名补全:.App → pkg.App;无点短名 App → pkg.App(与 make-filter-from-apk 同规则)。"""
    if name.startswith('.'):
        return package + name
    if '.' not in name:
        return package + '.' + name
    return name


def parse_manifest(decompiled_dir):
    """返回 dict(package, app_class, launchers)；类名均为 smali 描述符 L...;。

    ⚠️ 2026-12-13：实现走 scripts/lib/manifest.py（公共模块）。
       此前本函数与 uncheck/inject.py 的 parse_manifest_text **逐字重复**
       （行级扫描测到 4 个重复块），且都在各自文件里写 LAUNCHER 判定逻辑。

    ⚠️ 语义契约（调用方依赖）：
       · manifest 不存在或解析失败 → **抛 RuntimeError**（不返回 None）
         这是 2026-11-27 有意改的：静默降级会让 Application 注入点
         永远找不到而日志零信息。
       · class 名统一为 smali 描述符（`Lcom/a/B;`）
    """
    text = _read_manifest_text(decompiled_dir)
    if text is None:
        raise RuntimeError('AndroidManifest.xml 不存在或解析失败(解包目录不完整?)')
    info = _manifest.parse_text(text)
    return {'package': info.package,
            'app_class': info.app_class,
            'launchers': info.launchers}


# ───────────────────────── smali 扫描/类名策略 ─────────────────────────

def iter_smali_files(decompiled_dir):
    for entry in sorted(os.listdir(decompiled_dir)):
        if SMALI_DIR_RE.match(entry):
            root = os.path.join(decompiled_dir, entry)
            for dirpath, _dirs, files in os.walk(root):
                for fn in files:
                    if fn.endswith('.smali'):
                        yield os.path.join(dirpath, fn)


def scan_class_names(decompiled_dir):
    """{全名描述符: 简名} —— 碰撞检查与混淆风格判定共用。

    ⚠️ 两种来源（2026-12-21 加第二种）：
      · **有 smali 目录**（`apktool d -r` 反汇编）→ 逐文件读 `.class` 行（原路径）
      · **没有 smali 目录**（`apktool d -r -s` 不反汇编）→
        `scripts/lib/lib-dex.py` 的 `classes_of`（纯 Python 读 class_defs）
        ⚠️ 2026-12-21 前这条走 `ProtectBridge --list-classes`（启一次 java +
        dexlib2）—— 那是「读 dex 类表」的第二份实现，已删。

    为什么必须有第二种：字节层接入（`-s` 解包）后**没有 smali 目录**，
    而本函数是「注入类自适应命名（pick_wrapper_name）」的唯一输入 ——
    没有它整个 javacheck 注入会失败。
    """
    names = {}
    cls_re = re.compile(r'^\.class[^;]*?\s(L[^;]+;)\s*$')
    for path in iter_smali_files(decompiled_dir):
        with open(path, encoding='utf-8', errors='replace') as fp:
            for line in fp:
                m = cls_re.match(line.strip())
                if m:
                    desc = m.group(1)
                    simple = desc[desc.rfind('/') + 1:-1]
                    names[desc] = simple
    if names:
        return names
    # 没有 smali 目录 → 从 dex 读（`-s` 模式）
    return _scan_class_names_from_dex(decompiled_dir)


def _scan_class_names_from_dex(decompiled_dir):
    """从解包目录根部的 `classes*.dex` 读类名（`-s` 模式的回退）。

    ⚠️ 2026-12-21 改：**走 `scripts/lib/lib-dex.py` 的 `classes_of`（纯 Python）**。
       原实现是「启一次 java → `dexbytes.ProtectBridge --list-classes` →
       dexlib2 读」，那是「同一件事的第二份实现」：
         · 一次 JVM 冷启动 ~1s（只为拿类名表）
         · 与 lib-dex 各写一套 → 迟早漂（本轮已经在 `_super_of` 上踩到）
       lib-dex 是「读 dex 二进制」的单一真相（见其模块头注），这里调它。

    ⚠️ 失败返回空 dict（调用方 pick_wrapper_name 会走「普通包」分支）——
       比抛异常好：命名不是安全边界，宁可退化成默认名也别让构建停在这里。
    """
    try:
        dex_lib = _LL.import_by_path('dex_lib',
                                     os.path.join(_ROOT, 'scripts', 'lib', 'lib-dex.py'))
    except Exception:
        return {}
    names = {}
    for fn in sorted(os.listdir(decompiled_dir)):
        if not (fn.startswith('classes') and fn.endswith('.dex')):
            continue
        p = os.path.join(decompiled_dir, fn)
        try:
            with open(p, 'rb') as fp:
                for d in dex_lib.classes_of(fp.read()):
                    names[d] = d[d.rfind('/') + 1:-1]
        except OSError:
            continue
    return names


def pick_wrapper_name(decompiled_dir, package, launcher_desc):
    """自适应命名(用户拍板方案):
    - 混淆包(多数简名 ≤2 字符) → 在高频既有包下取未占用的短名(如 Lab/Gc);
    - 普通包 → app 包名派生 NativeGuard 系列名。
    确定性:同一输入产出同一名字(有序遍历)。"""
    names = scan_class_names(decompiled_dir)
    taken = set(names)
    simple_list = [s for s in names.values() if len(s) <= 32]
    obf = sum(1 for s in simple_list if len(s) <= 2)
    if simple_list and obf / len(simple_list) > 0.5:
        pkg_counts = {}
        for desc, simple in names.items():
            if len(simple) <= 2:
                pkg = desc[1:desc.rfind('/')]
                pkg_counts[pkg] = pkg_counts.get(pkg, 0) + 1
        pkgs = sorted(pkg_counts, key=lambda k: (-pkg_counts[k], k))
        for pkg in pkgs:
            for c1 in 'abcdefgh':
                for c2 in 'abcdefgh':
                    cand = f'L{pkg}/{c1}{c2};'
                    if cand not in taken:
                        return cand
        raise RuntimeError('短名空间耗尽(不可能触达)')
    for cand_name in ('NativeGuard', 'AppGuard', 'IntegrityCheck', 'GuardUtil'):
        cand = f'L{package.replace(".", "/")}/{cand_name};'
        if cand not in taken:
            return cand
    n = 2
    while True:
        cand = f'L{package.replace(".", "/")}/NativeGuard{n};'
        if cand not in taken:
            return cand
        n += 1


# ───────────────────────── smali 渲染(防线内置) ─────────────────────────

def _render_asserts(text, so_name):
    """报错二十五式三防线:占位符残留 / 类体顶层裸指令 / so 名合法性。"""
    if not SO_NAME_RE.match(so_name):
        raise AssertionError(f'so 名非法(防 smali 注入): {so_name!r}')
    if '%' in text:
        raise AssertionError('渲染产物含 % 占位符残留(报错二十五防线)')
    in_method = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith('.method'):
            in_method = True
        if not in_method and s and not s.startswith('.') and not s.startswith('#'):
            raise AssertionError(f'类体顶层出现裸指令(报错二十五防线): {s!r}')


def _load_smali(name):
    """读 stub-src/<name>.smali —— 由 build-guard.sh 从同名 .java 编译生成。

    ⚠️ 为什么不在这里手写 smali（2026-11-22 真机血的教训）：
      手写 smali 时给 Os.setenv(String,String,Z)V 只写了两个寄存器，
      SmaliBuilder 照样汇编通过、本地测试全绿，真机却在类校验阶段被拒：
        VerifyError: expected 2 argument registers, signature has 3 or more
      → 整个 NativeGuard 类加载失败 → onCreate 直接 FATAL。

      汇编器只管语法，**不校验实参个数**；只有 dalvik verifier 会，而真机
      是唯一的 verifier 环境。所以 smali 一律由 Java 编译产出，不手写。
      规矩与 scripts/string-enc/README.md:60 对 StrDec.smali 的要求一致。
    """
    path = os.path.join(_HERE, 'stub-src', name + '.smali')
    if not os.path.isfile(path):
        raise SystemExit(
            f'❌ 缺少 {path}\n'
            f'   它由 stub-src/{name}.java 编译生成。先跑：\n'
            f'     bash scripts/guard/javalink/build-guard.sh')
    with open(path, encoding='utf-8') as fp:
        return fp.read()


def render_bridge(so_name):
    """NcLink 桥接类。类名/方法名参与 JNI 短名绑定，改名必须同步 nc_link.c。"""
    text = _load_smali('NcLink')
    # 占位：编译产物的包路径固定为 com/nc/link；注入时按需改描述符。
    text = text.replace('Lcom/nc/link/NcLink;', BRIDGE_DESC)
    text = text.replace('"nc"', f'"{so_name}"')
    return MARKER + '\n' + text


# ── Java→Native 心跳:默认【关闭】(2026-12-09) ─────────────────────────
#
# 与 env_check.c 的 NC_DISABLE_HEARTBEAT 是【同一个开关的两侧】：
#   C 侧不开判定  ←→  Java 侧不注入喂食
# 只关一侧会造成协议失配(C 侧等 8s 判死、Java 侧还在喂 / 或反之)。
#
# 为什么关(完整论证见 env_check.c 顶部「Java→Native 心跳」段)：
#   · 它堵不住设计目标那个场景 —— 攻击者把 loadLibrary 一起删掉时,
#     so 不加载 → armed==0 → 判定直接放行,心跳根本不生效;
#   · 代价是实打实的:后台冻结/doze/GC 停顿 > 8s 就 SIGABRT,
#     是唯一的「用一会后闪退」来源;历史上还造成过
#     「Guard$1 → NoClassDefFoundError → 反复重启进不去主页」。
#
# 要恢复:环境变量 NC_ENABLE_HEARTBEAT=1(同时给 C 侧加
# -DNC_ENABLE_HEARTBEAT=1,后者由 protect.sh 按同一变量转发)。
import os as _os
_HEARTBEAT_ON = _os.environ.get("NC_ENABLE_HEARTBEAT", "") not in ("", "0", "false")


def render_guard(wrapper_desc):
    """Guard 逻辑类（测量 PackageManager + 执行 kill）。

    smali 由 stub-src/Guard.java 经 build-guard.sh 编译产出。
    寄存器分配、try/catch 范围、invoke 实参个数全部由 javac+d8 负责 ——
    这正是「不手写 smali」的价值（见 _load_smali 的说明）。
    """
    text = _load_smali('Guard')
    # ⚠️ 替换顺序不能反（2026-11-22）：
    #    Guard 内部引用了 Lcom/test/placeholder/Guard$Hb;。若先替换
    #    'Lcom/test/placeholder/Guard;'，$Hb 那条因为结尾是 'Guard$Hb;'
    #    不会被命中（还好）；但反过来若先替换了短名，长名就被拆坏。
    #    这里先把内部类替换掉再替换主类，两边都安全。
    _base = wrapper_desc[:-1]          # Lcom/xxx/NativeGuard; → Lcom/xxx/NativeGuard
    text = text.replace('Lcom/test/placeholder/Guard$Hb;', _base + '$Hb;')
    text = text.replace('Lcom/test/placeholder/Guard;', wrapper_desc)
    if not _HEARTBEAT_ON:
        # 关闭心跳:剥掉两处调用 + startHeartbeat 方法体。
        # ⚠️ 不在这里手写 smali —— 用**精确的行级删除**，删不中就让
        #    _strip_heartbeat 抛错，而不是静默留下半个协议（那会导致
        #    「Java 喂食但 C 侧不判」的僵尸状态，比不关更糟）。
        text = _strip_heartbeat(text)
    return MARKER + '\n' + text


def _strip_heartbeat(text):
    """从 Guard 的 smali 里移除心跳喂食(默认路径)。

    要移除三样东西:
      ① `invoke-static {}, L.../NcLink;->heartbeat()V`
      ② `invoke-static {}, L.../Guard;->startHeartbeat()V`
      ③ `startHeartbeat()` 方法定义本身(否则它引用 Guard$Hb,而关闭时
         不生成那个类 → 一旦被调用就 NoClassDefFoundError)

    ⚠️ 删除必须【精确且可验证】:任何一条没删到就 raise。
       历史(2026-11-22)正是「smali 形态对不上」导致的静默失配。
    """
    lines = text.split('\n')
    out, removed = [], {'beat': 0, 'start': 0}
    i = 0
    while i < len(lines):
        ln = lines[i]
        if 'NcLink;->heartbeat()V' in ln:
            removed['beat'] += 1
            i += 1
            continue
        # ⚠️ 只匹配方法名，不匹配类名（2026-12-09）：
        #    render_guard 里 _strip_heartbeat 的调用点在【类名替换之前】吗？
        #    ——不，是在之后（先 replace 再 strip）。但第 8 步「自适应命名」
        #    测试会先用不同包名走一遍 render_guard，类名形态随之变化，
        #    写死 'Guard;->startHeartbeat' 会漏匹配 → 抛错中止。
        #    用 '->startHeartbeat()V' 就与包名/类名解耦。
        if '->startHeartbeat()V' in ln:
            removed['start'] += 1
            i += 1
            continue
        out.append(ln)
        i += 1

    # ③ 删 startHeartbeat 方法定义：从 .method 行到对应 .end method
    text2 = '\n'.join(out)
    lines2 = text2.split('\n')
    res, skip = [], False
    dropped_method = 0
    for ln in lines2:
        st = ln.strip()
        if st.startswith('.method') and 'startHeartbeat()V' in st:
            skip = True
            dropped_method += 1
            continue
        if skip:
            if st == '.end method':
                skip = False
            continue
        res.append(ln)

    if removed['beat'] != 1 or removed['start'] != 1 or dropped_method != 1:
        raise SystemExit(
            "❌ 剥离心跳失败：期望各命中 1 处，实际 "
            f"heartbeat={removed['beat']} startHeartbeat调用={removed['start']} "
            f"方法定义={dropped_method}。\n"
            "   Guard.java 的 smali 形态可能变了（重新 build-guard.sh 后要核对）。\n"
            "   宁可构建失败，也不要留下半个心跳协议（Java 喂食但 C 侧不判，或反之）。")
    return '\n'.join(res)


def render_hb(wrapper_desc):
    """Guard$Hb —— 心跳喂食循环（daemon Thread，5s 一次）。

    由 stub-src/Guard.java 的内部类 Hb 编译产出（build-guard.sh）。
    ⚠️ 必须与 Guard.java 的 Hb 完全一致：2026-11-22 真机踩过，
       Guard.java 写成匿名 Runnable 时编译出 Guard$1，而这里生成
       Guard$Hb → dex 里缺类 → NoClassDefFoundError → 心跳不起 →
       watchdog 8 秒杀进程 → App 进不去主页。
    """
    text = _load_smali('Guard$Hb')
    _base = wrapper_desc[:-1]                       # Lcom/xxx/NativeGuard
    text = text.replace('Lcom/test/placeholder/Guard$Hb;', _base + '$Hb;')
    # ⚠️ 内部的 EnclosingClass annotation 引用的是【主类】而不是 $Hb
    #    （javac 生成 .annotation EnclosingClass; value = L.../Guard;）。
    #    只替换 $Hb 那条会漏掉它 → 产物里 EnclosingClass 指向不存在的
    #    com.test.placeholder.Guard → ART 加载内部类时找不到宿主类。
    #    2026-11-22 真机实证：漏替换后 App 启动即闪退。
    text = text.replace('Lcom/test/placeholder/Guard;', wrapper_desc)
    return MARKER + '\n' + text


# ───────────────────────── 调用点注入 ─────────────────────────

# ⚠️ 2026-12-21：**不再自己写 smali 文本解析**（原先这里有 PARAM_RE /
#    TYPE_WORD2 / DIRECTIVE_RE / _param_words / _method_info）。
#    统一走 `scripts/lib/lib-smali.py` + `lib-smali-params.py`：
#      · `.method` 头 → parse_method_header（用**第一个** '(' 切 proto；
#        旧写法用 rindex(')') 在 R8 合成方法名带括号时会切错 —— 报错十形态）
#      · `.registers/.locals` 那一行 → find_regs_line
#      · 参数槽计数 → count_param_slots（J/D 算 2 槽；旧 _param_words 只算 1）
#    见 `scripts/lib/README.md`「先找有没有现成的」表。


def _param_words(proto):
    """参数**槽**数（不含 this）。

    ⚠️ 2026-12-21：改成委托 `lib-smali-params.count_param_slots`。
      旧实现是手写的（J/D 只算 1 槽 —— 应为 2）。
      `count_param_slots` 的入参是 `.method` 整行或带 `(…)` 的签名都吃
      （实测两种形态都返回同值），这里传 proto 即可。

    ⚠️ 返回**不含 this**（调用方自己加 `this_words`）—— 与旧实现同语义，
       不要改成"含 this"（两处调用点都在用它，见 p0_phys 的算法）。
    """
    sig = proto if proto.lstrip().startswith('.method') else '.method x' + proto
    n = _SMALI_PARAMS.count_param_slots(sig)
    if n is None:
        # ⚠️ 解析不了（典型：R8 合成方法名里带括号 → proto 里含嵌套括号，
        #    count_param_slots 的逐字符扫描会撞到 '(' → 返回 None）。
        #    这种形态**极少**（样本里实测 0 个），与其瞎算宁可放弃该注入点。
        #    返回负数 → 调用方 `p0_phys < 0` 分支会跳过该点（见 inject_call_site）。
        return -1
    # count_param_slots 对非 static 会把 this 算进去（签名前缀 `.method x`
    # 没有 static 字样 → 视为实例方法，含 this）。这里要"不含 this"，减 1。
    return max(n - 1, 0)


def _method_info(lines, start_idx):
    """解析 .method 头 → (is_static, proto, total_registers)。

    2026-12-21 改：走 lib。
      · 头解析      `_SMALI.parse_method_header`（拿 name/proto/is_static）
      · regs 那一行 `_SMALI.find_regs_line`（跳过 .line/.param 等伪指令）
      · 参数槽      `_SMALI_PARAMS.count_param_slots`
    """
    h = _SMALI.parse_method_header(lines[start_idx].strip())
    if h is None:
        raise SystemExit(f'❌ 不是 .method 行：{lines[start_idx]!r}')
    is_static, proto = h['is_static'], h['proto']
    this_words = 0 if is_static else 1
    arg_words = _param_words(proto)
    r = _SMALI.find_regs_line(lines, start_idx + 1)
    if r is None:
        total = arg_words + this_words          # smali 缺省 .locals 0
    else:
        _ln, kind, n = r
        total = n if kind == 'registers' else n + arg_words + this_words
    return is_static, proto, total


def _first_instruction_idx(lines, start_idx):
    """方法体内第一条指令的行号(跳过 .registers/.locals/.annotation 等
    指令性伪指令与空行/注释 —— 它们全部以 . 或 # 开头)。"""
    for i in range(start_idx + 1, len(lines)):
        s = lines[i].strip()
        if s.startswith('.end method'):
            return None                          # 空方法体(异常形态,不处理)
        if s and not s.startswith('.') and not s.startswith('#'):
            return i
    return None


def inject_call_site(path, wrapper_desc):
    """往该 smali 文件的 onCreate 里插一行 invoke-static {p0}(零新增寄存器)。
    onCreate 不存在则新建覆写(合法形态:super 调用 + 本调用)。
    onCreate 被 mark-native 抽成 native 壳时跳过该点(报错三十九防线)。
    返回 (changed, note);p0 物理编号 > v15 时弃用该点(报错二十一式防线)。"""
    with open(path, encoding='utf-8') as fp:
        lines = fp.read().splitlines()
    if any(CALL_MARKER in ln for ln in lines):
        return False, 'already'
    if not any('onCreate' in ln and ln.strip().startswith('.method') for ln in lines):
        return False, 'no-method'

    target = None
    for i, ln in enumerate(lines):
        if ln.strip().startswith('.method') and 'onCreate' in ln and ' end' not in ln:
            target = i
            break
    if target is None:
        return False, 'no-method'

    # 报错三十九(2026-10-12 build.log,dex2c 组合场景):onCreate 被
    # mark-native 抽成 native 壳(无方法体,dex 寄存器数为 0)。空壳会
    # 落进下面 ins is None 的"补方法体"分支 → 给 native 方法凭空造体,
    # 回编必炸:"A native method cannot have any instructions" + p0 按
    # 零寄存器解析成负号(2 参数槽 → v-2)。native 壳本身就是承重墙
    # (删 loadLibrary → UnsatisfiedLinkError fail-closed),跳过该点
    # 不降整体防护——app 侧调用点仍在(双保险),与 inject-loadlib 对
    # native 壳的保守策略同向(其 'no-registers' 分支天然跳过)。
    if re.search(r'\bnative\b', lines[target]):
        return False, 'native-onCreate'

    is_static, proto, total = _method_info(lines, target)
    this_words = 0 if is_static else 1
    # p0 的物理寄存器编号 = total - 参数总字数(this 计入);>v15 则 35c 装不下
    p0_phys = total - (_param_words(proto) + this_words)
    if is_static or p0_phys > 15 or p0_phys < 0:
        return False, f'register-unsafe(p0=v{p0_phys},35c 上限 v15)'

    call_line = (f'    invoke-static {{p0}}, {wrapper_desc}'
                 f'->c(Landroid/content/Context;)V {CALL_MARKER}')
    ins = _first_instruction_idx(lines, target)
    if ins is None:
        # 空方法体:在 .end method 前补 return-void + 调用
        end_idx = next(i for i in range(target + 1, len(lines))
                       if lines[i].strip().startswith('.end method'))
        lines[end_idx:end_idx] = [call_line, '    return-void', '']
        changed = True
    else:
        lines.insert(ins, call_line)
        changed = True
    with open(path, 'w', encoding='utf-8') as fp:
        fp.write('\n'.join(lines) + '\n')
    return changed, f'{os.path.relpath(path, os.path.dirname(path))} @onCreate'


def find_smali_file(decompiled_dir, desc):
    """按类描述符找 .smali。实现走 apk-common.py（单一真相）。

    ⚠️ 2026-12-13 去重：原来这里自己遍历目录，与 inject-loadlib /
       uncheck.inject / mark-native 各写一份（共 4 份）。差异只在
       「是否自己剥分号」——apk-common 的版本会正确补分号且防止剥错
       （旧实现 `desc[1:-1]` 对无分号输入会多去一个字符）。
    """
    return _find_smali_file(decompiled_dir, desc)


def _create_oncreate_override(path, desc, super_desc):
    """给没有 onCreate 的目标类新建覆写(super 调用 + return)。
    Application.onCreate()V 无参;Activity 系 onCreate(Landroid/os/Bundle;)V 带参。
    invoke-super 沿父链向上解析,直接用声明 .super 即可;读回测试兜底。"""
    with open(path, encoding='utf-8') as fp:
        content = fp.read()
    if '.method' in content and 'onCreate' in content:
        return False
    # ⚠️ 2026-12-13：`.locals 0` → `.locals 1`（多留一个空闲局部寄存器）。
    #
    #   原来用 `.locals 0`（方法体里只复用 p0/p1，不新增寄存器，够用）。
    #   但**第③层（inject-direct-load）需要一个空闲局部寄存器**存 `this`：
    #   它插在每个 return-void 之前，那时 p0 可能已被方法体改写
    #   （2026-12-11 真机 VerifyError: register v6 has type AppLogger but
    #    expected Context），所以必须先 `move-object vN, p0` 存起来。
    #
    #   后果（实测 Shizuku_13.5.4）：MainActivity 原本没有 onCreate →
    #   第③层报 no-method 放弃；随后本函数给它新建了 onCreate(.locals 0)
    #   → 第③层已经跑完，永远用不上这个注入点。
    #
    #   留 1 个空闲寄存器后，只要顺序改成「本函数先跑、第③层后跑」，
    #   第③层就能用上这个新建的 onCreate。
    #   （顺序：protect.sh 里 javacheck 原在 3454 行、L3 在 3348 行 —— 已调换）
    if super_desc == 'Landroid/app/Application;':
        block = (f'\n.method public onCreate()V\n'
                 f'    .locals 1\n'
                 f'    invoke-super {{p0}}, {super_desc}->onCreate()V\n'
                 f'    return-void\n'
                 f'.end method\n')
    else:
        block = (f'\n.method public onCreate(Landroid/os/Bundle;)V\n'
                 f'    .locals 1\n'
                 f'    invoke-super {{p0, p1}}, {super_desc}'
                 f'->onCreate(Landroid/os/Bundle;)V\n'
                 f'    return-void\n'
                 f'.end method\n')
    with open(path, 'a', encoding='utf-8') as fp:
        fp.write(block)
    return True


# ───────────────────────── 主流程 ─────────────────────────

def _javacheck_method_budget():
    """本次注入要占用的方法数上界（用于 dex 容量判定）。

    实测（把 Guard + NcLink + Guard$Hb 汇编进一个空 dex）：
      method_ids 增量 = 25（3 个类定义 8 个方法 + 17 个新增外部方法引用）
      string_ids 增量 = 59（不构成构建期失败条件，见 dex-capacity.py 文档）

    这里给 40 的上界（>25），因为名字长度会影响 proto/type 去重结果，
    上界留宽比"刚好"安全。dex-capacity 侧另有 2000 的工程余量。
    """
    return 40


def do_inject(decompiled_dir, so_name, wrapper_override=None, apk_path=None):
    comp_path = os.path.join(decompiled_dir, COMPONENTS_JSON)
    if os.path.isfile(comp_path):
        print(f'ℹ️ 已注入过({COMPONENTS_JSON} 在位),幂等跳过')
        return 0

    info = parse_manifest(decompiled_dir)
    print(f'📋 manifest: package={info["package"]} app={info["app_class"]} '
          f'launchers={info["launchers"]}')

    wrapper = wrapper_override or pick_wrapper_name(
        decompiled_dir, info['package'],
        info['launchers'][0] if info['launchers'] else None)
    print(f'🏷️ 自适应命名: 逻辑类={wrapper} 桥接类={BRIDGE_DESC}')

    # ── 落点选择（报错五十九）────────────────────────────────────────
    # 硬编码 'smali' 会在大型真实包上必然失败：classes.dex 经 R8 编译后
    # 方法数几乎必然贴顶（实测囤次元包 65519/65536，余量 17），而 Guard +
    # NcLink + Guard$Hb 实测要占 25 个方法 → 汇编期报
    # "Unsigned short value out of range: 65536"（Instruction35c/方法索引）。
    # 故先查容量：够就仍写 smali/（与改动前逐字节一致），不够就新建 n+1 目录。
    target_dir = dex_capacity.pick_target_dir(
        decompiled_dir, need_methods=_javacheck_method_budget(),
        apk_path=apk_path)
    target_root = os.path.join(decompiled_dir, target_dir)

    wrapper_path = os.path.join(target_root,
                                wrapper[1:-1].replace('/', '/') + '.smali')
    bridge_path = os.path.join(target_root,
                               BRIDGE_DESC[1:-1] + '.smali')
    for p in (wrapper_path, bridge_path):
        os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(wrapper_path, 'w', encoding='utf-8') as fp:
        fp.write(render_guard(wrapper))
    with open(bridge_path, 'w', encoding='utf-8') as fp:
        fp.write(render_bridge(so_name))
    # 心跳喂食循环(daemon Thread 子类,与 Guard 同目录)
    # ⚠️ 关闭心跳时【不生成】这个类:render_guard 已把 startHeartbeat 连同
    #    对 Guard$Hb 的引用一起删掉,留着这个文件只会让产物多一个无人引用
    #    的类(且暴露「这里有个心跳设计」这条情报)。
    if _HEARTBEAT_ON:
        hb_path = os.path.join(target_root,
                               (wrapper[1:-1] + '$Hb') + '.smali')
        with open(hb_path, 'w', encoding='utf-8') as fp:
            fp.write(render_hb(wrapper))

    # 调用点:LAUNCHER 优先(必在),Application 可选;双保险
    sites, notes = [], []
    candidates = [('launcher', d) for d in info['launchers']]
    if info['app_class']:
        candidates.append(('app', info['app_class']))
    for kind, desc in candidates:
        path = find_smali_file(decompiled_dir, desc)
        if path is None:
            notes.append(f'{kind} {desc}: smali 不存在,跳过')
            continue
        if not any('onCreate' in ln and ln.strip().startswith('.method')
                   for ln in open(path, encoding='utf-8')):
            super_m = re.search(r'^\.super\s+(\S+)', open(path, encoding='utf-8').read(),
                                re.M)
            if super_m:
                _create_oncreate_override(path, desc, super_m.group(1))
        changed, note = inject_call_site(path, wrapper)
        if changed:
            sites.append({'kind': kind, 'desc': desc, 'path': path})
            notes.append(f'{kind} {desc}: 已注入')
        else:
            notes.append(f'{kind} {desc}: {note}')

    if not sites:
        print('❌ 没有任何可用调用点(LAUNCHER/Application 均缺失或寄存器不安全)', file=sys.stderr)
        return 2

    with open(comp_path, 'w', encoding='utf-8') as fp:
        json.dump({'bridge': BRIDGE_DESC, 'wrapper': wrapper, 'so_name': so_name,
                   'marker': MARKER, 'call_marker': CALL_MARKER,
                   'sites': sites,
                   # ⚠️ 心跳关闭时不生成 Guard$Hb（见 render_guard 的推导），
                   #    这里也就不能把它的路径列进 generated —— 否则后续按
                   #    清单读文件会 FileNotFoundError（本地测试实测过）。
                   'generated': ([bridge_path, wrapper_path, hb_path]
                                 if _HEARTBEAT_ON
                                 else [bridge_path, wrapper_path])},
                  fp, ensure_ascii=False, indent=1)

    for n in notes:
        print(f'  · {n}')
    _cls = '2 个新类' if _HEARTBEAT_ON else '2 个新类(心跳关闭,不含 Guard$Hb)'
    print(f'✅ 注入完成: {_cls} + {len(sites)} 个调用点(判决式,标准值不出 so)')
    return 0


def do_clean(decompiled_dir):
    comp_path = os.path.join(decompiled_dir, COMPONENTS_JSON)
    if not os.path.isfile(comp_path):
        print('ℹ️ 无 javacheck-components.json,无残留可清')
        return 0
    with open(comp_path, encoding='utf-8') as fp:
        comp = json.load(fp)

    removed, kept = [], []
    for path in comp.get('generated', []):
        if os.path.isfile(path):
            with open(path, encoding='utf-8') as f:
                if MARKER not in f.read():
                    kept.append(path)          # 无标记 = 用户自己的类,绝不越界(报错十八式纪律)
                    continue
            os.remove(path)
            removed.append(path)

    call_marker = comp.get('call_marker', CALL_MARKER)
    touched = 0
    for site in comp.get('sites', []):
        path = site.get('path')
        if not path or not os.path.isfile(path):
            continue
        with open(path, encoding='utf-8') as f:
            lines = f.read().splitlines()
        kept_lines = [ln for ln in lines if call_marker not in ln]
        if len(kept_lines) != len(lines):
            with open(path, 'w', encoding='utf-8') as f:
                f.write('\n'.join(kept_lines) + '\n')
            touched += 1

    os.remove(comp_path)
    print(f'✅ clean: 删除 {len(removed)} 个生成类,清理 {touched} 个调用点文件'
          + (f',保留无标记文件 {len(kept)} 个' if kept else ''))
    return 0


def main():
    argv = sys.argv[1:]
    if not argv:
        print(__doc__)
        return 1
    if argv[0] == 'clean':
        if len(argv) < 2:
            print('用法: inject-javacheck.py clean <解包目录>', file=sys.stderr)
            return 1
        return do_clean(argv[1])

    decompiled_dir = argv[0]
    so_name, wrapper_override, apk_path = 'nc', None, None
    i = 1
    while i < len(argv):
        if argv[i] == '--so-name' and i + 1 < len(argv):
            so_name = argv[i + 1]
            i += 2
        elif argv[i] == '--wrapper-name' and i + 1 < len(argv):
            wrapper_override = argv[i + 1]
            i += 2
        elif argv[i] == '--apk' and i + 1 < len(argv):
            # 原始 APK：给了就能从 dex header 读权威方法数（20ms），
            # 不给则回落到统计 smali 目录的 .method 数（偏乐观，但仍安全）。
            apk_path = argv[i + 1]
            i += 2
        else:
            print(f'未知参数: {argv[i]}', file=sys.stderr)
            return 1
    if not os.path.isdir(decompiled_dir):
        print(f'解包目录不存在: {decompiled_dir}', file=sys.stderr)
        return 1
    return do_inject(decompiled_dir, so_name, wrapper_override, apk_path=apk_path)


if __name__ == '__main__':
    sys.exit(main())
