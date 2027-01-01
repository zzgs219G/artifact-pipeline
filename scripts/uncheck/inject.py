#!/usr/bin/env python3
"""inject.py — 通用去签名校验注入器（在解包目录上操作）

CLI 契约:
  inject.py <解包目录> --apk <原始.apk> [--dry-run]
  inject.py clean <解包目录>

它做四件事:
  1. 从原始 APK 提取第一张签名证书 DER（复用 guard/hash/extract-cert-fp.py 的算法，
     纯 stdlib，不依赖 apksigner/keytool）
  2. 把证书 Base64 烘焙进 SigFix.smali 的哨兵位置
  3. 用 dex-capacity.pick_target_dir() 选落点（n+1，不碰已有 dex）
  4. 往 LAUNCHER 的 attachBaseContext 与 Application 的 attachBaseContext/onCreate
     注入 install(Context) 调用（多保险，install 内部幂等）

为什么注入生命周期方法而不改 AndroidManifest 的 android:name:
  - 改 android:name 需要「写二进制 AXML」（加属性=改长度=全 chunk 偏移重算），
    本仓库没有这个能力，只有等长原位替换（patch-extractnativelibs.py）。
  - 注入生命周期方法用现成的 inject-javacheck.py 机制，零 AXML 改动。
  - 代价: 时序略晚（LAUNCHER.attachBaseContext 晚于 Application.onCreate）。
    所以对「Application 存在」的包，同时往 Application 注入，覆盖更早的时机。

覆盖边界（不覆盖时必须明确告知，不许静默产出坏包）见 README.md。

⚠️ 本文件的 smali 是手工生成的（与 inject-javacheck.py 同一纪律）：
   生成后过三道渲染防线（占位符残留 / 类体顶层裸指令 / 方法体结构），
   并由 tests/test-inject.py 做结构断言。
"""
import base64
import importlib.util
import json
import os
import re
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))       # uncheck → scripts → 仓库根
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from scripts.lib import (loader, manifest as _manifest, apk_signing as _signing,
                         smali as _SMALI, smali_params as _SMALI_PARAMS)   # noqa: E402
# ⚠️ 2026-12-21：**smali 文本解析统一走 lib-smali / lib-smali-params**。
#    本文件原先自己写了一份 `_method_info`（.method 头 + .registers/.locals
#    正则 + 参数槽计数）。见 `scripts/lib/README.md` 的「先找有没有现成的」表。

MARKER = '# nc-uncheck-applied v1'
CALL_MARKER = '# nc-uncheck-call'
COMPONENTS_JSON = 'uncheck-components.json'
SIGFIX_DESC = 'Lcom/nc/uncheck/SigFix;'

# 与 payload/build.sh 的 SENTINEL 必须逐字一致
SENTINEL = 'NCSIGFIXSENTINELCERTB64PLACEHOLDER0000000000000000000000000000000'

# SigFixApp 里"原 Application 类名"占位符，与 payload/src/.../SigFixApp.java 一致
ORIGINAL_APP_PH = '__NC_ORIGINAL_APP__'

# 我们的 Application 挂载类（全限定名）
SIGFIX_APP = 'com.nc.uncheck.SigFixApp'

# 注入点：(方法名, 签名, 说明)。按「跑得早 → 晚」排，全部注入（install 幂等）
# 注入点：按「优先尝试」排序。全部尝试，install 幂等。
#
# ⚠️ 顺序有讲究（2026-11-21 实测事故后调整）：
#   原先把 attachBaseContext 放第一，因为时序最早。但它在很多父类上是
#   **final**（JMComic 的父类链 Lcom/getcapacitor/g; → Lg/i;
#   把 attachBaseContext 声明为 final），无法覆写，硬覆写 =
#   LinkageError 闪退。
#   改为主选 onCreate：绝大多数 Activity 自己就 override 了它（或父类
#   没有声明 final），注入点稳定；时序只比 attachBaseContext 晚
#   「一次 Application.onCreate」，对校验类 App 完全够用
#   （它们的检查通常在 MainActivity.onCreate）。
#   attachBaseContext 保留为备选：只在父类链允许覆写时才用。
ACTIVITY_POINTS = [
    ('onCreate', '(Landroid/os/Bundle;)V', '最常用，界面创建前；多数包可注入'),
    ('attachBaseContext', '(Landroid/content/Context;)V', '最早，但父类常声明 final，需检查'),
]
APPLICATION_POINTS = [
    ('onCreate', '()V', 'Application 初始化，早于一切 Activity'),
    ('attachBaseContext', '(Landroid/content/Context;)V', 'Application 挂 Context，更早但可能 final'),
]


# ───────────────────────── 依赖加载（沿用既有模式）─────────────────────────

# 依赖加载统一走 scripts/lib/lib-loader.py（2026-12-10 去重）。
# 本文件此前那份带 fail-fast（RuntimeError），lib-loader 的行为是
# FileNotFoundError —— 语义等价，测试已覆盖。
# ⚠️ 加载器无法自举，下面几行是唯一允许的重复。



# ───────────────────────── 证书提取（纯 stdlib）─────────────────────────

# ⚠️ 2026-12-13：这三个常量与 _find_eocd 已移入 scripts/lib/apk-signing.py。
#    本文件不再自己解析签名块（extract_cert_der 委托给模块）。
#    ⚠️ probe-app/src/.../SigBlockReader.java 里有同名常量 —— 那是**故意
#       保留的独立 Java 实现**，用于跨语言交叉验证，不要与本文件历史混淆。



def extract_cert_der(apk_path):
    """取第一张签名者证书 DER。

    ⚠️ 2026-12-13：实现走 scripts/lib/apk-signing.py（公共模块）。
       此前本函数与 guard/hash/extract-cert-fp.py 各写一份 v2/v3 解析链
       （行级扫描测到 3 个重复块）。v1 兜底的严格 TLV 实现也一并搬进模块
       （那段本来就在本文件，写得更严谨 —— 模块里用的就是它）。

    ⚠️ 与 extract-cert-fp.py 的**契约差异（必须保留）**：
       本函数 **开启 v1_fallback** —— 运行时处理用户送来的包，
       可能是 v1-only（旧工具重签过，把 Signing Block 弄丢了）。
       extract-cert-fp.py 服务于构建期提取指纹，输入包必然有 v2/v3，
       所以不开兜底。这个差异由 `v1_fallback` 参数表达。
    """
    try:
        return _signing.extract_apk_cert(apk_path, v1_fallback=True)
    except _signing.SigningBlockError as e:
        raise ValueError(str(e))

# ───────────────────────── Manifest 解析 ─────────────────────────

def _read_manifest_text(decompiled_dir):
    """解包目录的 AndroidManifest.xml 是【二进制 AXML】。

    apktool 默认（不带 -r）会解成文本；带 -r 时保持二进制。
    两种都要能处理：文本直接读，二进制只做「够用的」字符串扫描。
    返回 None 表示无法解析 —— 调用方必须 fail-fast，不许猜。
    """
    path = os.path.join(decompiled_dir, 'AndroidManifest.xml')
    if not os.path.isfile(path):
        return None
    with open(path, 'rb') as f:
        raw = f.read()
    # 二进制 AXML 头：0x0003 0x0008
    if len(raw) >= 8 and struct.unpack_from('<H', raw, 0)[0] == 0x0003:
        return None
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return None


def parse_manifest_text(text):
    """从文本 Manifest 取 package / application name / launcher。

    ⚠️ 2026-12-13：实现走 scripts/lib/manifest.py（公共模块）。
       此前本函数与 inject-javacheck.py 的 parse_manifest **逐字重复**
       （行级扫描测到 4 个重复块）。当时的注释写「本模块不 import 其他模块的
       内部函数（AGENTS.md §4 模块化契约）」—— 那是因为**没有公共模块可用**，
       现在有了（manifest.py 是 lib 下的公共模块，不是某文件的内部函数）。

    ⚠️ 本函数比 inject-javacheck 的版本**更严格**（契约差异，必须保留）：
       · text 为 None → 抛 RuntimeError（提示要文本 manifest，不要 -r）
       · 找不到 package → 抛 RuntimeError
       这两个都是本注入器的必要前置 —— 没有 package 就没法补全相对类名，
       继续往下走会生成一堆错误的类描述符。
    """
    if text is None:
        raise RuntimeError(
            'AndroidManifest.xml 是二进制 AXML 或不存在。\n'
            '  本注入器需要文本 Manifest：解包时不要带 -r，'
            '或先 `apktool d -f -o <dir> <apk>`（默认会解成文本）。')

    info = _manifest.parse_text(text)
    if not info.package:
        raise RuntimeError('Manifest 里找不到 package 属性')

    return {'package': info.package,
            'app_class': info.app_class,
            'launchers': info.launchers}


# ───────────────────────── smali 定位与插桩 ─────────────────────────

# ⚠️ 2026-12-13：这三样原来各写一份（本文件 + inject-loadlib +
#   inject-javacheck + uncheck.run + dex-capacity，共 6 份 SMALI_DIR_RE）。
#   现统一到 scripts/lib/apk-common.py。
#
#   兼容说明：
#   · iter_smali_dirs 原来是**生成器**（yield），apk-common 返回**列表**。
#     两处调用都是 `for d in iter_smali_dirs(...)`，两者都支持，故安全。
#   · find_smali_file 旧实现用 `desc[1:-1]` 剥分号，对无分号输入会多去
#     一个字符；apk-common 的版本先补分号再剥，更稳。
_apk_common = loader.import_by_path(
    'apk_common', os.path.join(_ROOT, 'scripts/lib/apk-common.py'))
SMALI_DIR_RE = _apk_common.SMALI_DIR_RE


def iter_smali_dirs(decompiled_dir):
    return _apk_common.iter_smali_dirs(decompiled_dir)


def find_smali_file(decompiled_dir, desc):
    """按类描述符找 .smali（可能在任何 smali_classesN/ 下）。"""
    return _apk_common.find_smali_file(decompiled_dir, desc)


def _method_info(lines, start_idx):
    """解析 .method 头，返回 (is_static, proto, 参数槽数)。

    ⚠️ 2026-12-21：**委托 lib-smali / lib-smali-params**（不再手写）。
      原来这里自己写了一份 `.method` 正则 + 参数槽逐字符扫描。
      · 头解析 `_SMALI.parse_method_header`（用第一个 '(' 切 proto；
        旧写法用「子串切 + 逐字符扫描」而非 lib 的切法，在 R8 合成方法名带括号时会切错）
      · 参数槽 `_SMALI_PARAMS.count_param_slots`
    ⚠️ 返回的 `slots` **不含 this**（调用方自己看 is_static，见
       `_param_physical_index`）—— 与旧实现同语义，不要改。
    """
    h = _SMALI.parse_method_header(lines[start_idx].strip())
    if h is None:
        return None
    is_static, proto = h['is_static'], h['proto']
    n = _SMALI_PARAMS.count_param_slots('.method x' + proto)
    if n is None:
        return None
    slots = n - (0 if is_static else 1)      # 去掉 this
    return is_static, proto, slots


def _first_instruction_idx(lines, start_idx):
    """跳过 .method 头之后的所有指令性行（.registers/.locals/.param/.line/#注释）。

    ⚠️ 必须跳过 .annotation 块：块内 `value = "..."` / `name = "..."` 不以 '.'
    开头，旧实现会把它们当成第一条指令，把 invoke-static 插进注解块内部导致
    汇编失败（2026-12-31 审查）。"""
    i = start_idx + 1
    ann = 0
    while i < len(lines):
        s = lines[i].strip()
        if s.startswith('.end method'):
            return None
        if s.startswith('.annotation'):
            ann += 1
            i += 1
            continue
        if s.startswith('.end annotation'):
            if ann > 0:
                ann -= 1
            i += 1
            continue
        if ann > 0:
            i += 1
            continue
        if s and not s.startswith('.') and not s.startswith('#'):
            return i
        i += 1
    return None


def _method_has_marker(lines, method_name, method_sig):
    """指定方法的方法体内是否已经有我们的注入标记。

    ⚠️ 为什么必须按方法粒度判定（2026-11-21 修）：
    原实现是在**整个文件**里查 CALL_MARKER —— 同一个类注入第一个方法后，
    第二个方法就永远被判成 already 而跳过。
    实测表现：MainActivity 先注入 onCreate，随后 attachBaseContext
    报 "already" 被跳过，看起来像"已经注过了"，实际根本没注。
    这种假幂等比重复注入更危险：它让"多注入点保险"静默退化成单点。
    """
    import re as _re
    in_target = False
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith('.method'):
            in_target = False
            h = _SMALI.parse_method_header(s)      # ⚠️ lib（2026-12-21）
            if h and h['name'] == method_name and h['proto'] == method_sig:
                in_target = True
            continue
        if s.startswith('.end method'):
            in_target = False
            continue
        if in_target and CALL_MARKER in line:
            return True
    return False


def _param_physical_index(lines, start_idx, is_static, slots, param_index):
    """算出 pN 的物理寄存器编号。返回 None 表示无法确定（此时必须放弃该点）。

    ⚠️ 2026-12-21：`.registers/.locals` 那一行改走 `lib-smali.find_regs_line`
      （白名单扫描：跳过 .line/.param 等伪指令，遇真指令就停）。
      原实现是自己写正则去逐行 match。
    ⚠️ 2026-12-21：**删掉 `_register_ok`** —— 它零调用（死代码），
      而且里面也有一份 `.registers/.locals` 手写正则。
    """
    # ⚠️ 从 `.method` 行的**下一行**起找 —— find_regs_line 遇非伪指令即停，
    #    传 start_idx 会让它撞上 `.method` 头本身 → 返回 None（实测踩过）。
    r = _SMALI.find_regs_line(lines, start_idx + 1)
    if r is None:
        return None
    _ln, kind, n = r
    if kind == 'registers':
        # p0 = this（实例方法）时 = reg_total - slots - 1；静态 = reg_total - slots
        first = n - slots - (0 if is_static else 1)
        return first + param_index
    # `.locals N`：参数从 vN 开始（p0 就是 vN）
    return n + param_index


def _find_super_chain(decompiled_dir, start_desc):
    """沿 .super 走父类链，返回 [desc, super, super.super, ...]（不含 Object）。

    ⚠️ 为什么需要它：新建方法覆写前必须确认父类链上没有 **final 同名方法**。
    实测事故（JMComic / run 03:17 装机闪退）：
      MainActivity 的父类链是 Lcom/getcapacitor/g; → Lg/i; → Landroid/app/Activity;
      而 Lg/i; 里 `.method public final attachBaseContext(Context)V`
      → 我们新建 `protected attachBaseContext` 覆写它
      → ART 抛 java.lang.LinkageError: overrides final method in class Lg/i;
      → App 连 Application.onCreate 都到不了，直接闪退。
    """
    chain = []
    cur = start_desc
    seen = set()
    for _ in range(32):                      # 深度上限，防畸形包死循环
        if not cur or cur in seen or cur == 'Ljava/lang/Object;':
            break
        seen.add(cur)
        path = find_smali_file(decompiled_dir, cur)
        if not path:
            break
        with open(path, encoding='utf-8') as f:
            sup = None
            for line in f:
                s = line.strip()
                if s.startswith('.super '):
                    sup = s[len('.super '):].strip()
                    break
        if not sup:
            break
        chain.append(sup)
        cur = sup
    return chain


def _is_final_in_super_chain(decompiled_dir, start_desc, method_name, method_sig):
    """父类链上是否有 `final` 的同名同签名方法。有则不能覆写。"""
    import re as _re
    for desc in _find_super_chain(decompiled_dir, start_desc):
        path = find_smali_file(decompiled_dir, desc)
        if not path:
            continue
        with open(path, encoding='utf-8') as f:
            lines = f.read().split('\n')
        for i, line in enumerate(lines):
            s = line.strip()
            if not s.startswith('.method'):
                continue
            h = _SMALI.parse_method_header(s)      # ⚠️ lib（2026-12-21）
            if not h or h['name'] != method_name or h['proto'] != method_sig:
                continue
            # 访问标志里有 final 即不可覆写
            # ⚠️ 2026-12-21：原来用 `rest`（旧写法的正则 group(1)）——
            #    改用 parse_method_header 后要拿 h['modifiers']。
            #    （漏改 → NameError: rest；CI 的 test-no-undefined-name 抓到了）
            if _re.search(r'\bfinal\b', h['modifiers']):
                return desc
            return None
    return None


def _create_method_override(path, desc, super_desc, method_name, method_sig, install_desc):
    """类里没有这个方法时，新建一个覆写：super 调用 + install 调用。

    为什么必须新建而不是「换个注入点将就」：
      LAUNCHER 不 override attachBaseContext 是常态（JMComic 就是）。
      退到 onCreate 也能工作，但时序晚；attachBaseContext 越早越安全。
      新建覆写的代价极小（一个方法、零新增字段），且语义完全合法。

    ⚠️ 调用方必须先确认父类链上没有 final 同名方法（见 _is_final_in_super_chain）。
       本函数自己也防御性再查一次 —— 覆写 final 方法是 LinkageError 级别的
       致命错误，不能只靠调用方记得检查。
    """
    with open(path, encoding='utf-8') as f:
        text = f.read()
    lines = text.split('\n')

    # 幂等：这个类里已经新建过同名方法就不再建（按方法粒度，不看全文件）。
    if _method_has_marker(lines, method_name, method_sig):
        return False, 'already'

    # 找一个存活的 .method 块末尾不是好位置（方法顺序无关），
    # 直接插在类尾部（最后一个 .end method 之后），smali 对方法顺序无要求。
    insert_at = None
    for i in range(len(lines) - 1, -1, -1):
        if lines[i].strip().startswith('.end method'):
            insert_at = i + 1
            break
    if insert_at is None:
        return False, 'no-anchor'

    if method_sig == '(Landroid/content/Context;)V':
        # attachBaseContext(Context)：p0=this, p1=context
        # 顺序：先 super（父类要先完成 attach），再装 hook。
        block = [
            '',
            '.method protected attachBaseContext(Landroid/content/Context;)V',
            '    .locals 1',
            '',
            '    invoke-super {p0, p1}, ' + super_desc + '->attachBaseContext(Landroid/content/Context;)V',
            '',
            f'    {CALL_MARKER}',
            f'    invoke-static {{p1}}, {install_desc}->install(Landroid/content/Context;)V',
            '',
            '    return-void',
            '.end method',
        ]
    elif method_sig == '()V':
        # onCreate()：p0=this（Activity/Application 本身是 Context）
        block = [
            '',
            '.method public onCreate()V',
            '    .locals 1',
            '',
            '    invoke-super {p0}, ' + super_desc + '->onCreate()V',
            '',
            f'    {CALL_MARKER}',
            f'    invoke-static {{p0}}, {install_desc}->install(Landroid/content/Context;)V',
            '',
            '    return-void',
            '.end method',
        ]
    else:
        return False, 'unsupported-sig'

    lines[insert_at:insert_at] = block
    new_text = '\n'.join(lines)
    # 宿主类只校验「我们插进去的那段结构合法」，不做整类扫描：
    # 宿主 smali 里合法存在 `%02x` 这类格式串、注解块等，
    # 用载荷那一套严格断言会误报（本模块实测踩过）。
    assert_injected_block(new_text, os.path.basename(path))
    open(path, 'w', encoding='utf-8').write(new_text)
    return True, f'{method_name}{method_sig}(新建)'


def inject_call_site(path, install_desc, method_name, method_sig):
    """在指定类的指定方法首条指令前插入 install 调用。

    返回 (changed: bool, note: str)。
    """
    with open(path, encoding='utf-8') as f:
        text = f.read()
    lines = text.split('\n')

    target = None
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith('.method'):
            continue
        h = _SMALI.parse_method_header(s)          # ⚠️ lib（2026-12-21）
        if not h or h['name'] != method_name or h['proto'] != method_sig:
            continue
        target = i
        break

    if target is None:
        return False, 'no-method'

    info = _method_info(lines, target)
    if info is None:
        return False, 'bad-header'
    is_static, proto, slots = info

    if 'native' in lines[target]:
        return False, 'native'

    # 幂等：只判定「这个目标方法」是否已注入，不看整个文件。
    if _method_has_marker(lines, method_name, method_sig):
        return False, 'already'

    # 传哪个寄存器给 install(Context)？
    #
    # ⚠️ 必须是 this（p0），不是方法的第一个参数。踩过的坑（2026-11-21）：
    #   onCreate(Landroid/os/Bundle;)V 的第一参数 p1 是 **Bundle**，不是 Context。
    #   原实现按「第一个参数」取值，于是注入的是
    #     invoke-static {p1}, Lcom/nc/uncheck/SigFix;->install(Landroid/content/Context;)V
    #   smali 不校验参数类型，能汇编通过、能装、能跑，
    #   但 install() 里 ctx.getPackageName() 抛异常被 catch 吞掉 →
    #   载荷静默什么都不做。表现是「注入成功、装机无效果」，极难排查。
    #
    #   而 Activity 与 Application 都继承 Context，p0（this）永远是合法 Context，
    #   且不需要关心方法签名有几个参数。
    param_reg_index = 0   # p0 = this

    phys = _param_physical_index(lines, target, is_static, slots, param_reg_index)
    if phys is None:
        return False, 'no-register-info'
    if phys > 15:
        # 35c 格式寄存器上限 v15。宁可不插，也不要产出回编失败的 smali。
        return False, f'register-v{phys}>v15'

    first = _first_instruction_idx(lines, target)
    if first is None:
        return False, 'empty-method'

    reg = f'v{phys}'
    inject_lines = [
        f'    {CALL_MARKER}',
        f'    invoke-static {{{reg}}}, {install_desc}->install(Landroid/content/Context;)V',
    ]
    lines[first:first] = inject_lines
    open(path, 'w', encoding='utf-8').write('\n'.join(lines))
    return True, f'{method_name}{method_sig}'


# ───────────────────────── 渲染防线 ─────────────────────────

def assert_injected_block(text, name):
    """校验「我们插进去的那段」结构合法（不扫整个宿主类）。

    只检查两件事：
      1. 标记行与紧随其后的 invoke 行必须成对存在
      2. invoke 行的目标必须是 SigFix->install(Landroid/content/Context;)V
    """
    lines = text.split('\n')
    hits = [i for i, l in enumerate(lines) if CALL_MARKER in l]
    if not hits:
        raise AssertionError(f'{name}: 插桩后找不到标记行（写入逻辑有 bug）')
    for i in hits:
        if i + 1 >= len(lines):
            raise AssertionError(f'{name}: 标记行后没有 invoke 行')
        nxt = lines[i + 1].strip()
        if 'invoke-static' not in nxt or 'SigFix;->install(Landroid/content/Context;)V' not in nxt:
            raise AssertionError(f'{name}: 标记行后不是预期的 install 调用: {nxt!r}')


def assert_rendered(text, name):
    """三道渲染防线（同 inject-javacheck.py 的 _render_asserts 纪律）。

    注意 .annotation 块：类体顶层合法的块内行形如 `    value = "..."`、
    `    name = "..."`、`    visibility = ...`，它们不以 '.' 开头但属于注解，
    不是裸指令。判定时必须把注解块整体跳过，否则会误报（本模块第一个误报就来自这里）。
    """
    if '%' in text:
        raise AssertionError(f'{name}: 渲染产物含 % 占位符残留')

    in_method = False
    in_annotation = False
    for line in text.split('\n'):
        s = line.strip()
        if s.startswith('.annotation'):
            in_annotation = True
            continue
        if s.startswith('.end annotation'):
            in_annotation = False
            continue
        if in_annotation:
            continue
        if s.startswith('.method'):
            in_method = True
        elif s.startswith('.end method'):
            in_method = False
        if in_method or not s or s.startswith('.') or s.startswith('#'):
            continue
        raise AssertionError(f'{name}: 类体顶层出现裸指令: {s!r}')


# ───────────────────────── 主流程 ─────────────────────────

def _super_desc_of(path):
    """读 .super 行（新建覆写方法时的 invoke-super 目标）。"""
    with open(path, encoding='utf-8') as f:
        for line in f:
            s = line.strip()
            if s.startswith('.super '):
                return s[len('.super '):].strip()
    return None



ARCHIVE_CALL_RE = re.compile(
    r'^(\s*)invoke-virtual(/range)?(\s+)(\{[^}]*\}),\s*'
    r'Landroid/content/pm/PackageManager;->getPackageArchiveInfo'
    r'\((?:Ljava/lang/String;I|'
    r'Ljava/lang/String;Landroid/content/pm/PackageManager\$PackageInfoFlags;)'
    r'\)Landroid/content/pm/PackageInfo;\s*$')
ARCHIVE_HELPER_TARGET = (
    'Lcom/nc/uncheck/SigFix;->getPackageArchiveInfo'
    '(Landroid/content/pm/PackageManager;Ljava/lang/String;I)'
    'Landroid/content/pm/PackageInfo;')
ARCHIVE_HELPER_TARGET_FLAGS = (
    'Lcom/nc/uncheck/SigFix;->getPackageArchiveInfoFlags'
    '(Landroid/content/pm/PackageManager;Ljava/lang/String;Ljava/lang/Object;)'
    'Landroid/content/pm/PackageInfo;')


def patch_archive_info_calls(decompiled_dir):
    """把目标 App 里的 PackageManager.getPackageArchiveInfo(String,int) /
    (String,PackageInfoFlags) 调用点改写成 SigFix 里的兜底实现。

    为什么：去签包的 origin.apk 签名与内容不自洽，Android 17 上
    getPackageArchiveInfo 返回 null；Java 代理覆盖不到这个进程内解析 API。
    改写后由 SigFix 里做「真实 APK 副本兜底解析 + 签名替换」。
    只改 invoke-virtual（含 /range）；跳过我们自己写的载荷类。
    """
    patched = []
    for entry in sorted(os.listdir(decompiled_dir)):
        if not SMALI_DIR_RE.match(entry):
            continue
        base = os.path.join(decompiled_dir, entry)
        for root, _dirs, files in os.walk(base):
            if os.sep + 'com' + os.sep + 'nc' + os.sep + 'uncheck' in root:
                continue
            for fn in files:
                if not fn.endswith('.smali'):
                    continue
                path = os.path.join(root, fn)
                try:
                    lines = open(path, encoding='utf-8').read().splitlines(True)
                except UnicodeDecodeError:
                    continue
                changed = False
                out = []
                for ln in lines:
                    line = ln.rstrip('\r\n')
                    m = ARCHIVE_CALL_RE.match(line)
                    if m and CALL_MARKER not in ln:
                        indent, rng, sep, regs = m.group(1), m.group(2) or '', m.group(3), m.group(4)
                        target = (ARCHIVE_HELPER_TARGET_FLAGS
                                  if 'PackageInfoFlags' in line else ARCHIVE_HELPER_TARGET)
                        out.append(indent + CALL_MARKER + ' archive-info\n')
                        out.append(f'{indent}invoke-static{rng}{sep}{regs}, '
                                   + target + '\n')
                        changed = True
                    else:
                        out.append(ln)
                if changed:
                    with open(path, 'w', encoding='utf-8') as f:
                        f.write(''.join(out))
                    patched.append(os.path.relpath(path, decompiled_dir))
    return patched

def do_inject(decompiled_dir, apk_path, dry_run=False):
    dex_capacity = loader.import_by_relpath('dex_capacity',
                                         ('scripts', 'repack', 'dex-capacity.py'),
                                         repo_root=_ROOT)
    axml_edit = loader.import_by_relpath('axml_edit',
                                      ('scripts', 'uncheck', 'axml_edit.py'),
                                      repo_root=_ROOT)

    # 1) 证书
    cert_der = extract_cert_der(apk_path)
    cert_b64 = base64.b64encode(cert_der).decode('ascii')
    print(f'✅ 原证书 DER: {len(cert_der)} 字节 → Base64 {len(cert_b64)} 字符')

    # 2) Manifest
    # 优先用二进制 AXML 解析（run.py 解包时带了 -r，Manifest 保持二进制）。
    # 退回文本解析是为了兼容手工解包（apktool d 不带 -r）的调试场景。
    manifest = None
    _mpath = os.path.join(decompiled_dir, 'AndroidManifest.xml')
    if os.path.isfile(_mpath):
        try:
            with open(_mpath, 'rb') as _f:
                _head = _f.read(2)
            if _head == b'\x03\x00':
                manifest = axml_edit.parse_manifest(_mpath)
        except Exception as _e:
            print(f'⚠️ AXML 解析失败，退回文本解析: {_e}')
    if manifest is None:
        manifest = parse_manifest_text(_read_manifest_text(decompiled_dir))
    print(f"✅ 包名: {manifest['package']}")
    print(f"   Application: {manifest['app_class'] or '(无自定义)'}")
    print(f"   LAUNCHER: {manifest['launchers']}")

    # 3b) 改写 AndroidManifest：把 android:name 指向 SigFixApp，
    #     并把原类名记下来供 SigFixApp 反射接管。
    #
    # 为什么要挂到 Application（而不是只注入 Activity.onCreate）：
    #   Application 是系统最早实例化的应用类，覆盖 Application.onCreate /
    #   attachBaseContext / ContentProvider.onCreate 等所有更早的时机。
    #   只挂 Activity 会漏掉在 Application 里校验的 App。
    original_app_java = None
    if manifest['app_class']:
        # smali 描述符 Lcom/x/Y; → com.x.Y
        d = manifest['app_class']
        if d.startswith('L') and d.endswith(';'):
            original_app_java = d[1:-1].replace('/', '.')
    if not dry_run:
        manifest_path = os.path.join(decompiled_dir, 'AndroidManifest.xml')
        axml_edit.set_app_name(manifest_path, SIGFIX_APP)
        now = axml_edit.get_app_name(manifest_path)
        if now != SIGFIX_APP:
            raise RuntimeError(
                f'AndroidManifest 改写后回读不一致：期望 {SIGFIX_APP}，实际 {now}')
        print(f'✅ AndroidManifest: android:name → {SIGFIX_APP}')
        if original_app_java:
            print(f'   原 Application 将由其接管: {original_app_java}')
        else:
            print('   原包无 android:name，SigFixApp 不接管任何原 Application')

    # 3) 载荷 smali（主类 + 内部类）
    payload_dir = os.path.join(_HERE, 'payload')
    payload_files = sorted(
        f for f in os.listdir(payload_dir) if f.startswith('SigFix') and f.endswith('.smali'))
    if not payload_files:
        raise RuntimeError(
            f'载荷 smali 不存在: {payload_dir}\n'
            f'  先跑 bash scripts/uncheck/payload/build.sh')
    if not any(f == 'SigFix.smali' for f in payload_files):
        raise RuntimeError('载荷缺主类 SigFix.smali')

    # 4) 选落点：**永远新建 dex**（n+1），不写进任何已有 dex。
    #
    # ⚠️ 为什么强制新建（2026-11-21 用户实测反馈后改）：
    #   dex-capacity.pick_target_dir() 的默认策略是「首选目录够用就用」，
    #   那是给加固流水线设计的（加固要改业务 smali，本来就得重编那些 dex）。
    #   去校验不同：载荷类与原包毫无关系，没有任何理由塞进 classes.dex。
    #   塞进去的代价：
    #     · 原 classes.dex 被整体重新汇编，所有类都重写一遍，
    #       汇编器的细微差异都可能改变原包行为（本次闪退排查就分不清
    #       是载荷的问题还是重编的问题）；
    #     · 无法回滚：出问题没法「只去掉载荷」回到原状做二分；
    #     · 大包必撞 65536 上限。
    #   新建 classesN.dex 后，原 dex 逐字节不变，
    #   排查时删掉那一个 dex 就回到原始状态。
    #
    #   实现上不改 pick_target_dir（它是加固侧的公共模块），
    #   而是把 prefer 指向一个必然不存在的目录名 → 必然走 n+1 分支。
    if dry_run:
        print('ℹ️ dry-run：跳过落点选择与写盘')
        return {'payload_files': payload_files, 'manifest': manifest,
                'cert_b64_len': len(cert_b64)}

    NO_SUCH_DIR = '__nc_uncheck_force_new_dex__'
    target_dir = dex_capacity.pick_target_dir(
        decompiled_dir,
        need_methods=40,          # 载荷方法数（SigFix + 内部类，含构造器等）
        apk_path=apk_path,
        prefer=NO_SUCH_DIR)
    if target_dir == NO_SUCH_DIR:
        raise RuntimeError(
            'pick_target_dir 意外返回了占位目录名 —— '
            'dex-capacity.py 的 prefer 语义可能变了，请核对后修正本调用。')
    target_root = os.path.join(decompiled_dir, target_dir)
    pkg_dir = os.path.join(target_root, 'com', 'nc', 'uncheck')
    os.makedirs(pkg_dir, exist_ok=True)
    print(f'✅ 落点: {target_dir}/ → com/nc/uncheck/')

    # 5) 写载荷 smali —— **原样写入，不做任何替换**。
    #
    # 证书与原 Application 类名都走 assets/nc_sigfix/sigfix.json（见第 5b 步），
    # dex 里不含任何目标相关数据。这样 dex 是静态资产：
    #   · 可入 git
    #   · 可下载/缓存（ApkForge 侧）
    #   · 改目标不用重编 dex
    written = []
    for fname in payload_files:
        with open(os.path.join(payload_dir, fname), encoding='utf-8') as f:
            text = f.read()
        assert_rendered(text, fname)
        out = os.path.join(pkg_dir, fname)
        with open(out, 'w', encoding='utf-8') as f:
            f.write(text)
        written.append(out)
    print(f'✅ 写入载荷 {len(written)} 个文件')

    # 5c) 改写 getPackageArchiveInfo 调用点（修 #19 返回 null 的缺陷）
    arch_patched = patch_archive_info_calls(decompiled_dir)
    if arch_patched:
        print(f'✅ getPackageArchiveInfo 调用点改写 {len(arch_patched)} 处:')
        for _p in arch_patched[:10]:
            print(f'   · {_p}')
        if len(arch_patched) > 10:
            print(f'   · … 共 {len(arch_patched)} 处')

    # 6) 注入调用点
    injected = []

    for launcher in manifest['launchers']:
        smali = find_smali_file(decompiled_dir, launcher)
        if not smali:
            print(f'⚠️ 找不到 LAUNCHER smali: {launcher}')
            continue
        super_desc = _super_desc_of(smali)
        for name, sig, _why in ACTIVITY_POINTS:
            ok, note = inject_call_site(smali, SIGFIX_DESC, name, sig)
            if ok:
                injected.append(f'{launcher}->{note}')
                continue
            if note == 'no-method' and super_desc:
                # LAUNCHER 不 override attachBaseContext 是常态（JMComic 就是），
                # 新建覆写而不是退回更晚的注入点。
                #
                # ⚠️ 但必须先查父类链：若父类把它声明成 final，覆写 =
                #    LinkageError，App 直接闪退（实测 JMComic：
                #    父类链 Lcom/getcapacitor/g; → Lg/i; 里 attachBaseContext 是 final）。
                blocker = _is_final_in_super_chain(decompiled_dir, launcher, name, sig)
                if blocker:
                    print(f'   · {launcher}->{name}{sig}: 跳过'
                          f'（父类 {blocker} 声明为 final，不能覆写）')
                    continue
                ok2, note2 = _create_method_override(
                    smali, launcher, super_desc, name, sig, SIGFIX_DESC)
                if ok2:
                    injected.append(f'{launcher}->{note2}')
                    continue
                print(f'   · {launcher}->{name}{sig}: 跳过（no-method，新建失败：{note2}）')
            else:
                print(f'   · {launcher}->{name}{sig}: 跳过（{note}）')

    if manifest['app_class']:
        app_smali = find_smali_file(decompiled_dir, manifest['app_class'])
        if app_smali:
            super_desc = _super_desc_of(app_smali)
            for name, sig, _why in APPLICATION_POINTS:
                ok, note = inject_call_site(app_smali, SIGFIX_DESC, name, sig)
                if ok:
                    injected.append(f"{manifest['app_class']}->{note}")
                    continue
                if note == 'no-method' and super_desc:
                    blocker = _is_final_in_super_chain(
                        decompiled_dir, manifest['app_class'], name, sig)
                    if blocker:
                        print(f"   · {manifest['app_class']}->{name}{sig}: 跳过"
                              f'（父类 {blocker} 声明为 final，不能覆写）')
                        continue
                    ok2, note2 = _create_method_override(
                        app_smali, manifest['app_class'], super_desc, name, sig, SIGFIX_DESC)
                    if ok2:
                        injected.append(f"{manifest['app_class']}->{note2}")
                        continue
                    print(f"   · {manifest['app_class']}->{name}{sig}: 跳过（no-method，新建失败：{note2}）")
                else:
                    print(f"   · {manifest['app_class']}->{name}{sig}: 跳过（{note}）")
        else:
            print(f"⚠️ 找不到 Application smali: {manifest['app_class']}")

    if not injected:
        raise RuntimeError(
            '没有任何可用调用点 —— 载荷装进去也不会被执行。\n'
            '  常见原因：\n'
            '    · LAUNCHER/Application 的方法体是 native（加固壳）\n'
            '    · 参数寄存器物理编号 > v15（超大方法）\n'
            '    · Manifest 解析不到 LAUNCHER\n'
            '  这不是「静默降级」能接受的情况，因此直接失败。')

    print(f'✅ 注入 {len(injected)} 个调用点:')
    for s in injected:
        print(f'   · {s}')

    # 7) 组件标记（供 clean 精确回滚，绝不越界）
    comp = {
        'payload': written,
        'calls': injected,
        'target_dir': target_dir,
        # 供 run.py 写 sigfix.json 用：
        # dex 里不烘焙这些，全部集中在 assets 的那份小 JSON 里。
        'certB64': cert_b64,
        'originalApp': original_app_java or '',
    }
    with open(os.path.join(decompiled_dir, COMPONENTS_JSON), 'w', encoding='utf-8') as f:
        json.dump(comp, f, ensure_ascii=False, indent=2)

    return comp


def do_clean(decompiled_dir):
    """按标记精确回滚：只删自己写的文件、只删自己插的行。"""
    comp_path = os.path.join(decompiled_dir, COMPONENTS_JSON)
    if not os.path.isfile(comp_path):
        print('ℹ️ 无 uncheck-components.json，跳过 clean')
        return

    with open(comp_path, encoding='utf-8') as f:
        comp = json.load(f)

    for p in comp.get('payload', []):
        if os.path.isfile(p):
            os.remove(p)
            print(f'   删除载荷 {os.path.basename(p)}')

    # 删调用点：按 CALL_MARKER 定位，成对删掉下一行 invoke
    for d in iter_smali_dirs(decompiled_dir):
        for root, _dirs, files in os.walk(os.path.join(decompiled_dir, d)):
            for fn in files:
                if not fn.endswith('.smali'):
                    continue
                p = os.path.join(root, fn)
                with open(p, encoding='utf-8') as f:
                    lines = f.read().split('\n')
                if not any(CALL_MARKER in l for l in lines):
                    continue
                out = []
                i = 0
                while i < len(lines):
                    if CALL_MARKER in lines[i]:
                        i += 2          # 跳过标记行 + invoke 行
                        continue
                    out.append(lines[i])
                    i += 1
                with open(p, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(out))
                print(f'   清理调用点 {fn}')

    os.remove(comp_path)
    print('✅ clean 完成')


def main(argv):
    if len(argv) >= 2 and argv[1] == 'clean':
        if len(argv) != 3:
            print('用法: inject.py clean <解包目录>', file=sys.stderr)
            return 2
        do_clean(argv[2])
        return 0

    if len(argv) < 4:
        print(__doc__)
        return 2

    decompiled_dir = argv[1]
    apk_path = None
    dry_run = False
    i = 2
    while i < len(argv):
        if argv[i] == '--apk':
            apk_path = argv[i + 1]
            i += 2
        elif argv[i] == '--dry-run':
            dry_run = True
            i += 1
        else:
            print(f'未知参数: {argv[i]}', file=sys.stderr)
            return 2

    if not apk_path:
        print('❌ 必须用 --apk 指定原始 APK（用于提取原证书）', file=sys.stderr)
        return 2
    if not os.path.isdir(decompiled_dir):
        print(f'❌ 解包目录不存在: {decompiled_dir}', file=sys.stderr)
        return 2
    if not os.path.isfile(apk_path):
        print(f'❌ APK 不存在: {apk_path}', file=sys.stderr)
        return 2

    try:
        do_inject(decompiled_dir, apk_path, dry_run)
    except (RuntimeError, ValueError, AssertionError) as e:
        print(f'❌ {e}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
