#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lib-smali.py — smali 文本操作的单一真相（底层原语，不含策略）

═══════════════════════════════════════════════════════════════════════
为什么有这个模块（2026-12-10）
═══════════════════════════════════════════════════════════════════════
本仓库大量脚本都在改 smali 文本。这些操作此前各自实现，代价是：

  · `.registers/.locals` 正则：3 份（inject-loadlib 内联、encrypt-strings
    的 _REGS_RE、encrypt-strings 第 2148 行又内联一次）
  · `.method` 头解析：5 份，且**语义各不相同**（有的取签名有的不取）
  · 「找 smali 文件」：5 份（这部分刻意不统一，见下）

每份副本都要人盯着同步。报错七（SMALI_DIR_RE 双重转义导致多 dex 全 miss）
就是同类事故 —— 一个正则写错，五个模块一起失效。

═══════════════════════════════════════════════════════════════════════
本模块**只放底层原语**，不放策略
═══════════════════════════════════════════════════════════════════════
"找 smali 文件" 有 5 份，我**刻意没有统一**，因为它们的差异是必要的策略：

    inject-loadlib.find_smali_file_by_class   容忍无结尾分号的类名
    inject-javacheck.find_smali_file          最简（顶层 listdir）
    uncheck/inject.find_smali_file            走 iter_smali_dirs
    mark-native.find_smali_files              遍历全树、生成器、按方法过滤

强行合并会让某个模块失去它需要的容错。**这类"策略"留在各自模块，
但底层的正则和解析必须共用** —— 否则就是回到"每份抄一遍"。

═══════════════════════════════════════════════════════════════════════
提供的原语
═══════════════════════════════════════════════════════════════════════

  常量
    REGS_RE              匹配 `.registers N` / `.locals N` 整行（带命名组）
    METHOD_HDR_RE        匹配 `.method` 头，拆出 (修饰符串, 方法名, 签名)

  函数
    parse_method_header(line)      → dict(modifiers, name, proto) 或 None
    find_regs_line(lines, start)   → (行号, kind, n) 或 None
    method_body_range(text, match) → (body_start, body_end) 或 None
    iter_methods(text)             → 生成 (header_match, body_start, body_end)
    class_desc_to_rel(desc)        → 'com/a/B.smali'
    normalize_class_desc(name)     → 补全成 'Lcom/a/B;'

═══════════════════════════════════════════════════════════════════════
⚠️ 使用纪律
═══════════════════════════════════════════════════════════════════════
  ① 改 smali 的正则/解析逻辑，**必须改这里**，不要在调用方再写一份。
  ② 本模块只依赖 re / 标准库，**不得 import 仓库内其他模块**（同
     lib-smali-params.py 的约定）—— 否则会形成导入环。
  ③ 加新原语前先问：这是"文本结构"还是"业务策略"？
     结构（怎么切方法体、怎么读寄存器数）→ 放这里。
     策略（该不该跳过某个类、插哪条指令）→ 留调用方。
"""
import re

# ── 正则：单一真相 ──────────────────────────────────────────────────
# `.registers N` 或 `.locals N`（整行，可带前导缩进）
# ⚠️ 必须是整行匹配：`.locals 3` 与 `.locals 30` 前缀相同，不锚定行尾会误判。
REGS_RE = re.compile(
    r'^[ \t]*\.(?P<kind>registers|locals)[ \t]+(?P<n>\d+)[ \t]*$', re.M)

# `.method` 头：`.method public static final onCreate(Landroid/os/Bundle;)V`
# 结构：`.method <修饰符串含方法名> <签名>`
# ⚠️ 方法名可能是 `<init>` / `<clinit>`，也可能含 $ / 中文（R8 后）——
#    所以不能限定字符集，靠"最后一个括号前的那段"来取（见 parse_method_header）。
# 只捕获「.method 之后的所有内容」，具体拆解交给 parse_method_header。
# ⚠️ 不要在这里试图拆出 (mods, proto)：非贪婪 + 末尾锚定会匹配不到
#    （2026-12-10 踩过：`\S[^\n]*?` 与 `[ \t]+` 互斥，五种方法头全部 no match）。
METHOD_HDR_RE = re.compile(
    r'^[ \t]*\.method[ \t]+(?P<rest>\S[^\n]*?)[ \t]*$', re.M)


def parse_method_header(line: str):
    """解析一条 `.method` 头。

    返回 dict(modifiers=..., name=..., proto=...) 或 None（不是 .method 行）。

    为什么需要单独一个函数：方法名可能带括号以外的空格？不会 —— 但方法名
    可能是 `<init>`/`<clinit>`，也可能是 R8 混淆后的中文/符号名。取法是
    「去掉前缀 `.method`，最后一段是签名，倒数第二段是方法名」，
    前面所有段都是修饰符（public/static/final/synthetic/constructor…）。

    ⚠️ 签名里不含空格（`(Landroid/os/Bundle;)V`），所以按空白切分安全。
    """
    s = line.strip()
    if not s.startswith('.method'):
        return None
    rest = s[len('.method'):].strip()
    if not rest:
        return None
    # ⚠️ 方法名与签名之间【没有空格】：`.method public a(I)V` 的 parts 是
    #    ['public', 'a(I)V']，不是 ['public', 'a', '(I)V']。
    #
    # ⚠️⚠️ 必须用【第一个】'(' 切，不是最后一个（2026-12-10 踩过两次）：
    #    R8 会生成方法名里带括号的合成方法（报错十的形态）：
    #      .method public static access$000(Lcom/A;->onCreate(...)V)V
    #    用 rfind('(') 会切在内层 → name='access$000(Lcom/A;->onCreate'
    #                  proto='(Landroid/os/Bundle;)V)V'
    #    用正则 `(.*\S)\s*(\(.*\)\S+)$` 同样错（它也从最后一个 '(' 切）。
    #    mark-native.py:130 的注释说非贪婪避开了报错十 —— 实际上没有，
    #    只是当时的数据里没出现这种形态。
    #
    #    ⚠️ 注意 .method 头里的签名**不会**包含方法引用（签名是类型描述符），
    #    所以"第一个 '('"一定就是签名起点。嵌套括号只会出现在**方法名**里。
    paren = rest.find('(')
    if paren < 0:
        return None
    head = rest[:paren].rstrip()      # 'public a'
    proto = rest[paren:]              # '(I)V'
    if not head or not proto.endswith(('V', ';', '[', 'I', 'J', 'D', 'F', 'Z', 'B', 'S', 'C')):
        # 签名不完整（截断行）—— 不猜
        if not proto.endswith(')') and ')' not in proto:
            return None
    parts = head.split()
    if not parts:
        return None
    name = parts[-1]
    modifiers = ' '.join(parts[:-1])
    mods_only = parts[:-1]          # 去掉方法名，只剩修饰符
    return {'modifiers': modifiers, 'name': name, 'proto': proto,
            'is_static': 'static' in mods_only,
            'is_native': 'native' in mods_only,
            'is_constructor': (name == '<init>'),
            'is_clinit': (name == '<clinit>')}


# `.registers/.locals` 之前允许出现的伪指令（smali 语法里 regs 必须紧跟
# .method，但 baksmali 会在中间插 .line/.param/.local 等调试伪指令）。
# 白名单而非黑名单：遇到不在表里的（尤其真指令）就判定"没有 regs 行"。
_REGS_PREFIX_DIRECTIVES = ('.line', '.param', '.prologue', '.epilogue',
                           '.local', '.restart local', '.end local')


def find_regs_line(lines, start: int = 0):
    """从 lines[start] 起找第一条 `.registers N` / `.locals N`。

    返回 (行号, 'registers'|'locals', N) 或 None。

    为什么要单独找：smali 规定 `.registers/.locals` 必须紧跟在 `.method`
    之后、任何指令之前。注入插桩时要"插在它之后"，所以两个值都要。

    扫描规则（2026-12-10 重写，原版 continue 后重复走同一分支绕不出来）：
      · 空行 / `#` 注释 → 跳过继续
      · `.registers` / `.locals` → 命中返回
      · 其它调试伪指令（.line/.param/.local…）→ 跳过继续
      · `.end method` 或任何真指令 → 判定没有 regs 行，返回 None
    """
    for i in range(start, len(lines)):
        m = REGS_RE.match(lines[i])
        if m:
            return i, m.group('kind'), int(m.group('n'))
        stripped = lines[i].strip()
        if not stripped or stripped.startswith('#'):
            continue
        if stripped.startswith(_REGS_PREFIX_DIRECTIVES):
            continue
        # 其它任何东西（真指令、.end method、.annotation…）都算"regs 行到此为止"
        return None
    return None


def method_body_range(text: str, header_match, end_marker: str = '.end method'):
    """给一个 `.method` 头的正则 match，返回 (body_start, body_end) 或 None。

    body_start = 头行末尾换行之后；body_end = 对应 `.end method` 的起始位置。
    ⚠️ 不能用 `text.find('.end method', ...)` 之后的第一个 —— 嵌套调用里
    smali 没有嵌套方法，所以第一个就是对的；但若注释里写了 `.end method`
    字样会误判。目前全仓库的 smali 没有这种注释，代价可接受（比起自己
    写行扫描）。
    """
    body_start = header_match.end()
    # 跳过换行（头行本身不含换行，match.end() 在行尾）
    if body_start < len(text) and text[body_start] == '\n':
        body_start += 1
    body_end = text.find(end_marker, body_start)
    if body_end < 0:
        return None
    return body_start, body_end


def iter_methods(text: str):
    """遍历 smali 文件里所有方法，生成 (header_match, body_start, body_end)。

    用于"对每个方法做点什么"的场景（anti-diff 的条件反折、encrypt-strings
    的回填注入都在做类似的事，但各自写循环）。
    """
    pos = 0
    while True:
        m = METHOD_HDR_RE.search(text, pos)
        if not m:
            return
        rng = method_body_range(text, m)
        if rng is None:
            return
        yield m, rng[0], rng[1]
        pos = rng[1]


def class_desc_to_rel(desc: str) -> str:
    """'Lcom/a/B;' → 'com/a/B.smali'

    ⚠️ 必须先确认有结尾分号。`'Lcom/deep/D'[1:-1]` == 'com/deep/' ——
    会吞掉最后一个字符，导致永远找不到文件（inject-loadlib.py:209 记过）。
    本函数不兜无分号的情形，那是调用方的策略（有的容忍有的不容忍）。
    """
    if not desc.endswith(';'):
        raise ValueError(f'类描述符必须以 ; 结尾: {desc!r}')
    return desc[1:-1] + '.smali'


def normalize_class_desc(name: str) -> str:
    """补全成 smali 类描述符。

        'com.a.B'    → 'Lcom/a/B;'
        'Lcom/a/B'   → 'Lcom/a/B;'
        'Lcom/a/B;'  → 原样

    用途：Manifest 里的 `android:name=".Foo"` 补全包名后是点分形式，
    而 smali 用斜杠 + L...; 包裹。
    """
    if name.startswith('L') and name.endswith(';'):
        return name
    if name.startswith('L'):
        return name + ';'
    return 'L' + name.replace('.', '/') + ';'


def set_regs_n(line: str, n: int) -> str:
    """把 `.locals N` / `.registers N` 这一行的数字改成 [n]，返回新行。

    保留原行的缩进与指令名。**不是** regs 行 → 原样返回（不抛）。

    ⚠️ 为什么要有这个 API（2026-12-21）：此前「改 `.locals` 数字」在
       `anti-diff.py`（一个 re.sub 改数字）与
       `encrypt-strings.py`（`clinit_re` 组合正则）各写了一份 ——
       `.locals 3` vs `.locals 30` 的**整行锚定**这个坑（见 REGS_RE 的注释）
       只该有一处。

    ⚠️ 只改数字，**不改** `.locals` ↔ `.registers` 的 kind ——
       两者语义不同（一个含参数区、一个不含），换 kind 是算法问题不是格式化。
    """
    m = REGS_RE.match(line)
    if not m:
        return line
    return re.sub(r'(\d+)', str(n), line, count=1)


def bump_locals(line: str, minimum: int) -> tuple:
    """`.locals N` 不足 [minimum] 就抬到 [minimum]。返回 (新行, 是否改了)。

    ⚠️ `.registers` 形态**不动** —— 那表示参数在低端，平移不可行
       （anti-diff 的「报错三十四」门槛）。返回 (原行, False)。

    用途：anti-diff 的变换 C/D 需要 v0..v3 存在（`.locals` ≥ 4）；
    见 `anti-diff.py` 的同名语义。
    """
    m = REGS_RE.match(line)
    if not m or m.group('kind') != 'locals':
        return line, False
    cur = int(m.group('n'))
    if cur >= minimum:
        return line, False
    return set_regs_n(line, minimum), True
