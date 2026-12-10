#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-reflect-load.py — 第三层 so 加载兜底：反射 + 方法内字符串加密

注入的类是 com.android.support.loader.LoaderInit（中性名，见 DESC 注释）。
源文件 scripts/guard/javalink/stub-src/LoaderInit.java，smali 由 build-guard.sh 生成。

═══════════════════════════════════════════════════════════════════════
三层兜底的分工（互相独立，删任一层仍有另外两层）
═══════════════════════════════════════════════════════════════════════
  ① dex 直调   System.loadLibrary("nc")        ← inject-loadlib.py
  ② ELF 依赖   DT_NEEDED libnc.so              ← inject-needed.py
  ③ 反射加密   Class.forName(解密(...)).invoke ← 本脚本（新增）

攻击者要彻底阻止 nc 被加载，必须同时破三层。

═══════════════════════════════════════════════════════════════════════
为什么第三层能躲过静态搜索（本仓库实测）
═══════════════════════════════════════════════════════════════════════
  javac → d8 后逐条比对 dex 字符串池：

    直调版：  "nc" ✓  "loadLibrary" ✓  "java.lang.System" ✓
    反射版：  "nc" ✗  "loadLibrary" ✗  "java.lang.System" ✗
              只剩 "forName" / "getMethod" / "invoke"
              （JDK 标准反射 API 名，全世界 App 都在用，零指向性）

  密文以 byte[] 的 .array-data 形式存在，strings 扫不到。

═══════════════════════════════════════════════════════════════════════
⚠️ 三条纪律
═══════════════════════════════════════════════════════════════════════
  ① **绝不手写 smali**。ReflectLoad.smali 由 build-guard.sh 从 .java
     编译产出。手写 smali 的真机事故见 build-guard.sh 头注（汇编器不校验
     实参个数，只有 dalvik verifier 会 → VerifyError → 类加载失败）。
  ② **不改现有两层**。本脚本只新增类 + 插一行 invoke-static，不碰
     inject-loadlib.py / encrypt-strings.py 的任何逻辑。
  ③ **幂等**。目标方法已有本调用时跳过。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════
    inject-reflect-load.py <解包目录> [--apk <原APK>] [--dry-run]

退出码：0 = 成功或幂等跳过；2 = 找不到注入点（调用方决定是否 fatal）
"""
import argparse
import os
import re
import sys

# 与 build-guard.sh 的产物路径保持一致
_STUB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         '..', 'guard', 'javalink', 'stub-src')
STUB_SMALI = os.path.normpath(os.path.join(_STUB_DIR, 'LoaderInit.smali'))

# ⚠️ 类名必须中性：实测 Lcom/nc/loader/ReflectLoad; 里的 "nc" 会留在 dex
# 字符串池里（`grep nc` 直接命中）。改用 AndroidX 风格的包名后 0 命中。
DESC = 'Lcom/android/support/loader/LoaderInit;'
CLASS_PATH = 'com/android/support/loader/LoaderInit'
CLASS_FILE = 'com/android/support/loader/LoaderInit.smali'

# 注入点：**只插 onCreate 结尾，不插 <clinit>**（2026-12-10 用户拍板）
#
# 为什么只插 onCreate：
#   <clinit> 是个纯初始化方法，通常只有几行。第①层（loadLibrary）已经插在
#   它开头，再把第③层塞进同一个方法，无论放首尾都难免「两条 invoke-static
#   挤在一个短方法里」的可疑形态。
#   而 onCreate 通常几百行，第③层插在结尾、第①层在开头，中间隔着整段业务
#   代码 —— 逆向者要逐个方法读完才能把两者关联起来。
#
# ⚠️ 代价（如实）：<clinit> 比 onCreate 早执行。若 App 的某个
#   ContentProvider 在 Activity 之前就调用了加密字符串，此时 nc 还没被第③层
#   加载 —— 但第①层（<clinit> 里的 loadLibrary）和第②层（DT_NEEDED）仍在，
#   三层冗余的意义正在于此：任一层失效不会让整体失效。
_ONCREATE_RE = re.compile(r'^\.method\s[^\n]*\bonCreate\s*\(\s*Landroid/os/Bundle;\s*\)V', re.M)


def find_smali_by_class(decompiled_dir, desc):
    """desc(Lcom/a/B;) → smali 文件路径。多 dex 目录都找。"""
    rel = desc[1:-1] + '.smali'
    for root, dirs, files in os.walk(decompiled_dir):
        if os.path.basename(root) == os.path.dirname(rel) or rel in [
                os.path.join(os.path.basename(root), f) for f in files]:
            p = os.path.join(root, os.path.basename(rel))
            if os.path.isfile(p):
                return p
        # 直接按 smali*/ 前缀拼
        for d in dirs:
            if re.match(r'^smali(_classes\d+)?$', d):
                p = os.path.join(root, d, rel)
                if os.path.isfile(p):
                    return p
    return None


def find_launcher_classes(decompiled_dir, package_name=None):
    """复用 inject-loadlib 的 launcher 解析（同一真相源，不重复实现 AXML 解析）。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'inject_loadlib',
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'inject-loadlib.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.find_launcher_classes(decompiled_dir, package_name)


def _inject_into_method(content, method_re, desc):
    """往匹配到的方法体【末尾 return-void 之前】插 invoke-static。

    ⚠️ 为什么不插方法开头（2026-12-10 用户指出）：
      第①层（inject-loadlib）已经插在方法开头了。两层紧挨着放，逆向者
      一眼就看到「连续两条 invoke-static，其中一条调一个莫名其妙的
      LoaderInit」—— 这本身就是可疑模式。分开放（①开头 / ③结尾）后，
      两处各自看起来都像正常的初始化代码。

    返回 (新内容, 状态)。
    """
    m = method_re.search(content)
    if not m:
        return content, 'no-method'
    body_start = m.end()
    body_end = content.find('.end method', body_start)
    if body_end < 0:
        return content, 'malformed'
    body = content[body_start:body_end]
    if desc + '->load(Landroid/content/Context;)V' in body:
        return content, 'already'

    # ⚠️ 在【每一个】return-void 前都插，不是只插最后一个。
    #
    # 2026-12-10 真机踩过：Compose 的 onCreate 有多条返回路径
    #   :goto_1  if-eqz v0, :cond_3
    #            ... return-void          ← 路径 A：Compose 已初始化，提前返回
    #   :cond_3  ...
    #            return-void              ← 路径 B
    # 只插最后一个 → 走路径 A 时永远不会执行 → 反射层等于不存在。
    # 而且当时的表现极具迷惑性：删掉直调层后**反而不崩**（因为 nc 压根没被加载）。
    #
    # 每个 return 前都插是安全的：LoaderInit.load() 幂等（dlopen 引用计数），
    # 且只会在实际执行到的那条路径上跑一次。
    rets = [mm for mm in re.finditer(r'^([ \t]*)return-void[ \t]*$', body, re.M)]
    if not rets:
        return content, 'no-return'
    # 从后往前插，避免前面的插入影响后面 match 的偏移
    new_body = body
    for mm in reversed(rets):
        indent = mm.group(1)
        # ⚠️ 必须传 Context（p0）：LoaderInit 要靠它取 nativeLibraryDir
        # 拼绝对路径调用 System.load。传空寄存器列表会编不过（签名不符）。
        # onCreate 的 p0 就是 this（Activity 本身是 Context），零额外寄存器。
        ins = f'{indent}invoke-static {{p0}}, {desc}->load(Landroid/content/Context;)V\n'
        new_body = new_body[:mm.start()] + ins + new_body[mm.start():]
    return (content[:body_start] + new_body + content[body_end:],
            f'appended x{len(rets)}')


def install_class(decompiled_dir):
    """把 ReflectLoad.smali 落到某个 smali 目录。返回落点或 None。"""
    if not os.path.isfile(STUB_SMALI):
        raise SystemExit(f'❌ 缺 {STUB_SMALI}\n'
                         f'   先跑 scripts/guard/javalink/build-guard.sh 生成')
    # 选目标目录：优先已有的 smali_classesN（避免撑爆主 dex）
    targets = []
    for root, dirs, _ in os.walk(decompiled_dir):
        for d in dirs:
            if re.match(r'^smali(_classes\d+)?$', d):
                targets.append(os.path.join(root, d))
    if not targets:
        raise SystemExit('❌ 解包目录里没有 smali/ 或 smali_classesN/')
    # 按序号降序 —— 落到最后一个（通常最空）
    def _num(p):
        m = re.search(r'smali_classes(\d+)$', p)
        return int(m.group(1)) if m else 0
    targets.sort(key=_num, reverse=True)
    dst_dir = os.path.join(targets[0], os.path.dirname(CLASS_FILE))
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, os.path.basename(CLASS_FILE))
    with open(STUB_SMALI, encoding='utf-8') as fp:
        src = fp.read()
    # 占位符替换（当前无占位符，保留机制以便将来随机化类名）
    with open(dst, 'w', encoding='utf-8') as fp:
        fp.write(src)
    return dst


def do_inject(decompiled_dir, package_name=None, dry_run=False):
    """返回 (状态dict, 是否成功插到至少一处)。"""
    classes = find_launcher_classes(decompiled_dir, package_name)
    if not classes:
        return {'error': '未找到 LAUNCHER activity'}, False

    result = {}
    if not dry_run:
        dst = install_class(decompiled_dir)
        result['class_installed'] = os.path.relpath(dst, decompiled_dir)

    any_ok = False
    for cls in classes:
        path = find_smali_by_class(decompiled_dir, cls)
        if not path:
            result[cls] = 'missing'
            continue
        with open(path, encoding='utf-8') as fp:
            content = fp.read()
        content, st = _inject_into_method(content, _ONCREATE_RE, DESC)
        result[cls] = f'onCreate={st}'
        if st.startswith('appended') or st == 'already':
            any_ok = True
        if not dry_run and st.startswith('appended'):
            with open(path, 'w', encoding='utf-8') as fp:
                fp.write(content)
    return result, any_ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decompiled_dir')
    ap.add_argument('--package', default=None, help='包名（可选，给 launcher 解析用）')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()

    result, ok = do_inject(args.decompiled_dir, args.package, args.dry_run)
    for k, v in result.items():
        print(f'  {k}: {v}')
    if 'error' in result:
        print(f'❌ {result["error"]}', file=sys.stderr)
        return 2
    if not ok:
        print('❌ 没有任何注入点成功（<clinit> 与 onCreate 都插不上）', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
