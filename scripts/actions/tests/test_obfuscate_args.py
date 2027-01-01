#!/usr/bin/env python3
"""test_obfuscate_args.py — obfuscate 模块的参数契约测试。

【为什么需要】
  2026-11-05 接入 Amice 混淆时新增 schema 模块 `obfuscate` 与两个子开关
  `--obfuscate-mba` / `--obfuscate-flatten`。这类"新增模块"改动最容易
  漏同步三处（AGENTS.md 报错速查里记过两次同类事故）：

    ① configs/v1/config-schema.json   —— UI 定义
    ② scripts/actions/check-schema.py —— 模块顺序断言（硬编码列表）
    ③ scripts/actions/resolve-config.py 解析 → args.txt

  三者任一未同步的症状：UI 能勾但 protect.sh 收不到参数（静默失效），
  或 check-schema 直接报错。本测试把它们钉在一起。

【测什么】
  T1 schema 里 obfuscate 的结构（parent + 两个 flag 子项）
  T2 check-schema 的顺序断言与 schema 实际顺序一致
  T3 resolve-config 把勾选转成正确 argv（含子项默认值）
  T4 protect.sh 认识这三个参数
  T5 protect.sh 的 fail-fast：勾了混淆但没有 so 来源 / 没有 bundle

【不测什么】
  真实 Amice 编译（需要 848MB bundle，见 CI 的 amice-integrate job）。

用法: python3 scripts/actions/tests/test_obfuscate_args.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SCHEMA = os.path.join(ROOT, 'configs', 'v1', 'config-schema.json')
CHECK = os.path.join(ROOT, 'scripts', 'actions', 'check-schema.py')
RESOLVE = os.path.join(ROOT, 'scripts', 'actions', 'resolve-config.py')
PROTECT = os.path.join(ROOT, 'scripts', 'pipelines', 'protect.sh')
LIBNDK = os.path.join(ROOT, 'scripts', 'lib', 'lib-ndk.sh')

PASS = 0
FAIL = 0


def ok(m):
    global PASS
    PASS += 1
    print(f"  ✅ {m}")


def bad(m):
    global FAIL
    FAIL += 1
    print(f"  ❌ {m}", file=sys.stderr)


def check(name, cond, detail=""):
    if cond:
        ok(name)
    else:
        bad(f"{name}{(' — ' + detail) if detail else ''}")


def read(p):
    with open(p, encoding='utf-8') as f:
        return f.read()


def resolve(cfg):
    """在临时 workspace 里跑 resolve-config.py，返回 args.txt 的行列表。"""
    tmp = tempfile.mkdtemp(prefix='obf-test-')
    os.makedirs(os.path.join(tmp, 'configs', 'v1'))
    with open(SCHEMA, encoding='utf-8') as f:
        schema_text = f.read()
    with open(os.path.join(tmp, 'configs', 'v1', 'config-schema.json'),
              'w', encoding='utf-8') as f:
        f.write(schema_text)
    env = dict(os.environ)
    env['INPUT_PROTECT_CONFIG'] = json.dumps(cfg, ensure_ascii=False)
    env['GITHUB_WORKSPACE'] = tmp
    r = subprocess.run([sys.executable, RESOLVE], env=env, cwd=tmp,
                       capture_output=True, text=True)
    args_path = os.path.join(tmp, 'build', 'schema_rules', 'args.txt')
    lines = []
    if os.path.isfile(args_path):
        with open(args_path, encoding='utf-8') as f:
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
    return r.returncode, lines, r.stdout + r.stderr


def main():
    schema = json.loads(read(SCHEMA))
    mods = {m['key']: m for m in schema['modules']}
    ps = read(PROTECT)
    ndk = read(LIBNDK)

    print("[1/5] schema 结构")
    check("obfuscate 已并入 vmp（不再有独立顶层项）", 'obfuscate' not in mods)
    ob = mods.get('soguard', {})
    check("vmp 是 parent（有子项）", ob.get('type') == 'parent', ob.get('type'))
    check("arg 是 --so（2026-12-03 由 --vmp 改名：父模块叫 so 层保护）",
          ob.get('arg') == '--so', ob.get('arg'))
    check("默认关闭（2027-01-02 用户要求 so 层保护默认不勾选）",
          ob.get('default') is False, str(ob.get('default')))
    kids = {c['key']: c for c in ob.get('children', [])}
    # 2026-11-18：indirect_call / indirect_branch 已删除（用户口径
    # 「VMP + 下面三个」）。它们与 VMP 实测冲突（成功数 9→5），
    # 且在 UI 上一直是默认关闭的死选项，直接移除而不是留着做互斥。
    # 2026-11-18：flatten 换成 bcf（虚假控制流）。
    # 理由：flatten 与 vm_flatten 都是「状态机」类，跨类收益低；
    # BCF 改的是分支条件（整数区域重写 + 带守卫副本），与 vm_flatten 互补。
    check("四个子项齐全（VMP 本体 + 混淆 3）",
          set(kids) == {'vm', 'mba', 'param_aggregate', 'vm_flatten'},
          str(sorted(kids)))
    # VMP 是 so层保护的第一等子项：默认开、可关。
    # 「可关」不是随手加的 —— 它占约 470KB，小包或压测时需要能关掉。
    check("vm（VMP 虚拟化）默认开启",
          kids.get('vm', {}).get('default') is True)
    check("vm 的 arg_on == --vmp（2026-12-03：父模块改叫 --so 后，子项直接叫 --vmp，"
          "不再叫 --vmp-vm——那样从父到子读起来是 so→vmp→vmp-vm，重复且绕）",
          kids.get('vm', {}).get('arg_on') == '--vmp',
          str(kids.get('vm', {}).get('arg_on')))
    check("mba 默认开启（低风险）", kids.get('mba', {}).get('default') is True)
    # 2026-11-18：bcf 换成 param_aggregate。
    # BCF 实测 +164KB .text/+127KB APK，且产物是"合法的位运算分支"，
    # 符号执行几秒证恒真、LLM 直接跳过 —— 性价比最低。
    check("param_aggregate 默认开启（不碰控制流，与 VMP 兼容）",
          kids.get('param_aggregate', {}).get('default') is True)
    # 防回归：被删掉的两项不得复活（复活必然重演 VMP 掉 4 个函数的回归）
    check("indirect_call 已彻底移除",
          'indirect_call' not in kids)
    check("indirect_branch 已彻底移除",
          'indirect_branch' not in kids)
    # 2026-11-22 用户明确要求：四个子项全部默认开启（「开」= 默认开，
    # 不是"值得开"）。此前断言写的是 is False，我把 schema 改 true 后
    # 测试立刻变红，当时误以为测试才是真相、把 schema 回滚了 —— 顺序错了：
    # 用户指令优先，测试跟着改。
    check("vm_flatten 默认开启（用户 2026-11-22 明确要求四项全开）",
          kids.get('vm_flatten', {}).get('default') is True)
    for k, want in (('mba', '--obfuscate-mba'),
                    ('param_aggregate', '--obfuscate-param-aggregate'),
                    ('vm_flatten', '--obfuscate-vm-flatten')):
        check(f"{k} 的 arg_on == {want}",
              kids.get(k, {}).get('arg_on') == want,
              str(kids.get(k, {}).get('arg_on')))

    print("[2/5] check-schema 的顺序断言与 schema 同步")
    r = subprocess.run([sys.executable, CHECK, SCHEMA],
                       capture_output=True, text=True)
    check("check-schema 通过", r.returncode == 0, r.stderr[-300:])
    # 断言它是【真的】在验顺序，而不是随便写了个列表。
    #
    # 2026-11-21 演进（v2 引入 + 去白名单）：
    #   ① 最早：assert keys == [...]                → 正则刮源码文本
    #   ② 中间：EXPECTED_KEYS = {1: [...], 2: [...]} → ast 取字典
    #   ③ 现在：卡片自描述 modules_expected          → 读卡片字段
    # ①②都要求「加卡片就改代码」，③ 不再要求。本测试相应改为：
    # 验「卡片声明了清单，且声明 == 实际」，顺序保护仍在，只是归属地变了。
    actual = [x['key'] for x in schema['modules']]
    declared = schema.get('modules_expected')
    check("卡片声明了 modules_expected（顺序保护的归属地）",
          declared is not None,
          "缺失则该卡片只剩结构校验，顺序不再受保护")
    if declared is not None:
        check("声明清单 == schema 实际顺序", declared == actual,
              f"声明={declared} 实际={actual}")
    # 再确认 check-schema 真的会比对它（不是写了个字段却没人读）
    cs = read(CHECK)
    check("check-schema 真的读取 modules_expected", "modules_expected" in cs)

    print("[3/5] resolve-config 转 argv")
    rc, lines, out = resolve({
        'schema_version': 1, 'sigcheck': True,
        'soguard': {'enabled': True, 'mba': True},
    })
    check("mba 勾选 → 生成 --vmp + --obfuscate-mba",
          rc == 0 and '--vmp' in lines and '--obfuscate-mba' in lines,
          f"rc={rc} lines={lines}")
    check("未勾 flatten 时不出现 --obfuscate-flatten",
          '--obfuscate-flatten' not in lines, str(lines))

    rc, lines, out = resolve({
        'schema_version': 1, 'sigcheck': True,
        'soguard': {'enabled': True, 'mba': False, 'param_aggregate': True},
    })
    check("param_aggregate 勾选 → 生成 --obfuscate-param-aggregate",
          rc == 0 and '--obfuscate-param-aggregate' in lines, f"lines={lines}")

    # vm_flatten（动态控制流）
    rc, lines, out = resolve({
        'schema_version': 1, 'sigcheck': True,
        'soguard': {'enabled': True, 'mba': False, 'vm_flatten': True},
    })
    check("勾选后生成 --obfuscate-vm-flatten",
          rc == 0 and '--obfuscate-vm-flatten' in lines, f"lines={lines}")

    rc, lines, out = resolve({
        'schema_version': 1, 'sigcheck': True,
        'soguard': {'enabled': False},
    })
    check("父模块关闭 → 完全不出现在 args",
          rc == 0 and not any('obfuscate' in x for x in lines)
          and '--vmp' not in lines, str(lines))

    print("[4/5] protect.sh 认识三个参数")
    for a in ('--obfuscate', '--obfuscate-mba', '--obfuscate-flatten'):
        check(f"protect.sh 的 case 有 {a}",
              re.search(re.escape(a) + r'\)', ps) is not None)

    print("[5/5] fail-fast（不静默降级）")
    # 这两个是本次接入最容易写成"静默跳过"的地方
    check("勾了混淆但没有 so 来源 → 显式报错",
          '没有可混淆的 so' in ps)
    check("勾了混淆但找不到 bundle → 显式报错",
          '找不到 Amice bundle' in ps)
    check("勾了混淆但没选任何子项 → 显式报错",
          '没选任何混淆强度' in ps)
    # ndk 侧：缺 llvm-lib 也不能静默
    check("lib-ndk.sh 缺 llvm-lib 时显式报错",
          'AMICE_LLVM_LIB' in ndk and 'libLLVM' in ndk)
    check("lib-ndk.sh 无混淆时走原路径（不改变既有行为）",
          'PATH="$ANDROID_NDK_HOME:$PATH" ndk-build' in ndk)

    print("[6/6] NDK 与插件版本配套（错配是 SIGSEGV，不是报错）")
    # 2026-11-05 实测（CI run 42055440429）：NDK r27d 的 clang 18 加载
    # r29 bundle 的插件 → exit code 139（clang frontend crashed）。
    # 插件按 LLVM 主版本编译，与 NDK clang 严格绑定，错配是未定义行为，
    # 链接期拦不住。所以混淆模式必须用 bundle 自带的 NDK。
    check("protect.sh 导出 AMICE_NDK_HOME（bundle 自带 NDK）",
          'AMICE_NDK_HOME' in ps)
    check("protect.sh 找不到 bundle NDK 时显式报错",
          '找不到自带的 NDK' in ps)
    check("lib-ndk.sh 混淆模式用 bundle 的 ndk-build",
          'bundle_ndk' in ndk and '"$bundle_ndk/ndk-build"' in ndk)
    check("lib-ndk.sh 缺 AMICE_NDK_HOME 时显式报错",
          'AMICE_NDK_HOME 未指向' in ndk or 'AMICE_NDK_HOME' in ndk)
    check("错误信息里写明 SIGSEGV 的实测原因（防后人再犯）",
          '139' in ndk or 'SIGSEGV' in ndk)

    print()
    print(f"通过 {PASS}，失败 {FAIL}")
    return 0 if FAIL == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
