#!/usr/bin/env python3
"""test_guard_presets.py — 预设档位（--so-max / --guard-max）与 --obf 的语义契约。

【为什么需要】
  2026-12-02 用户原话：「我以为 so 参数是子项全开，然后自定义选择签名校验
  还是其他模块啥的」。而当时的实现正好相反：

    --so-max  → on = dict(..., vmp=False)   # soguard 整个关死，4 子项全 false
            且 elif 链整体覆盖 on 字典 → --so-max --envcheck 里的 --envcheck 被静默吞掉

  三重矛盾同时成立：
    ① 名字「so」（schema 里 soguard 的 label 就是「so层保护」）→ 暗示 so 层全开
    ② schema 里 soguard 4 子项 default 全 true → 默认就该开
    ③ 实际 soguard.enabled=false，4 子项全 false

  更隐蔽的是 trigger_build.py 发出的 soguard 字段自相矛盾：
    {"enabled": false, "vm": true, ...}   ← enabled 取 on["vmp"]，vm 取 not no_vm
  两者不是同一个条件，于是「关掉的模块里显示 VMP 开着」。

  这三条任何一条复发，都是「名字/清单骗人」，而本项目已因「清单撒谎」
  踩过多次（见 docs/变更历史）。本测试把它们钉死。

【测什么】
  T1 --so-max 就是 so 层全开（VMP + 三层混淆）
  T2 --so-max 的显式增补：--so-max --envcheck 必须 envcheck=true（不被 elif 吞）
  T3 --obf 只开混淆不开 VMP（用户 2026-12-03 定调）
  T4 --obf 仍打开 soguard 模块本身（否则子项被 resolve-config 跳过，静默白开）
  T5 enabled 与子项同源：enabled=false 时不得出现任何子项 true
  T6 --guard-max 已删除（用户 2026-12-03 指令）
  T7 _print_guard_sheet 的【可达性】（从 test_guard_max.py 迁移）

【不测什么】
  真实构建产物（需 AMICE_BUNDLE + NDK + 网关）。本测试只验 build_config 的
  纯函数行为 —— 它决定发给网关的 protect_config，是链路上游。

用法: python3 scripts/actions/tests/test_guard_presets.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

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
        bad(f"{name}{('  ← ' + detail) if detail else ''}")


def build(argv):
    """用给定 argv 跑 build_config，返回解析后的 dict。"""
    import argparse
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "tb", os.path.join(ROOT, "scripts", "trigger_build.py"))
    tb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tb)

    # 复刻 main() 里的 parser 构建，只取 build_config 需要的属性。
    # 不调 main() 是为了避开网关/文件 IO（纯粹测配置拼装）。
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigcheck", action="store_true")
    ap.add_argument("--dex2c", action="store_true")
    ap.add_argument("--stringenc", action="store_true")
    ap.add_argument("--antidiff", action="store_true")
    ap.add_argument("--envcheck", action="store_true")
    ap.add_argument("--packer", action="store_true")
    ap.add_argument("--vmp", action="store_true")
    ap.add_argument("--no-vm", action="store_true")
    ap.add_argument("--obf", action="store_true")
    ap.add_argument("--obf-mba", action="store_true")
    ap.add_argument("--obf-flatten", action="store_true")
    ap.add_argument("--obf-bcf", action="store_true")
    ap.add_argument("--obf-param-aggregate", action="store_true")
    ap.add_argument("--obf-indirect-call", action="store_true")
    ap.add_argument("--obf-indirect-branch", action="store_true")
    ap.add_argument("--obf-vm-flatten", action="store_true")
    ap.add_argument("--all", action="store_true")
    
    ap.add_argument("--so-max", dest="so_max", action="store_true")
    ap.add_argument("--fast", action="store_true")
    ap.add_argument("--stringenc-chacha20", action="store_true")
    ap.add_argument("--stringenc-native", action="store_true")
    ap.add_argument("--dex2c-stub", action="store_true")
    ap.add_argument("--dex2c-rules", default="")
    ap.add_argument("--dex2c-rules-file", default="")
    ap.add_argument("--stringenc-rules", default="**")
    ap.add_argument("--stringenc-rules-file", default="")
    ap.add_argument("--packer-smaller", action="store_true")
    ap.add_argument("--exclude-abi", default="")
    args = ap.parse_args(argv)
    # build_config 会读这些可能不存在的属性，补齐默认
    for k in ("dex2c_stub", "stringenc_chacha20", "stringenc_native"):
        if not hasattr(args, k):
            setattr(args, k, False)
    return json.loads(tb.build_config(args))


def sg(cfg):
    return cfg.get("soguard") or {}


def main():
    print("[1/7] --so-max 就是 so 层全开（VMP + 三层混淆）")
    c = build(["--so-max"])
    check("--so-max → soguard.enabled == True", sg(c).get("enabled") is True,
          f"实际 {sg(c).get('enabled')}")
    check("--so-max → soguard.vm == True", sg(c).get("vm") is True)
    check("--so-max → 三层混淆全开（mba/参数聚合/动态控制流）",
          sg(c).get("mba") is True
          and sg(c).get("param_aggregate") is True
          and sg(c).get("vm_flatten") is True,
          "用户原话：「我不是说 so 就是 vmp + 混淆全开吗」")
    check("--so-max → 基础三件套齐全",
          c.get("sigcheck") is True
          and (c.get("dex2c") or {}).get("enabled") is True
          and (c.get("stringenc") or {}).get("enabled") is True)

    print("[2/7] --so-max 的显式增补不被 elif 吞掉")
    c = build(["--so-max", "--envcheck"])
    check("--so-max --envcheck → envcheck == True", c.get("envcheck") is True,
          "这是 2026-12-02 前的真实 bug：elif 整体覆盖 on，--envcheck 静默丢失")
    c = build(["--so-max", "--antidiff"])
    check("--so-max --antidiff → antidiff == True", c.get("antidiff") is True)
    c = build(["--so-max", "--packer"])
    check("--so-max --packer → packer.enabled == True",
          (c.get("packer") or {}).get("enabled") is True)

    print("[3/7] --obf 只开混淆，不开 VMP（用户 2026-12-03 定调）")
    c = build(["--obf"])
    check("--obf → vm == False（不开 VMP 虚拟化）", sg(c).get("vm") is False,
          "用户原话：「--obf 代表只开混淆不开 vmp」")
    check("--obf → mba == True", sg(c).get("mba") is True)
    check("--obf → param_aggregate == True",
          sg(c).get("param_aggregate") is True)
    check("--obf → vm_flatten == True", sg(c).get("vm_flatten") is True)

    print("[4/7] --obf 仍打开 soguard 模块本身（否则子项静默白开）")
    c = build(["--obf"])
    check("--obf → soguard.enabled == True（否则 resolve-config 跳过全部子项）",
          sg(c).get("enabled") is True,
          "子项挂在 soguard 下，enabled=false 时 --obfuscate-mba 永远不追加。"
          "enabled=true + vm=false 才是「只混淆」")
    check("--obf 与 --so-max 的区别仅在 vm 子项",
          {k: v for k, v in sg(build(["--obf"])).items() if k != "vm"}
          == {k: v for k, v in sg(build(["--so-max"])).items() if k != "vm"},
          "两者混淆配置必须一致，唯一差异是 VMP")
    # --obf 单独使用时不能落进「快速档」（那只跑 sigcheck，混淆全丢）。
    # 保证这一点靠 build_config 里 any_switch 把 args.vmp 算进去 ——
    # args.vmp 在这里不是"开 VMP"，而是"别走快速档缺省分支"。
    c = build(["--obf"])
    check("--obf 单独 → 不落进快速档（dex2c/stringenc 保持关闭是有意的）",
          sg(c).get("mba") is True,
          "若 any_switch 漏掉 obf，--obf 会静默变成「只跑 sigcheck」")
    # 精确判据：--obf 单独时不能顺带开 sigcheck —— 那是「快速档」的特征。
    # 保证这一点靠 build_config 的 any_switch 把 args.vmp 算进去
    # （args.vmp 在这里不是"开 VMP"，是"别走快速档缺省分支"）。
    check("--obf 单独 → sigcheck 保持 False（不顺带跑签名校验）",
          c.get("sigcheck") is False,
          f"实际 sigcheck={c.get('sigcheck')}；--obf 单独应只做混淆")
    check("--obf 单独 → dex2c/stringenc 保持 False（不碰 dex）",
          (c.get("dex2c") or {}).get("enabled") is False
          and (c.get("stringenc") or {}).get("enabled") is False)
    c = build(["--obf", "--sigcheck"])
    check("--obf --sigcheck → 两者共存（常见组合）",
          c.get("sigcheck") is True and sg(c).get("mba") is True)

    print("[5/7] --obf --no-vm 与 --obf 等价（幂等）")
    c = build(["--obf", "--no-vm"])
    check("--obf --no-vm → vm == False", sg(c).get("vm") is False)
    check("--obf --no-vm → 与 --obf 完全一致",
          sg(c) == sg(build(["--obf"])))

    print("[6/7] enabled 与子项必须同源（不得出现 enabled=false + 子项 true）")
    for argv in (["--fast"], ["--all"], ["--so-max"],
                 ["--vmp"], ["--obf"], ["--sigcheck"]):
        c = build(argv)
        s = sg(c)
        on = s.get("enabled")
        sub_true = any(s.get(k) for k in
                       ("vm", "mba", "param_aggregate", "vm_flatten"))
        check(f"{' '.join(argv)}: enabled={on} 时不出现「关了却有子项开着」",
              not (on is False and sub_true),
              f"实际 soguard={s}")

    print("[7/7] --guard-max 已删除（用户 2026-12-03 指令）+ 清单可达性")
    src = open(os.path.join(ROOT, "scripts", "trigger_build.py"),
               encoding="utf-8").read()
    check("--guard-max 已从 CLI 删除",
          "guard_max" not in src and '"--guard-max"' not in src,
          "用户指令：「--guard-max 删掉」")
    # 从原 test_guard_max.py 迁移：_print_guard_sheet 必须被 main() 真正调用。
    # 2026-11-25 实测过灾难性 bug：它曾插进 main() 中间，导致后面 162 行
    # （上传 APK / 触发构建 / 等结果 / 下载）成了无主代码 —— 脚本退出码 0、
    # 清单打得漂漂亮亮、网关侧零任务，即「假装成功」。
    import ast as _ast
    tree = _ast.parse(src)
    main_fn = next((n for n in tree.body
                    if isinstance(n, _ast.FunctionDef) and n.name == "main"), None)
    check("main() 函数存在", main_fn is not None)
    names = set()
    for node in _ast.walk(main_fn) if main_fn else []:
        if isinstance(node, _ast.Call):
            f = node.func
            if isinstance(f, _ast.Name):
                names.add(f.id)
            elif isinstance(f, _ast.Attribute):
                names.add(f.attr)
    check("main() 实际调用了 _print_guard_sheet（不是只有定义）",
          "_print_guard_sheet" in names)
    check("main() 实际调用了构建落点 _do_build（防「打清单却从不构建」）",
          "_do_build" in names)

    print(f"\n=== 结果: {PASS} 通过, {FAIL} 失败 ===")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
