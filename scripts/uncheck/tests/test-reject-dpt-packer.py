#!/usr/bin/env python3
"""test-reject-dpt-packer.py — F-P1-7：dpt --packer 包入口显式拒绝回归

覆盖：
  ① detect_dpt_packer 判据：
     - 真实 dpt 标记（ProxyApplication + ProxyComponentFactory / xixin 资产）必命中
     - 普通包（样本.apk）不误报
     - 普通 App 自有的 com.example.ProxyApplication（无 .shell / 无 dpt ACF）不误报
  ② run.py 端到端（无需签名/zipalign，检测发生在提证书之前）：
     - 改造样本.apk 的 AndroidManifest android:name 为
       com.xixin.box.shell.ProxyApplication → rc=1，报错含 dpt/ProxyApplication，
       不产出输出文件
     - 样本.apk 仅追加 assets/xixin_config → rc=1，报错含 xixin_config
  ③ 正常样本仍能通过检测（detect_dpt_packer 返回空，不误杀正常去校验路径）
  ④ --self-mutation：把 detect_dpt_packer 改成恒返回 [] 后，dpt 夹具不再报
     dpt 错误（证明本测试钉住的是检测守卫本身，不是其他失败碰巧变红）。

用法: python3 scripts/uncheck/tests/test-reject-dpt-packer.py [--self-mutation]
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
RUNPY = os.path.join(ROOT, "scripts", "uncheck", "run.py")
SAMPLE = os.path.join(ROOT, "scripts", "样本.apk")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def load_mod(name, rel):
    path = os.path.join(ROOT, rel)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_fixture(dst, replace_manifest=None, extra_entries=None):
    """复制样本.apk 条目，按需替换 Manifest / 追加条目（不保留签名块）。"""
    extra_entries = extra_entries or {}
    with zipfile.ZipFile(SAMPLE) as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "AndroidManifest.xml" and replace_manifest is not None:
                data = replace_manifest
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)
        for name, data in extra_entries.items():
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, data)


def make_manifest_with_app(axml, work, app_java):
    mf = os.path.join(work, "AndroidManifest.xml")
    with zipfile.ZipFile(SAMPLE) as z:
        open(mf, "wb").write(z.read("AndroidManifest.xml"))
    axml.set_app_name(mf, app_java)
    got = axml.get_app_name(mf)
    if got != app_java:
        raise RuntimeError(f"夹具 Manifest 改写失败: {got!r} != {app_java!r}")
    return open(mf, "rb").read()


def run_cli(fixture, out_apk, timeout=30):
    env = dict(os.environ)
    env.pop("SIGFIX_ZIPALIGN", None)
    return subprocess.run(
        [sys.executable, RUNPY, fixture, out_apk],
        capture_output=True, text=True, env=env, timeout=timeout)


def main():
    if not os.path.isfile(SAMPLE):
        print("⚠️ 缺夹具 scripts/样本.apk", file=sys.stderr)
        return 2
    run = load_mod("uncheck_run_dpt", os.path.join("scripts", "uncheck", "run.py"))
    axml = load_mod("uncheck_axml_dpt", os.path.join("scripts", "uncheck", "axml_edit.py"))

    print("[① detect_dpt_packer 判据（正向/反向）]")
    with zipfile.ZipFile(SAMPLE) as z:
        normal_names = z.namelist()
    chk("普通样本不误报",
        run.detect_dpt_packer(normal_names, "Lcom/xixin/box/xiApplication;",
                              "androidx.core.app.CoreComponentFactory") == [])
    ev = run.detect_dpt_packer(
        normal_names, "Lcom/xixin/box/shell/ProxyApplication;",
        "com.xixin.box.shell.ProxyComponentFactory")
    chk("dpt Manifest 双壳类命中", len(ev) >= 2
        and any("ProxyApplication" in e for e in ev)
        and any("ProxyComponentFactory" in e for e in ev), repr(ev))
    chk("默认壳包名 com.luoyesiqiu.shell.ProxyApplication 命中",
        bool(run.detect_dpt_packer(normal_names,
                                   "Lcom/luoyesiqiu/shell/ProxyApplication;", None)))
    chk("assets/xixin_config 命中",
        bool(run.detect_dpt_packer(normal_names + ["assets/xixin_config"],
                                   "Lcom/xixin/box/xiApplication;", None)))
    chk("assets/xixin_data 命中",
        bool(run.detect_dpt_packer(normal_names + ["assets/xixin_data"],
                                   "Lcom/xixin/box/xiApplication;", None)))
    chk("libxixin.so 命中",
        bool(run.detect_dpt_packer(normal_names + ["assets/xixin/arm64/libxixin.so"],
                                   "Lcom/xixin/box/xiApplication;", None)))
    chk("普通 App 自有 ProxyApplication 但无 dpt ACF / xixin 标记不误报",
        run.detect_dpt_packer(normal_names, "Lcom/example/ProxyApplication;",
                              "androidx.core.app.CoreComponentFactory") == [])

    with tempfile.TemporaryDirectory(prefix="dpt-reject-") as work:
        dpt_mf = make_manifest_with_app(
            axml, work, "com.xixin.box.shell.ProxyApplication")
        fx_manifest = os.path.join(work, "fixture-manifest.apk")
        build_fixture(fx_manifest, replace_manifest=dpt_mf)

        fx_asset = os.path.join(work, "fixture-asset.apk")
        build_fixture(fx_asset,
                      extra_entries={"assets/xixin_config": b"fake-dpt-config"})

        print("[② run.py 端到端拒绝 dpt 夹具]")
        out1 = os.path.join(work, "out1.apk")
        r1 = run_cli(fx_manifest, out1)
        comb1 = r1.stdout + r1.stderr
        chk("Manifest ProxyApplication 夹具 rc=1", r1.returncode == 1,
            f"rc={r1.returncode} {comb1[-300:]}")
        chk("报错明确说明 dpt --packer 不支持", "dpt --packer" in comb1
            and "不支持" in comb1 and "ProxyApplication" in comb1, comb1[-400:])
        chk("拒绝时不产出输出文件", not os.path.exists(out1))

        out2 = os.path.join(work, "out2.apk")
        r2 = run_cli(fx_asset, out2)
        comb2 = r2.stdout + r2.stderr
        chk("assets/xixin_config 夹具 rc=1", r2.returncode == 1,
            f"rc={r2.returncode} {comb2[-300:]}")
        chk("报错列出 xixin_config 证据", "xixin_config" in comb2, comb2[-400:])
        chk("拒绝时不产出输出文件（资产夹具）", not os.path.exists(out2))

    if "--self-mutation" in sys.argv:
        print("[③ 反向验证：去掉检测守卫必须变红]")
        orig = run.detect_dpt_packer
        run.detect_dpt_packer = lambda *a, **k: []   # 变异：检测恒不命中
        with tempfile.TemporaryDirectory(prefix="dpt-reject-mut-") as work:
            dpt_mf = make_manifest_with_app(
                axml, work, "com.xixin.box.shell.ProxyApplication")
            fx = os.path.join(work, "fixture.apk")
            build_fixture(fx, replace_manifest=dpt_mf)
            try:
                run.run(fx, os.path.join(work, "out.apk"))
                mutated_msg = ""
            except Exception as e:
                mutated_msg = str(e)
            red = "dpt --packer" not in mutated_msg
            print(("  ✅ " if red else "  ❌ ") + "变异[检测恒不命中] → "
                  + ("dpt 错误不再出现（测试会红）" if red else "仍报 dpt 错误（假绿）"))
            if not red:
                print(mutated_msg)
                run.detect_dpt_packer = orig
                return 1
        run.detect_dpt_packer = orig

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-reject-dpt-packer.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
