#!/usr/bin/env python3
"""javahook 产物静态自检 + MethodHooker 行为自检（无真机/无 Android 依赖）。"""
import json, os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(HERE))
PAYLOAD = os.path.join(HERE, "payload")
ok = 0; bad = 0
def chk(name, cond):
    global ok, bad
    if cond:
        ok += 1; print(f"  ✅ {name}")
    else:
        bad += 1; print(f"  ❌ {name}")

# ── 1. 产物静态检查 ──────────────────────────────────────────────
dex = os.path.join(PAYLOAD, "javahook.dex")
chk("javahook.dex 存在且是合法 dex", os.path.isfile(dex) and open(dex, "rb").read(4) == b"dex\n")
raw = open(dex, "rb").read() if os.path.isfile(dex) else b""
chk("dex 含 HookEngine / MethodHooker / callback_method",
    b"HookEngine" in raw and b"MethodHooker" in raw and b"callback_method" in raw)
for tok in (b"hookCallOriginal", b"unhookAll", b"isHooked", b"deoptimize",
            b"callOriginal", b"setBackup", b"nativeUnHook", b"nativeIsHooked",
            b"nativeDeoptimize", b"nativeUnhookNative"):
    chk(f"dex 含 API 字符串 {tok.decode()}", tok in raw)
for abi in ("arm64-v8a", "armeabi-v7a"):
    jh = os.path.join(PAYLOAD, "lib", abi, "libjavahook.so")
    ls = os.path.join(PAYLOAD, "lib", abi, "liblsplant.so")
    chk(f"{abi} libjavahook.so/liblsplant.so 存在", os.path.isfile(jh) and os.path.isfile(ls))
    if not os.path.isfile(jh) or not os.path.isfile(ls):
        continue
    nm = subprocess.run(["nm", "-D", jh], capture_output=True, text=True).stdout
    for sym in ("nativeHook", "nativeHookNative", "nativeIsReady", "nativeUnHook",
                "nativeIsHooked", "nativeDeoptimize", "nativeUnhookNative"):
        chk(f"{abi} 导出 {sym}", f"Java_com_nc_javahook_HookEngine_{sym}" in nm)
    rd = subprocess.run(["readelf", "-d", jh], capture_output=True, text=True).stdout
    chk(f"{abi} 动态链接 liblsplant.so", "liblsplant.so" in rd)
    chk(f"{abi} 不依赖 libc++_shared.so", "libc++_shared.so" not in rd)
    nm_ls = subprocess.run(["nm", "-D", ls], capture_output=True, text=True).stdout
    chk(f"{abi} liblsplant.so 导出 Hook/Init/UnHook/Deoptimize",
        all(any(re.search(r"_ZN7lsplant2v2\d+" + fn, line) for line in nm_ls.splitlines())
            for fn in ("HookE", "InitE", "UnHookE", "DeoptimizeE")))
    # libjavahook.so 的未定义 libc++ 符号必须能从 liblsplant.so 找到（否则运行时 dlopen 报 undefined symbol）
    u = set(subprocess.run(["nm", "-D", "--undefined-only", jh], capture_output=True, text=True).stdout.split())
    bad_cxx = [x for x in u if x.startswith(("_ZNSt", "__ndk1", "_Zn", "_Zd"))]
    chk(f"{abi} JNI bridge 无未定义 C++/libc++ 符号", not bad_cxx)
    defs = [l.split()[-1] for l in subprocess.run(["nm", "-D", "--defined-only", jh], capture_output=True, text=True).stdout.splitlines() if l.strip()]
    chk(f"{abi} JNI bridge 只导出 JNI 入口",
        defs and all(x.startswith("Java_com_nc_javahook_HookEngine_") for x in defs))
    chk(f"{abi} liblsplant.so 体积受控 (<500KB)", os.path.getsize(ls) < 500 * 1024)
    chk(f"{abi} libjavahook.so 体积受控 (<150KB)", os.path.getsize(jh) < 150 * 1024)
    ls_defs = [l for l in nm_ls.splitlines() if " T " in l]
    chk(f"{abi} liblsplant.so 导出符号收敛 (<=64)", len(ls_defs) <= 64)

example = os.path.join(PAYLOAD, "hooks.example.json")
try:
    d = json.load(open(example, encoding="utf-8"))
    hooks = d.get("hooks")
    chk("hooks.example.json 合法且含 rules", isinstance(hooks, list) and len(hooks) >= 3
        and all("class" in h and "method" in h for h in hooks))
    chk("hooks.example.json 含 callOriginal 示例",
        any(h.get("callOriginal") is True and "return" in h for h in hooks))
except Exception as e:
    chk(f"hooks.example.json 解析失败: {e}", False)

for f in ("payload/LICENSES/LSPlant-LGPL-3.0.txt", "payload/LICENSES/GPL-3.0.txt",
          "licenses/LSPlant-LGPL-3.0.txt", "licenses/GPL-3.0.txt"):
    chk(f"许可证文件存在: {f}", os.path.isfile(os.path.join(HERE, f)))

# ── 2. MethodHooker 行为自检（编译生产源码 MethodHooker.java，不是复制品） ──
JAVAC = shutil.which("javac")
JAVA = shutil.which("java")
if not JAVAC or not JAVA:
    chk("javac/java 可用（MethodHooker 行为自检需要）", False)
else:
    harness = r'''
import com.nc.javahook.MethodHooker;
import java.lang.reflect.Method;

public class MethodHookerHarness {
    static int calls = 0;
    public static int orig(int x, String s) { calls++; return x + s.length(); }
    public static int boom(Object a) { throw new IllegalStateException("boom"); }
    public static String withThis(Object self, String s) { calls++; return self + ":" + s; }

    static MethodHooker make(Class<?> rt, boolean callOrig, boolean hasRet, Object val) {
        MethodHooker h = new MethodHooker("t", rt);
        h.addAction(callOrig, hasRet, val);
        return h;
    }

    static void expect(String name, boolean cond) {
        if (!cond) throw new AssertionError(name);
        System.out.println("PASS " + name);
    }

    public static void main(String[] args) throws Throwable {
        Method origM = MethodHookerHarness.class.getDeclaredMethod("orig", int.class, String.class);
        Object[] a = new Object[]{1, "abc"};

        // 1) 拦截：不执行原方法，返回固定值
        calls = 0;
        MethodHooker h1 = make(int.class, false, true, 42);
        h1.setBackup(origM);
        expect("blocking-fixed", ((Integer) h1.callback_method(a)).intValue() == 42 && calls == 0);

        // 2) callOriginal 无覆盖：原样返回原结果，只调一次
        calls = 0;
        MethodHooker h2 = make(int.class, true, false, null);
        h2.setBackup(origM);
        expect("callOriginal-passthrough", ((Integer) h2.callback_method(a)).intValue() == 4 && calls == 1);

        // 3) callOriginal + 覆盖：原方法仍执行，结果被替换
        calls = 0;
        MethodHooker h3 = make(int.class, true, true, 99);
        h3.setBackup(origM);
        expect("callOriginal-override", ((Integer) h3.callback_method(a)).intValue() == 99 && calls == 1);

        // 4) 多条 callOriginal 规则：原方法只调一次，最后一条覆盖值生效
        calls = 0;
        MethodHooker h4 = make(int.class, true, true, 7);
        h4.addAction(true, true, 8);
        h4.setBackup(origM);
        expect("chain-last-override", ((Integer) h4.callback_method(a)).intValue() == 8 && calls == 1);

        // 5) 追加拦截规则：拦截生效，原方法不执行
        calls = 0;
        MethodHooker h5 = make(int.class, true, true, 7);
        h5.addAction(false, true, 55);
        h5.setBackup(origM);
        expect("chain-blocking-wins", ((Integer) h5.callback_method(a)).intValue() == 55 && calls == 0);

        // 6) 原方法抛异常：拆掉反射包装，原样抛出
        Method boomM = MethodHookerHarness.class.getDeclaredMethod("boom", Object.class);
        MethodHooker h6 = make(int.class, true, false, null);
        h6.setBackup(boomM);
        boolean caught = false;
        try { h6.callback_method(new Object[]{a}); }
        catch (IllegalStateException e) { caught = "boom".equals(e.getMessage()); }
        expect("original-exception-unwrapped", caught);

        // 7) 非静态原方法：args[0] 是 this，backup 为含 this 占位的静态方法
        Method withThisM = MethodHookerHarness.class.getDeclaredMethod("withThis", Object.class, String.class);
        calls = 0;
        MethodHooker h7 = make(String.class, true, false, null);
        h7.setBackup(withThisM);
        Object r = h7.callback_method(new Object[]{"THIS", "ab"});
        expect("nonstatic-this-placeholder", ("THIS:ab".equals(r)) && calls == 1);

        // 8) 无 backup 的 callOriginal 不崩溃，返回 null
        MethodHooker h8 = make(String.class, true, false, null);
        expect("callOriginal-null-backup", h8.callback_method(new Object[0]) == null);
    }
}
'''
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "MethodHookerHarness.java")
        with open(src, "w", encoding="utf-8") as f:
            f.write(harness)
        cp = subprocess.run([JAVAC, "-encoding", "UTF-8", "-d", td,
                             os.path.join(HERE, "src/com/nc/javahook/MethodHooker.java"), src],
                            capture_output=True, text=True)
        chk("MethodHooker 行为自检编译通过", cp.returncode == 0)
        if cp.returncode != 0:
            print(cp.stdout, cp.stderr)
        else:
            run = subprocess.run([JAVA, "-cp", td, "MethodHookerHarness"],
                                 capture_output=True, text=True)
            passes = [l for l in run.stdout.splitlines() if l.startswith("PASS ")]
            chk(f"MethodHooker 行为断言 {len(passes)}/8 全过（rc={run.returncode}）",
                run.returncode == 0 and len(passes) == 8)
            if run.returncode != 0:
                print(run.stdout, run.stderr)

print(f"\n结果: {ok} 通过, {bad} 失败")
sys.exit(0 if bad == 0 else 1)
