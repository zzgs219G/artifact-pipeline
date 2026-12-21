package dexbytes;

import dexpatcher.DexClassBuilder;
import dexpatcher.FastInjector;
import dexpatcher.MarkNative;
import dexpatcher.PoolInjector;
import kotlin.Triple;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * artifact-pipeline 的**字节层注入桥**（DexPatcher 的 CLI 包装）。
 *
 * <p>替代原来「apktool 解包 → 改 smali 文本 → 回编」的三步（实测 14.6 s）：
 * 这里在 dex 字节层直接做完，配合 {@code apktool d -r -s}（不反汇编）解包
 * 与 {@code apktool b} 回编 → 合计约 4 s。
 *
 * <h3>做什么（对应 protect.sh STEP5 的 smali 步骤）</h3>
 * <ol>
 *   <li><b>标 native</b>：compiled_methods.txt 里每个方法（{@code MarkNative}）</li>
 *   <li><b>插 loadLibrary</b>：给这些方法所在的类 —— 已有 {@code <clinit>} 的
 *       头插 {@code const-string/loadLibrary}；没有的**新建一个 {@code <clinit>}**
 *       （{@code DexClassBuilder.addMethodsToClasses}）</li>
 *   <li><b>第③层</b>：给入口方法（Application/LAUNCHER 的 onCreate）头插
 *       {@code move-object vN, p0} + 每个 {@code return-void} 前插
 *       {@code invoke-static {vN}, LoaderInit->load(Context)V}</li>
 * </ol>
 *
 * <h3>用法</h3>
 * <pre>
 * java -cp dexpatcher.jar:kotlin-stdlib.jar:smali-dexlib2.jar:dexbytes \
 *      dexbytes.ProtectBridge \
 *      --dex classes.dex --out classes.dex \
 *      --so-name nc \
 *      [--compiled compiled_methods.txt] \
 *      [--entry Lcom/foo/App; onCreate ()V]        # 可重复；第③层的注入点
 * </pre>
 *
 * <p>退出码：0 = 成功；2 = 参数/结构错误；3 = 有操作失败（原因打到 stderr）。
 */
public final class ProtectBridge {

    public static void main(String[] args) throws Exception {
        // ⚠️ 2026-12-21：原 `--list-classes` 模式已删 —— 那是「读 dex 类表」的
        //    第二份实现（dexlib2）。现在统一走 `scripts/lib/lib-dex.py` 的
        //    `classes_of()`（纯 Python），调用方 inject-javacheck.py 已改。
        //    留 `--list-classes` 只会让人再写第四份。

        String dex = null, out = null, compiled = null, soName = "nc";
        boolean noLoadlib = false;
        // --find-invoke <clsDesc> <tgtClass> <tgtName>：只读查询模式（详见 findInvoke）
        String[] findInvokeArgs = null;
        // --strip-debug-info：剥掉全部 debug_info（apktool -r -s 下
        // --no-debug-info 不生效，dex 里仍有 887 个 debug_info）。
        boolean stripDebugInfo = false;
        final List<String[]> entries = new ArrayList<String[]>();
        final List<String[]> calls = new ArrayList<String[]>();
        final List<String[]> ensureEntries = new ArrayList<String[]>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--dex": dex = args[++i]; break;
                case "--out": out = args[++i]; break;
                case "--compiled": compiled = args[++i]; break;
                case "--so-name": soName = args[++i]; break;
                case "--no-loadlib": noLoadlib = true; break;
                case "--strip-debug-info": stripDebugInfo = true; break;
                case "--find-invoke": {
                    findInvokeArgs = new String[] { args[++i], args[++i], args[++i] };
                    break;
                }
                case "--entry": {
                    String[] e = new String[3];
                    e[0] = args[++i]; e[1] = args[++i]; e[2] = args[++i];
                    entries.add(e);
                    break;
                }
                case "--ensure-entry": {
                    // --ensure-entry <cls> <method> <sig> <superDesc>
                    // 目标类**没有**这个方法时，新建一个覆写（invoke-super + return-void）。
                    // 与 smali 版 inject-javacheck._create_oncreate_override 同语义。
                    String[] e = new String[4];
                    e[0] = args[++i]; e[1] = args[++i]; e[2] = args[++i]; e[3] = args[++i];
                    ensureEntries.add(e);
                    break;
                }
                case "--inject-call": {
                    // --inject-call <cls> <method> <sig> <smali invoke 行>
                    // 方法**头插**一条 invoke（javacheck 的 NativeGuard->c 调用点）
                    String[] e = new String[5];
                    e[0] = args[++i]; e[1] = args[++i]; e[2] = args[++i];
                    e[3] = args[++i];                      // smali 调用行
                    e[4] = null;
                    calls.add(e);
                    break;
                }
                default: fail("未知参数: " + args[i]);
            }
        }
        // 只读查询模式：不写产物（只给 --dex 就够，--out 可省）
        if (findInvokeArgs != null) {
            if (dex == null) fail("--find-invoke 需要 --dex");
            findInvoke(dex, findInvokeArgs[0], findInvokeArgs[1], findInvokeArgs[2]);
            return;
        }

        if (dex == null || out == null) {
            fail("用法: --dex <classes.dex> --out <classes.dex> "
                + "[--compiled compiled_methods.txt] [--so-name nc] "
                + "[--entry Lcls; method sig]...");
        }

        byte[] buf = Files.readAllBytes(new File(dex).toPath());
        long t0 = System.nanoTime();

        // ── ① 标 native + ② 插 loadLibrary ──
        if (compiled != null) {
            List<Triple<String, String, String>> triples = parseCompiled(compiled);
            System.out.println("[1] compiled_methods: " + triples.size() + " 个");
            if (!triples.isEmpty()) {
                MarkNative.Result mr = MarkNative.INSTANCE.mark(buf, triples);
                if (!(mr instanceof MarkNative.Result.Ok)) {
                    fail("MarkNative 失败: " + ((MarkNative.Result.Failed) mr).getReason());
                }
                MarkNative.Result.Ok ok = (MarkNative.Result.Ok) mr;
                buf = ok.getDex();
                System.out.println("    标 native: " + ok.getMarkedCount() + " 个"
                    + (ok.getSkipped().isEmpty() ? "" : "，跳过 " + ok.getSkipped().size() + " 个"));
            }
            if (!noLoadlib) {
                long t1 = System.nanoTime();
                buf = addLoadLibrary(buf, triples, soName);
                System.out.println("    插 loadLibrary 用时 " + (System.nanoTime() - t1) / 1_000_000 + "ms");
            } else {
                System.out.println("    ⏭️ --no-loadlib：跳过第①层（仅用于验证第③层能否独立兜底）");
            }
        }

        // ── ②b 缺入口方法时新建覆写（--ensure-entry）──
        // ⚠️ 必须在 ③ / ④ **之前**：新建的 onCreate 才能被后面的注入当目标。
        if (!ensureEntries.isEmpty()) {
            buf = ensureEntryMethods(buf, ensureEntries);
        }

        // ── ③ 第③层：每个 return-void 前插 LoaderInit->load ──
        if (!entries.isEmpty()) {
            long t1 = System.nanoTime();
            buf = insertDirectLoad(buf, entries);
            System.out.println("[3] 第③层直调注入共 " + entries.size()
                + " 个入口，用时 " + (System.nanoTime() - t1) / 1_000_000 + "ms");
        }

        // ── ⑤ 剥 debug_info（--strip-debug-info）──
        if (stripDebugInfo) {
            long t1 = System.nanoTime();
            PoolInjector.Result sr = PoolInjector.INSTANCE.addMethodRefs(
                buf,
                Collections.<PoolInjector.MethodRefRequest>emptyList(),
                null, null,
                Collections.<String>emptyList(),
                true);
            if (sr instanceof PoolInjector.Result.Ok) {
                buf = ((PoolInjector.Result.Ok) sr).getDex();
                System.out.println("[5] 剥 debug_info ✅（"
                    + (System.nanoTime() - t1) / 1_000_000 + "ms）");
            } else {
                System.out.println("[5] ⚠️ 剥 debug_info 失败: "
                    + ((PoolInjector.Result.Failed) sr).getReason());
            }
        }

        // ── ④ javacheck 调用点（方法头插一条 invoke）──
        if (!calls.isEmpty()) {
            long t1 = System.nanoTime();
            buf = injectCalls(buf, calls);
            System.out.println("[4] 调用点头插共 " + calls.size()
                + " 个，用时 " + (System.nanoTime() - t1) / 1_000_000 + "ms");
        }

        Files.write(new File(out).toPath(), buf);
        System.out.println("→ " + out + " (" + buf.length + " B)，合计 "
            + (System.nanoTime() - t0) / 1_000_000 + "ms");
    }

    /**
     * 给「含 native 方法的类」插 {@code System.loadLibrary(soName)}。
     *
     * <p>与 {@code mark-native.py} 的语义对齐（它是 smali 版）：
     * <ul>
     *   <li>类里**已有** {@code <clinit>} → 方法头插 {@code const-string v0, so}
     *       + {@code invoke-static {v0}, System.loadLibrary}（{@code FastInjector.tryInjectLoadLibrary}）</li>
     *   <li>**没有** {@code <clinit>} → 新建一个（{@code DexClassBuilder.addMethodsToClasses}）</li>
     * </ul>
     *
     * <p>实测样本 3 个转译类里 2 个没有 {@code <clinit>} —— 这条路径必须支持。
     */
    private static byte[] addLoadLibrary(byte[] dex, List<Triple<String, String, String>> triples,
                                         String soName) throws Exception {
        Set<String> classes = new LinkedHashSet<String>();
        for (Triple<String, String, String> t : triples) classes.add(t.getFirst());
        if (classes.isEmpty()) return dex;

        final short[] clinitInsns = new short[] {
            0x1a, 0,                                  // const-string v0, <string_idx@1>
            (short) 0x1071, 0, 0,                     // invoke-static {v0}, <method_idx@3>
            0x0e,                                     // return-void
        };
        final PoolInjector.MethodRefRequest loadLibrary = new PoolInjector.MethodRefRequest(
            "Ljava/lang/System;", "loadLibrary",
            Collections.singletonList("Ljava/lang/String;"), "V");

        // 先分两类：已有 <clinit> 的（头插）/ 没有的（新建）
        List<String> hasClinit = new ArrayList<String>();
        List<String> noClinit = new ArrayList<String>();
        for (String c : classes) {
            if (dexpatcher.DexPatcher.INSTANCE.codeHeader(dex, c, "<clinit>", "()V") != null) {
                hasClinit.add(c);
            } else {
                noClinit.add(c);
            }
        }
        System.out.println("    loadLibrary: 已有 <clinit> " + hasClinit.size()
            + " 个（头插）/ 没有 " + noClinit.size() + " 个（新建）");

        int failed = 0;
        // ── 没有 <clinit> 的：一次性新建（一次池重排）──
        if (!noClinit.isEmpty()) {
            List<DexClassBuilder.TargetMethod> targets =
                new ArrayList<DexClassBuilder.TargetMethod>(noClinit.size());
            for (String c : noClinit) {
                targets.add(new DexClassBuilder.TargetMethod(
                    c,
                    new DexClassBuilder.Method(
                        "<clinit>", Collections.<String>emptyList(), "V", 0x10008,
                        clinitInsns,
                        Collections.singletonList(3),      // methodIdxWords
                        Collections.singletonList(0),      // methodIdxRefs -> extraRefs[0]
                        Collections.singletonList(1),      // stringIdxWords
                        Collections.singletonList(0))));   // stringIdxRefs -> strings[0]
            }
            DexClassBuilder.Result r = DexClassBuilder.INSTANCE.addMethodsToClasses(
                dex, targets,
                Collections.singletonList(new DexClassBuilder.Ref(
                    "Ljava/lang/System;", "loadLibrary",
                    Collections.singletonList("Ljava/lang/String;"), "V")),
                Collections.singletonList(soName));
            if (!(r instanceof DexClassBuilder.Result.Ok)) {
                fail("新建 <clinit> 失败: "
                    + ((DexClassBuilder.Result.Failed) r).getReason());
            }
            dex = ((DexClassBuilder.Result.Ok) r).getDex();
            System.out.println("    新建 <clinit>: " + noClinit.size() + " 个 ✅");
        }

        // ── 已有 <clinit> 的：头插（每个类一次，逐个调 tryInjectLoadLibrary）──
        int inserted = 0;
        for (String c : hasClinit) {
            FastInjector.Result fr = FastInjector.INSTANCE.tryInjectLoadLibrary(
                dex, c, "<clinit>", "()V", soName, null);
            if (fr instanceof FastInjector.Result.Injected) {
                dex = ((FastInjector.Result.Injected) fr).getDex();
                inserted++;
            } else {
                // 不算致命（可能是 <clinit> 无局部寄存器等）—— 但要报出来
                System.out.println("    ⚠️ " + c + " 的 <clinit> 头插跳过: "
                    + ((FastInjector.Result.NotApplicable) fr).getReason());
                failed++;
            }
        }
        System.out.println("    已有 <clinit> 头插: " + inserted + " 个"
            + (failed > 0 ? "（跳过 " + failed + " 个）" : ""));
        return dex;
    }

    /**
     * 第③层：每个入口方法的每个 {@code return-void} 前插
     * {@code invoke-static {vN}, LoaderInit->load(Context)V}。
     *
     * <p>⚠️ 必须**同时**头插 {@code move-object vN, p0} —— 不给那个新寄存器
     * 赋值的话它是**未初始化**的 → ART verifier 报
     * {@code register vN has type Undefined}（dex 合法、dexlib2 能读）。
     * 与 {@code inject-direct-load.py} 的「先 move-object、再每个 return 前插」同构。
     */
    /**
     * 目标类没有某个方法时，新建一个覆写（`invoke-super` + `return-void`）。
     *
     * <p>为什么需要（2026-12-21）：smali 路径的
     * {@code inject-javacheck._create_oncreate_override} 会给**没有 onCreate**
     * 的入口类补一个覆写；字节层这边没有这一步 → 实测 云镜_3.2.6：
     * MainActivity 没有 onCreate（继承自 {@code Lcom/yj/obf/c20;}）→
     * 那处 javacheck / 第③层注入全被跳过。
     *
     * <p>方法体：{@code invoke-super {p0, p1}, <super>->&lt;method&gt;<sig>} +
     * {@code return-void}；{@code registers_size} = ins_size + 1（多留 1 个
     * 局部寄存器给第③层的 {@code move-object vN, p0} —— smali 版 `.locals 1` 同因）。
     */
    private static byte[] ensureEntryMethods(byte[] dex, List<String[]> ensures) throws Exception {
        for (String[] e : ensures) {
            String cls = e[0], name = e[1], sig = e[2], superDesc = e[3];
            if (dexpatcher.DexPatcher.INSTANCE.codeHeader(dex, cls, name, sig) != null) {
                continue;      // 已有（且有方法体）→ 不动
            }
            List<String> params = parseSigParams(sig);
            String ret = sig.substring(sig.indexOf(')') + 1);
            int insSize = params.size() + 1;   // +1 = this（非 static）
            // 方法体：invoke-super {p0,p1,...}, super->name+sig ; return-void
            StringBuilder regList = new StringBuilder("{p0");
            for (int k = 1; k <= params.size(); k++) regList.append(",p").append(k);
            regList.append("}");
            String smali = "invoke-super " + regList + ", " + superDesc + "->" + name + sig;
            kotlin.Pair<List<dexpatcher.SmaliCallParser.Call>,
                dexpatcher.SmaliCallParser.Errors> parsed =
                dexpatcher.SmaliCallParser.INSTANCE.parseAll(smali);
            List<dexpatcher.SmaliCallParser.Call> cs = parsed.getFirst();
            if (cs.isEmpty()) {
                System.out.println("    ⚠️ 无法解析 " + smali + " → " + parsed.getSecond());
                continue;
            }
            int regs = insSize + 1;            // +1 局部寄存器给第③层
            dexpatcher.InstructionEncoder.Result er =
                dexpatcher.InstructionEncoder.INSTANCE.encode(
                    cs.get(0), dexpatcher.InstructionEncoder.PLACEHOLDER, regs, insSize);
            if (!(er instanceof dexpatcher.InstructionEncoder.Result.Ok)) {
                System.out.println("    ⚠️ 无法编码 " + smali + " → "
                    + ((dexpatcher.InstructionEncoder.Result.Failed) er).getReason());
                continue;
            }
            dexpatcher.InstructionEncoder.Result.Ok ok =
                (dexpatcher.InstructionEncoder.Result.Ok) er;
            short[] insns = new short[ok.getInsns().length + 1];
            System.arraycopy(ok.getInsns(), 0, insns, 0, ok.getInsns().length);
            insns[insns.length - 1] = 0x0e;    // return-void

            dexpatcher.DexClassBuilder.TargetMethod t =
                new dexpatcher.DexClassBuilder.TargetMethod(cls,
                    new dexpatcher.DexClassBuilder.Method(
                        name, params, ret, 0x1, insns,
                        java.util.Collections.singletonList(ok.getMethodIdxWord()),
                        java.util.Collections.singletonList(0),   // -> extraRefs[0]
                        null, null));
            dexpatcher.DexClassBuilder.Result r =
                dexpatcher.DexClassBuilder.INSTANCE.addMethodsToClasses(
                    dex, java.util.Collections.singletonList(t),
                    java.util.Collections.singletonList(
                        new dexpatcher.DexClassBuilder.Ref(superDesc, name, params, ret)),
                    java.util.Collections.<String>emptyList());
            if (!(r instanceof dexpatcher.DexClassBuilder.Result.Ok)) {
                System.out.println("    ⚠️ 新建覆写 " + cls + "." + name + " 失败: "
                    + ((dexpatcher.DexClassBuilder.Result.Failed) r).getReason());
                continue;
            }
            dex = ((dexpatcher.DexClassBuilder.Result.Ok) r).getDex();
            System.out.println("    " + cls + "." + name + sig + " 不存在 → 新建覆写"
                + "（invoke-super → " + superDesc + "）✅");
        }
        return dex;
    }

    /** 解析方法签名的参数类型列表：`(Landroid/os/Bundle;I)V` → [Landroid/os/Bundle;, I] */
    private static List<String> parseSigParams(String sig) {
        List<String> out = new ArrayList<String>();
        String inner = sig.substring(1, sig.indexOf(')'));
        int i = 0;
        while (i < inner.length()) {
            int st = i;
            while (i < inner.length() && inner.charAt(i) == '[') i++;
            if (inner.charAt(i) == 'L') {
                i = inner.indexOf(';', i) + 1;
            } else {
                i++;
            }
            out.add(inner.substring(st, i));
        }
        return out;
    }

    private static byte[] insertDirectLoad(byte[] dex, List<String[]> entries) throws Exception {
        for (String[] e : entries) {
            String cls = e[0], name = e[1], sig = e[2];
            dexpatcher.DexPatcher.CodeHeader h =
                dexpatcher.DexPatcher.INSTANCE.codeHeader(dex, cls, name, sig);
            if (h == null) {
                System.out.println("    ⚠️ " + cls + "." + name + sig + " 无方法体，跳过");
                continue;
            }
            int oldRegs = h.getRegistersSize(), insSize = h.getInsSize();
            // +1 后的新局部寄存器 = oldRegs - insSize；p0 的新编号 = oldRegs - insSize + 1
            int newLocal = oldRegs - insSize;
            int p0After = oldRegs - insSize + 1;
            if (newLocal <= 0) {
                System.out.println("    ⚠️ " + cls + "." + name + " 没有局部寄存器（regs="
                    + oldRegs + " ins=" + insSize + "），跳过");
                continue;
            }
            // 12x: move-object v<newLocal>, v<p0After>   unit0 = op|A<<8|B<<12
            short[] prefix = new short[] {
                (short) (0x07 | (newLocal << 8) | (p0After << 12))
            };
            // 35c: invoke-static {v<newLocal>}, <method_idx@1>
            short[] beforeRet = new short[] {
                (short) (0x71 | (1 << 12)), 0, (short) newLocal
            };
            PoolInjector.MethodRefRequest ref = new PoolInjector.MethodRefRequest(
                "Lcom/android/support/loader/LoaderInit;", "load",
                Collections.singletonList("Landroid/content/Context;"), "V");
            PoolInjector.InsnPatch patch = new PoolInjector.InsnPatch(
                cls, name, sig, prefix,
                Collections.<Integer>emptyList(),
                beforeRet, 1, 0, null, null);
            PoolInjector.Result r = PoolInjector.INSTANCE.addMethodRefs(
                dex, Collections.singletonList(ref), patch, null,
                Collections.<String>emptyList(), false);
            if (r instanceof PoolInjector.Result.Ok) {
                dex = ((PoolInjector.Result.Ok) r).getDex();
                System.out.println("    " + cls + "." + name + ": move-object v" + newLocal
                    + ", v" + p0After + " + 每个 return 前 invoke-static {v" + newLocal + "} ✅");
            } else {
                System.out.println("    ⚠️ " + cls + "." + name + " 第③层注入失败: "
                    + ((PoolInjector.Result.Failed) r).getReason());
            }
        }
        return dex;
    }

    /**
     * 方法**头插**一条 invoke（javacheck 的 {@code NativeGuard->c(Context)V} 调用点）。
     *
     * <p>用 {@code FastInjector.tryInject}（与 smali 版 {@code inject-javacheck.py}
     * 的调用点同一语义：插在 {@code onCreate} 的第一条指令前）。
     */
    private static byte[] injectCalls(byte[] dex, List<String[]> calls) throws Exception {
        for (String[] c : calls) {
            String cls = c[0], name = c[1], sig = c[2], smaliLine = c[3];
            kotlin.Pair<List<dexpatcher.SmaliCallParser.Call>,
                dexpatcher.SmaliCallParser.Errors> parsed =
                dexpatcher.SmaliCallParser.INSTANCE.parseAll(smaliLine);
            List<dexpatcher.SmaliCallParser.Call> parsedCalls = parsed.getFirst();
            if (parsedCalls.isEmpty()) {
                System.out.println("    ⚠️ 解析调用失败: " + smaliLine + " → " + parsed.getSecond());
                continue;
            }
            dexpatcher.DexCallInjector.Spec spec = new dexpatcher.DexCallInjector.Spec(
                cls, name, sig, parsedCalls, false);
            FastInjector.Result fr = FastInjector.INSTANCE.tryInject(dex, spec, null);
            if (fr instanceof FastInjector.Result.Injected) {
                dex = ((FastInjector.Result.Injected) fr).getDex();
                System.out.println("    " + cls + "." + name + " 头插 invoke ✅");
            } else {
                System.out.println("    ⚠️ " + cls + "." + name + " 头插跳过: "
                    + ((FastInjector.Result.NotApplicable) fr).getReason());
            }
        }
        return dex;
    }

    /**
     * 列出 dex 里的全部类描述符（`L...;`，一行一个）。
     *
     * <p>用途：注入类的**自适应命名**（`pick_wrapper_name`）要扫全量类名做
     * 碰撞检查；`-s`（不反汇编）模式下没有 smali 目录 → 只能从 dex 读。
     *
     * <p>⚠️ 这里用**完整版** smali-dexlib2（`Opcodes.forApi` 只有它有；
     * apktool.jar 里那个精简版没有）。
     */
    // ── compiled_methods.txt 解析（与 Dex2C 的 d2cbridge 同规则）──
    // ── 只读查询：某类里有没有「指向某方法的 invoke」─────────────────────
    //
    // 用途：`protect.sh` 的 **NC_DIRECT_LOAD 产物断言**（第③层）。
    //   要判定的事：`Lcom/android/support/loader/LoaderInit;` 的方法体里
    //   必须有一条 **invoke-static** 调 `System->load(String)`。
    //
    // ⚠️ 为什么放这里（2026-12-22 用户：耗时降下来）：
    //   此前那段断言用 **androguard 的 `DalvikVMFormat`** 把 classes.dex
    //   **整个解析**一遍 —— 实测在 7.2MB / 32535 个方法的 dex 上 **2.73s**
    //   （它构造时就把全部 class/method/instruction 建成 Python 对象）。
    //   而 dexlib2 是**惰性**的：`new DexBackedDexFile` + 只扫目标类的
    //   指令 —— 实测 **0.08s**（34 倍）。这条断言每出一包就跑一次，
    //   白花 2.7s（其余 ~1s 是 import androguard）。
    //
    // 与和 androguard 版**判据完全等价**（逐条对齐，不许悄悄改语义）：
    //   · 只看目标类（不扫别的类）
    //   · 找 「invoke-* 且被调用的引用是 <targetClass>-><name>」
    //   · invoke-static / invoke-static/range → direct++
    //   · 其它 invoke 形态（virtual/direct/interface/super）→ reflect_chain++（报红）
    //   · 另查 `reflect/Method;->invoke` 反射链 → reflect_chain++（报红）
    //
    // 输出（stdout，一行一条，方便 shell 侧 grep/计）：
    //   CLASS <描述符>            （找到类）
    //   DIRECT <n>                （直接调用数）
    //   NONSTATIC <method> <op> <ref>   （非 static 形态 —— shell 侧据此报红）
    //   REFLECT <method>          （出现 reflect/Method;->invoke）
    //   NOCLASS                   （该 dex 里没有这个类）
    // 退出码：0 = 扫完（无论有没有命中）；2 = 参数/结构错。
    private static void findInvoke(String dexPath, String clsDesc, String tgtClass,
                                   String tgtName) throws Exception {
        byte[] b = Files.readAllBytes(new File(dexPath).toPath());
        com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile f =
            new com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile(null, b);
        boolean found = false;
        for (com.android.tools.smali.dexlib2.iface.ClassDef c : f.getClasses()) {
            if (!c.getType().equals(clsDesc)) continue;
            found = true;
            System.out.println("CLASS " + clsDesc);
            for (com.android.tools.smali.dexlib2.iface.Method m : c.getMethods()) {
                com.android.tools.smali.dexlib2.iface.MethodImplementation mi =
                    m.getImplementation();
                if (mi == null) continue;
                for (com.android.tools.smali.dexlib2.iface.instruction.Instruction in
                        : mi.getInstructions()) {
                    String op = in.getOpcode().name;   // 如 invoke-static / invoke-virtual/range
                    if (!op.startsWith("invoke-")) continue;
                    com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction ri =
                        (com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) in;
                    String ref = String.valueOf(ri.getReference());
                    // ref 形态：Lcls;->name(args)ret
                    boolean isTgt = ref.startsWith(tgtClass + "->" + tgtName + "(");
                    if (isTgt) {
                        if (op.equals("invoke-static") || op.equals("invoke-static/range")) {
                            System.out.println("DIRECT 1");
                        } else {
                            System.out.println("NONSTATIC " + m.getName() + " " + op + " " + ref);
                        }
                    }
                    if (ref.startsWith("Ljava/lang/reflect/Method;->invoke(")) {
                        System.out.println("REFLECT " + m.getName());
                    }
                }
            }
        }
        if (!found) System.out.println("NOCLASS");
    }

    private static List<Triple<String, String, String>> parseCompiled(String p) throws Exception {
        List<Triple<String, String, String>> out = new ArrayList<Triple<String, String, String>>();
        for (String raw : Files.readAllLines(new File(p).toPath(), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty()) continue;
            int semi = line.indexOf(';');
            if (semi < 0) continue;
            String cls = line.substring(0, semi + 1);
            String rest = line.substring(semi + 1);
            int lp = rest.indexOf('(');
            if (lp < 0) continue;
            out.add(new Triple<String, String, String>(
                cls, rest.substring(0, lp), rest.substring(lp)));
        }
        return out;
    }

    private static void fail(String m) {
        System.err.println(m);
        System.exit(2);
    }
}
