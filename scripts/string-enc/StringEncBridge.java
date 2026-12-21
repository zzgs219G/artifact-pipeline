package dexbytes;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.ValueType;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction21c;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction31c;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * artifact-pipeline 的**字符串加密字节层桥**（dexlib2 路线）。
 *
 * <h3>为什么需要它</h3>
 *
 * {@code scripts/string-enc/encrypt-strings.py} 现在走的是
 * 「apktool 反汇编 → 改 smali 文本 → apktool 回编」。实测一次出包在这上面
 * 花 <b>13.5 s</b>（反汇编 4.02 s + smali→dex 汇编 9.5 s）。
 * 本类做同一件事，但<b>直接改 dex 字节</b>。
 *
 * <h3>两段式（枚举 → 应用）</h3>
 *
 * 密钥流的 offset 是**顺序分配**的（Python 侧持有 seed 与水位线），
 * 而「哪条 const-string 要加密」要先扫一遍 dex 才知道 ——
 * 所以分两次调用：
 *
 * <pre>
 * ① 枚举：--dex a.dex --mode enum --out sites.tsv
 *     每行： 类描述符 <TAB> 方法名 <TAB> 原型 <TAB> 指令下标 <TAB> 明文(Base64)
 *     （只输出**命中规则**的类的 const-string；规则判定在 Python 侧）
 *
 * ② 应用：--dex a.dex --out b.dex --mode apply --plan plan.tsv --stub-desc Lxxx; --stub-method d
 *     plan.tsv 每行：类 <TAB> 方法名 <TAB> 原型 <TAB> 指令下标 <TAB> 新字面量
 *     对每个点：
 *       const-string vN, "<原明文>"  →  const-string vN, "<密文>"
 *                                    invoke-static/range {vN .. vN}, <stub>-><method>(String)String
 *                                    move-result-object vN
 * </pre>
 *
 * <h3>⚠️ 为什么走 dexlib2 的 MutableMethodImplementation（而不是手写位流）</h3>
 *
 * 在方法体**中间**插指令会让后面所有指令的地址平移 —— 而 `if-*` / `goto`
 * 的<b>相对偏移</b>与 `packed-switch` 的 payload 引用都依赖那个地址。
 * dexlib2 的 builder 指令列表里存的是 {@code Label} 对象而不是裸 offset，
 * 写回时会自己重算。
 *
 * 实测（artifact-pipeline 的 {@code scripts/样本.apk} → {@code classes.dex}，
 * {@code Lcom/xixin/box/xiApplication;.onCreate}：24 条 if-x / goto，
 * 21 个 const-string 各插 2 条指令）：插入后 24/24 条分支**跳到的指令
 * （按 opcode+操作数指纹比）与插入前完全一致**，且目标都落在指令边界上。
 * 指令区 502 字 → 578 字。
 *
 * ⚠️ 所以本类**不**做手写的分支偏移重算 —— 那是 `PoolInjector`（自研
 * DexBuffer 路径）才需要的。别在这里再写一份。
 *
 * <h3>⚠️ 为什么必须保留每个方法的 debug_info</h3>
 *
 * round-trip（DexPool 重写）会让 debug_info **段**从 66 KB 涨到 1.17 MB
 * （887 项 → 3903 项）：原 dex 里同一份 debug_info 被多个方法**共享**
 * （`debug_info_off` 指向同一个偏移），DexPool 重写后每个方法各写一份。
 * 实测整个 dex 7.26 MB → 9.78 MB（+35%）。
 * → 调用方在本类之后跑 `apktool d -r`（原样 od）时要注意体积；
 *   或者干脆**剥掉 debug_info**（`--strip-debug-info`，7.26 MB → 7.83 MB）。
 *   artifact-pipeline 的 smali 路径本来就 `--no-debug-info`，等价于剥。
 */
public final class StringEncBridge {

    /** 每个 const-string 后面插的指令数（invoke-static/range + move-result-object）。 */
    private static final int INSNS_PER_SITE = 2;

    public static void main(String[] args) throws Exception {
        String dex = null, out = null, mode = null, planPath = null, sitesPath = null;
        String stubDesc = null, stubMethod = null;
        boolean stripDebug = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--dex": dex = args[++i]; break;
                case "--out": out = args[++i]; break;
                case "--mode": mode = args[++i]; break;
                case "--plan": planPath = args[++i]; break;
                case "--sites": sitesPath = args[++i]; break;
                case "--stub-desc": stubDesc = args[++i]; break;
                case "--stub-method": stubMethod = args[++i]; break;
                case "--strip-debug-info": stripDebug = true; break;
                default: fail("未知参数: " + args[i]);
            }
        }
        if (dex == null || mode == null) {
            fail("用法: --dex <classes.dex> --mode enum|apply ...（详见类注释）");
        }
        if ("enum".equals(mode)) {
            if (sitesPath == null) fail("--mode enum 需要 --sites <输出路径>");
            enumSites(dex, sitesPath, stubDesc == null ? "" : stubDesc + "->");
            return;
        }
        if (!"apply".equals(mode)) fail("--mode 只支持 enum / apply，收到 " + mode);
        if (out == null || planPath == null || stubDesc == null || stubMethod == null) {
            fail("--mode apply 需要 --out --plan --stub-desc --stub-method");
        }
        applyPlan(dex, out, planPath, stubDesc, stubMethod, stripDebug);
    }

    /**
     * 枚举：把 dex 里**所有** {@code const-string} / {@code const-string/jumbo}
     * 输出成 TSV（规则匹配留给 Python 侧 —— 用户规则语法是那边的单一真相）。
     *
     * 每行：类描述符 \t 方法名 \t 原型 \t 指令下标 \t 明文(Base64)
     * 为什么用 Base64：明文里可能有制表符/换行/任意字节（MUTF-8）。
     * 为什么带**指令下标**：apply 时用它精确定位（同一方法里可能有多个
     * 字面量相同的 const-string，按下标才不会改错）。
     */
    private static void enumSites(String dexPath, String sitesPath, String stubDescPrefix) throws Exception {
        DexBackedDexFile f = new DexBackedDexFile(Opcodes.getDefault(),
            Files.readAllBytes(new File(dexPath).toPath()));
        StringBuilder sb = new StringBuilder(1 << 20);
        int n = 0;
        for (ClassDef c : f.getClasses()) {
            for (Method m : c.getMethods()) {
                MethodImplementation mi = m.getImplementation();
                if (mi == null) continue;
                java.util.List<Instruction> insns = new java.util.ArrayList<Instruction>();
                for (Instruction ins : mi.getInstructions()) insns.add(ins);
                int idx = 0;
                for (Instruction ins : insns) {
                    com.android.tools.smali.dexlib2.Opcode oc = ins.getOpcode();
                    if (oc == com.android.tools.smali.dexlib2.Opcode.CONST_STRING
                        || oc == com.android.tools.smali.dexlib2.Opcode.CONST_STRING_JUMBO) {
                        String lit = ((StringReference)
                            ((ReferenceInstruction) ins).getReference()).getString();
                        // ⚠️ 幂等判据（字节层没有 smali 的 CLASS_MARK 注释）：
                        //    「下一条是 invoke-static(*), <stub>->d」→ 这个点已加密过。
                        //    与 smali 路径的「逐行前瞻」判据同义（见
                        //    encrypt-strings.py 的 `if li < n_lines and STUB_DESC...`）。
                        boolean already = false;
                        if (idx + 1 < insns.size()) {
                            Instruction nx = insns.get(idx + 1);
                            if (nx.getOpcode().name.startsWith("invoke-static")
                                && nx instanceof ReferenceInstruction) {
                                String r = String.valueOf(
                                    ((ReferenceInstruction) nx).getReference());
                                if (r.startsWith(stubDescPrefix)) already = true;
                            }
                        }
                        sb.append(c.getType()).append('\t')
                          .append(m.getName()).append('\t')
                          .append(protoOf(m)).append('\t')
                          .append(idx).append('\t')
                          .append(b64(lit)).append('\t')
                          .append(already ? "1" : "0").append('\n');
                        n++;
                    }
                    idx++;
                }
            }
        }
        Files.write(new File(sitesPath).toPath(),
            sb.toString().getBytes(StandardCharsets.UTF_8));
        System.out.println("枚举 const-string 插入点: " + n + " 个 → " + sitesPath);
    }

    /**
     * 应用：按 plan.tsv 逐点改写。
     *
     * ⚠️ 同一个方法里的多个点必须**从后往前**插 —— 否则先插的点会把
     *    后面点的「指令下标」顶偏。（plan 里下标是**枚举时的原始下标**。）
     */
    private static void applyPlan(String dexPath, String outPath, String planPath,
                                  String stubDesc, String stubMethod,
                                  boolean stripDebug) throws Exception {
        DexBackedDexFile f = new DexBackedDexFile(Opcodes.getDefault(),
            Files.readAllBytes(new File(dexPath).toPath()));
        Opcodes ops = f.getOpcodes();

        // key = 类 \t 方法名 \t 原型 ；value = {指令下标 -> 新字面量}
        Map<String, Map<Integer, String>> plan = new LinkedHashMap<String, Map<Integer, String>>();
        for (String line : Files.readAllLines(new File(planPath).toPath(),
                                               StandardCharsets.UTF_8)) {
            if (line.isEmpty()) continue;
            String[] p = line.split("\t", 5);
            if (p.length != 5) fail("plan 行格式不对（要 5 列）: " + line);
            String key = p[0] + "\t" + p[1] + "\t" + p[2];
            Map<Integer, String> m = plan.get(key);
            if (m == null) { m = new LinkedHashMap<Integer, String>(); plan.put(key, m); }
            m.put(Integer.parseInt(p[3]), p[4]);
        }
        if (plan.isEmpty()) fail("plan 是空的（没有要改的点）");

        ImmutableMethodReference dec = new ImmutableMethodReference(
            stubDesc, stubMethod, Collections.singletonList("Ljava/lang/String;"),
            "Ljava/lang/String;");

        DexPool pool = new DexPool(ops);
        int applied = 0, missing = 0;
        for (ClassDef c : f.getClasses()) {
            boolean any = false;
            for (String key : plan.keySet()) {
                if (key.startsWith(c.getType() + "\t")) { any = true; break; }
            }
            if (!any) {
                pool.internClass(stripDebug ? stripDebugInfo(c) : c);
                continue;
            }
            List<ImmutableMethod> dm = new ArrayList<ImmutableMethod>();
            List<ImmutableMethod> vms = new ArrayList<ImmutableMethod>();
            for (Method m : c.getDirectMethods()) {
                String key = c.getType() + "\t" + m.getName() + "\t" + protoOf(m);
                Map<Integer, String> sites = plan.get(key);
                if (sites == null) { dm.add(ImmutableMethod.of(m)); continue; }
                ImmutableMethod nm = rewriteMethod(m, sites, dec, ops, stripDebug);
                applied += (nm == null ? 0 : sites.size());
                dm.add(nm == null ? ImmutableMethod.of(m) : nm);
            }
            for (Method m : c.getVirtualMethods()) {
                String key = c.getType() + "\t" + m.getName() + "\t" + protoOf(m);
                Map<Integer, String> sites = plan.get(key);
                if (sites == null) { vms.add(ImmutableMethod.of(m)); continue; }
                ImmutableMethod nm = rewriteMethod(m, sites, dec, ops, stripDebug);
                applied += (nm == null ? 0 : sites.size());
                vms.add(nm == null ? ImmutableMethod.of(m) : nm);
            }
            pool.internClass(new ImmutableClassDef(
                c.getType(), c.getAccessFlags(), c.getSuperclass(), c.getInterfaces(),
                c.getSourceFile(), c.getAnnotations(), c.getStaticFields(),
                c.getInstanceFields(), dm, vms));
        }
        // ⚠️⚠️ 不要用 MemoryDataStore(容量) 然后整个 buffer 写出去 ——
        // 它的容量是**固定的**（1MB）→ 写出来的文件尾部带一大段 0 填充。
        // 实测（2026-12-22 云端产物）：classes2.dex 1,048,576 B 而 dex header
        // 的 file_size 只有 8060 → **尾巴 1,040,516 字节是零填充**。
        // 症状：宿主机上 dexlib2 还能读（它按 header 的 file_size 读），
        // 但 ART 会报 "Invalid dex file size" / 装的包起不来。
        // 改用 FileDataStore（写到 outPath 本身），dexlib2 自己按 file_size 写。
        FileDataStore store = new FileDataStore(new File(outPath));
        try {
            pool.writeTo(store);
        } finally {
            store.close();
        }
        System.out.println("应用 " + applied + " 个点（缺 " + missing + "）→ " + outPath
            + " (" + new File(outPath).length() + " B)");
    }

    /**
     * 改一个方法：按 plan 的「指令下标 → 新字面量」逐点替换 + 插 2 条指令。
     *
     * 返回 null = 这个方法的站点全对不上（调用方保留原方法）。
     */
    private static ImmutableMethod rewriteMethod(Method m, Map<Integer, String> sites,
                                                 ImmutableMethodReference dec,
                                                 Opcodes ops, boolean stripDebug) {
        MethodImplementation mi = m.getImplementation();
        if (mi == null) return null;
        MutableMethodImplementation mmi = new MutableMethodImplementation(mi);
        List<BuilderInstruction> insns = mmi.getInstructions();
        List<Integer> keys = new ArrayList<Integer>(sites.keySet());
        Collections.sort(keys, Collections.reverseOrder());   // 从后往前
        int ok = 0;
        for (int idx : keys) {
            if (idx < 0 || idx >= insns.size()) continue;
            BuilderInstruction bi = insns.get(idx);
            com.android.tools.smali.dexlib2.Opcode oc = bi.getOpcode();
            boolean is21 = (oc == com.android.tools.smali.dexlib2.Opcode.CONST_STRING);
            boolean is31 = (oc == com.android.tools.smali.dexlib2.Opcode.CONST_STRING_JUMBO);
            if (!is21 && !is31) continue;      // 不是 const-string → 下标对不上
            int reg = is21
                ? ((Instruction21c) bi).getRegisterA()
                : ((Instruction31c) bi).getRegisterA();
            // ① 换字面量（同一条指令，只换引用）
            mmi.replaceInstruction(idx, new BuilderInstruction21c(
                ops.getOpcodeByName("const-string"), reg,
                new com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference(
                    sites.get(idx))));
            // ② 在其后插 invoke-static/range + move-result-object
            mmi.addInstruction(idx + 1, new BuilderInstruction3rc(
                ops.getOpcodeByName("invoke-static/range"), reg, 1, dec));
            mmi.addInstruction(idx + 2, new BuilderInstruction11x(
                ops.getOpcodeByName("move-result-object"), reg));
            ok++;
        }
        if (ok == 0) return null;
        MethodImplementation out = mmi;
        return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(),
            m.getReturnType(), m.getAccessFlags(), m.getAnnotations(),
            m.getHiddenApiRestrictions(), out);
    }

    private static ClassDef stripDebugInfo(ClassDef c) {
        List<ImmutableMethod> dm = new ArrayList<ImmutableMethod>();
        List<ImmutableMethod> vm = new ArrayList<ImmutableMethod>();
        for (Method m : c.getDirectMethods()) dm.add(mkStripped(m));
        for (Method m : c.getVirtualMethods()) vm.add(mkStripped(m));
        return new ImmutableClassDef(c.getType(), c.getAccessFlags(), c.getSuperclass(),
            c.getInterfaces(), c.getSourceFile(), c.getAnnotations(),
            c.getStaticFields(), c.getInstanceFields(), dm, vm);
    }

    private static ImmutableMethod mkStripped(Method m) {
        return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(),
            m.getReturnType(), m.getAccessFlags(), m.getAnnotations(),
            m.getHiddenApiRestrictions(), stripOf(m));
    }

    private static MethodImplementation stripOf(Method m) {
        MethodImplementation mi = m.getImplementation();
        if (mi == null) return null;
        return new com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation(
            mi.getRegisterCount(), mi.getInstructions(), mi.getTryBlocks(), null);
    }

    private static String protoOf(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (CharSequence p : m.getParameterTypes()) sb.append(p);
        return sb.append(")").append(m.getReturnType()).toString();
    }

    private static String b64(String s) {
        return java.util.Base64.getEncoder()
            .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static void fail(String m) {
        System.err.println(m);
        System.exit(2);
    }
}
