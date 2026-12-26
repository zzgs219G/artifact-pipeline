package dexbytes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.Format;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.BuilderOffsetInstruction;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodLocation;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.*;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.TryBlock;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * artifact-pipeline 的**防对比混淆字节层桥**（dexlib2 路线）。
 *
 * <p>替代 {@code anti-diff.py} 的「apktool 反汇编 → 改 smali 文本 → 回编」。
 * 后者在云端一次出包实测 136 s（其中大头是 smali 全量往返），本类直接在
 * {@code classes*.dex} 上改写指令。
 *
 * <h3>实现的变换（与 smali 版语义对齐）</h3>
 * <ul>
 *   <li><b>C0 .locals 提升</b>：locals &lt; 4 提到 4（参数物理槽整体后移 delta，
 *       同步改 registers_size；按每个参数出现的字段位宽上限 + range 跨边界检查保证安全）</li>
 *   <li><b>D 局部寄存器重编号（主力）</b>：只动局部槽 [0, locals)，参数不动；
 *       wide/long/double 及 invoke 的 J/D 参数、/range 区间涉及的寄存器锁定不拆；
 *       按字段位宽（≤15 / ≤255 / ≤65535）分池置换，保证新号能编进原指令格式</li>
 *   <li><b>F 恒等算术重编码</b>：{@code shl-int/lit8 vA,vB,k} → {@code mul-int/lit8 vA,vB,2^k}
 *       （22b 等长、无新寄存器、零体积）</li>
 *   <li><b>E 条件反折</b>：{@code if-eqz vA,L} → {@code if-nez vA,Lnew; goto L; Lnew:}
 *       （用 dexlib2 builder 的 Label 自动重算分支偏移）</li>
 *   <li><b>C+ return 前插桩</b>：每个 return 前插 1 条 {@code const/4 vX,0|1}
 *       （仅 {@code locals >= 4} 的方法，v0..v3 必为局部寄存器；避开 return 读取的寄存器）</li>
 * </ul>
 *
 * <p>跳过规则与 smali 版一致：{@code <init>/<clinit>}、native、含 try-catch 的方法、
 * 以及 {@code SKIP_CLASS_PREFIXES} 里的系统/依赖类。
 * 不做的：A（标签名在 dex 里不存在）、B（块重排，类内顺序不落 dex）。</p>
 *
 * <p>⚠️ 幂等：C0/F/E/C+ 幂等；<b>D 是随机置换、不幂等</b>（流水线每次只跑一次）。
 * 回归里验证幂等用 {@code --no-d}。</p>
 *
 * <p>⚠️ 用 dexlib2 的 MutableMethodImplementation + DexPool 全量重写（与
 * {@code StringEncBridge} 同一条已验证的路）：插入/替换指令会移动后续指令地址，
 * builder 的 Label 会自己重算；不手写位流。输出**剥掉 debug_info**（与 smali
 * 路径的 {@code --no-debug-info} 对齐，也避免 DexPool 重写后 debug_info 膨胀）。
 *
 * <p>用法：
 * <pre>
 * java -cp smali-dexlib2.jar:classes dexbytes.AntiDiffBridge \
 *      --dir <解包目录> [--seed 0] [--max-cond-flip 3] [--no-f] [--stats]
 * </pre>
 */
public final class AntiDiffBridge {

    private static final Set<String> SKIP_PREFIXES = new HashSet<String>(Arrays.asList(
        "android.", "androidx.", "android.support.", "com.android.",
        "com.google.android.", "dalvik.", "java.", "javax.",
        "kotlin.", "kotlinx.", "org.jetbrains.",
        "org.apache.", "org.json.", "org.w3c.", "org.xml.", "sun.",
        "xcrash.",
        "okhttp3.", "okio.", "com.google.gson.", "org.jsoup.",
        "org.commonmark.", "io.ktor.", "coil3.", "moe.shizuku."
    ));

    private static final int ACC_STATIC = 0x8;

    private static long statF = 0, statD = 0, statE = 0, statC = 0, statC0 = 0, statMethods = 0, statClasses = 0;

    public static void main(String[] args) throws Exception {
        String dir = null;
        long seed = 0;
        int maxCondFlip = 3;
        boolean enableF = true;
        boolean enableD = true;
        boolean enableC0 = true;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--dir": dir = args[++i]; break;
                case "--seed": seed = Long.decode(args[++i]); break;
                case "--max-cond-flip": maxCondFlip = Integer.parseInt(args[++i]); break;
                case "--no-f": enableF = false; break;
                case "--no-d": enableD = false; break;
                case "--no-c0": enableC0 = false; break;
                default: fail("未知参数: " + args[i]);
            }
        }
        if (dir == null) fail("用法: --dir <解包目录> [--seed N] [--max-cond-flip N] [--no-f] [--no-d]");
        File d = new File(dir);
        if (!d.isDirectory()) fail("不是目录: " + dir);

        File[] dexes = d.listFiles((x, name) -> name.matches("classes\\d*\\.dex"));
        if (dexes == null) dexes = new File[0];
        Arrays.sort(dexes);
        long t0 = System.nanoTime();
        for (File dex : dexes) {
            processDex(dex, seed, maxCondFlip, enableF, enableD, enableC0);
        }
        System.out.println("✅ anti-diff(byte) 完成: 处理 " + statClasses + " 个类 / "
            + statMethods + " 个方法, C0=" + statC0 + " D=" + statD + " F=" + statF
            + " E=" + statE + " C+=" + statC
            + "（" + (System.nanoTime() - t0) / 1_000_000 + "ms）");
    }

    private static void processDex(File dexFile, long seed, int maxCondFlip,
                                   boolean enableF, boolean enableD, boolean enableC0)
            throws Exception {
        byte[] raw = Files.readAllBytes(dexFile.toPath());
        DexBackedDexFile f = new DexBackedDexFile(Opcodes.getDefault(), raw);
        Opcodes ops = f.getOpcodes();
        DexPool pool = new DexPool(ops);
        for (ClassDef c : f.getClasses()) {
            if (isSkipClass(c.getType())) {
                pool.internClass(c);
                continue;
            }
            statClasses++;
            List<ImmutableMethod> dm = new ArrayList<ImmutableMethod>();
            List<ImmutableMethod> vm = new ArrayList<ImmutableMethod>();
            for (Method m : c.getDirectMethods()) dm.add(rewriteMethod(c, m, seed, maxCondFlip, enableF, enableD, enableC0, ops));
            for (Method m : c.getVirtualMethods()) vm.add(rewriteMethod(c, m, seed, maxCondFlip, enableF, enableD, enableC0, ops));
            pool.internClass(new ImmutableClassDef(
                c.getType(), c.getAccessFlags(), c.getSuperclass(), c.getInterfaces(),
                c.getSourceFile(), c.getAnnotations(), c.getStaticFields(),
                c.getInstanceFields(), dm, vm));
        }
        File tmp = new File(dexFile.getPath() + ".antidiff.tmp");
        FileDataStore store = new FileDataStore(tmp);
        try {
            pool.writeTo(store);
        } finally {
            store.close();
        }
        Files.move(tmp.toPath(), dexFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }

    private static boolean isSkipClass(String type) {
        // Lfoo/Bar$Inner; → foo.Bar$Inner
        if (!type.startsWith("L") || !type.endsWith(";")) return true;
        String dot = type.substring(1, type.length() - 1).replace('/', '.');
        for (String p : SKIP_PREFIXES) {
            if (dot.startsWith(p)) return true;
        }
        return false;
    }

    private static ImmutableMethod rewriteMethod(ClassDef c, Method m, long seed,
                                                 int maxCondFlip, boolean enableF,
                                                 boolean enableD, boolean enableC0,
                                                 Opcodes ops) {
        MethodImplementation mi = m.getImplementation();
        if (mi == null) return ImmutableMethod.of(m);
        String name = m.getName();
        if ("<init>".equals(name) || "<clinit>".equals(name)) return strip(m, mi);
        // try 从 implementation 取（Method 接口没有 getTryBlocks）
        if (mi.getTryBlocks() != null && !mi.getTryBlocks().isEmpty()) return strip(m, mi);
        statMethods++;

        MutableMethodImplementation mmi = new MutableMethodImplementation(mi);
        int f = 0, d = 0, e = 0, cIns = 0, c0 = 0;
        int effLocals = localsCount(m);

        // ── C0：.locals < 4 提升到 4（为 C+/D 扩大覆盖面）──
        // 字节层参数在高端：把 >= oldLocals 的参数寄存器整体 +delta，并同步改
        // code_item.registers_size。安全性直接按「每个参数寄存器出现的所有
        // 指令字段上限」判定（r+delta <= maxLim），且 range 区间不得跨局部/参数边界。
        if (enableC0 && effLocals < 4) {
            int oldLocals = effLocals;
            int delta = 4 - oldLocals;
            int regCount = mi.getRegisterCount();
            int[] maxLim = new int[65536];
            Arrays.fill(maxLim, 65535);
            boolean crossRange = false;
            for (BuilderInstruction bi : mmi.getInstructions()) {
                Format bf = bi.getFormat();
                if (bf == Format.Format3rc || bf == Format.Format3rmi || bf == Format.Format3rms || bf == Format.Format4rcc) {
                    com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction ri =
                        (com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction) bi;
                    int st = ri.getStartRegister(), en = st + ri.getRegisterCount() - 1;
                    if (st < oldLocals && en >= oldLocals) crossRange = true;
                }
                applyRegMap(bi, new RegMap() {
                    @Override public int map(int r, int maxVal) {
                        if (r >= 0 && r < 65536) maxLim[r] = Math.min(maxLim[r], maxVal);
                        return r;
                    }
                });
            }
            boolean ok = !crossRange;
            if (ok) {
                for (int r = oldLocals; r < oldLocals + paramSlots(m) && r < 65536; r++) {
                    if (r + delta > maxLim[r]) { ok = false; break; }
                }
            }
            if (ok) {
                List<BuilderInstruction> insns = mmi.getInstructions();
                for (int i = 0; i < insns.size(); i++) {
                    BuilderInstruction bi = insns.get(i);
                    BuilderInstruction nb = applyRegMap(bi, new RegMap() {
                        @Override public int map(int r, int maxVal) {
                            return r >= oldLocals ? r + delta : r;
                        }
                    });
                    if (nb != bi) mmi.replaceInstruction(i, nb);   // 传同一个实例会被 replaceInstruction 清掉 location
                }
                MethodImplementation mid = new ImmutableMethodImplementation(
                    regCount + delta, mmi.getInstructions(), mmi.getTryBlocks(), null);
                mmi = new MutableMethodImplementation(mid);
                effLocals += delta;
                c0++;
            }
        }

        // ── D：局部寄存器重编号（主力）──
        // 只动 [0, locals) 的局部槽，参数物理寄存器固定；wide/long/double 与
        // /range 区间涉及寄存器全部锁定不动（保守，宁可少置换不拆散宽对）。
        // 域按字段位宽分三池（≤15 / ≤255 / ≤65535），各池内部洗牌置换，
        // 保证任何寄存器映射后的新号都能编进它原来所在的指令格式。
        if (enableD) {
            Map<Integer, Integer> dmap = buildRegMapping(m, mmi, mmi.getInstructions(), seed ^ c.getType().hashCode() ^ name.hashCode());
            if (dmap != null) {
                final Map<Integer, Integer> dm = dmap;
                List<BuilderInstruction> insns = mmi.getInstructions();
                for (int i = 0; i < insns.size(); i++) {
                    BuilderInstruction bi = insns.get(i);
                    BuilderInstruction nb = applyRegMap(bi, new RegMap() {
                        @Override public int map(int r, int maxVal) {
                            Integer v = dm.get(r);
                            return v == null ? r : v;
                        }
                    });
                    if (nb != bi) {
                        mmi.replaceInstruction(i, nb);
                        d++;
                    }
                }
            }
        }

        // ── F：shl-int/lit8 vA,vB,k → mul-int/lit8 vA,vB,2^k（等长 22b）──
        if (enableF) {
            List<BuilderInstruction> insns = mmi.getInstructions();
            for (int i = 0; i < insns.size(); i++) {
                BuilderInstruction bi = insns.get(i);
                if (bi.getOpcode() == Opcode.SHL_INT_LIT8 && bi instanceof BuilderInstruction22b) {
                    BuilderInstruction22b b = (BuilderInstruction22b) bi;
                    int k = b.getNarrowLiteral();
                    if (k >= 1 && k <= 6) {
                        mmi.replaceInstruction(i, new BuilderInstruction22b(
                            Opcode.MUL_INT_LIT8, b.getRegisterA(), b.getRegisterB(), 1 << k));
                        f++;
                    }
                }
            }
        }

        // ── E：条件反折（不含 try 的方法；最多 maxCondFlip 处）──
        if (maxCondFlip > 0) {
            List<BuilderInstruction> insns = mmi.getInstructions();
            // 幂等：方法里已有我们生成的 `cond Lnew; goto/32 L; Lnew:` 形态 → 整个方法跳过 E
            boolean alreadyE = false;
            for (int i = 0; i + 2 < insns.size(); i++) {
                BuilderInstruction bi = insns.get(i);
                if (inverseCond(bi.getOpcode()) == null || !(bi instanceof BuilderOffsetInstruction)) continue;
                Opcode nextOp = insns.get(i + 1).getOpcode();
                if (nextOp != Opcode.GOTO_32) continue;
                int tIdx = ((BuilderOffsetInstruction) bi).getTarget().getLocation().getIndex();
                // C+ 可能在 return 前插了一条 const/4 → 目标落在 i+3
                if (tIdx == i + 2
                    || (tIdx == i + 3 && insns.get(i + 2).getOpcode() == Opcode.CONST_4)) {
                    alreadyE = true;
                    break;
                }
            }
            List<Integer> cands = new ArrayList<Integer>();
            for (int i = 0; i + 1 < insns.size() && !alreadyE; i++) {
                BuilderInstruction bi = insns.get(i);
                Opcode oc = bi.getOpcode();
                Opcode inv = inverseCond(oc);
                if (inv == null || !(bi instanceof BuilderOffsetInstruction)) continue;
                Label target = ((BuilderOffsetInstruction) bi).getTarget();
                MethodLocation nextLoc = insns.get(i + 1).getLocation();
                // fall-through 恰为跳转目标：纯绕路，跳过
                if (target.getLocation() == nextLoc) continue;
                // 幂等：已是我们生成的 `cond Lnew; goto L; Lnew:` 形态
                Opcode nextOp = insns.get(i + 1).getOpcode();
                if (nextOp == Opcode.GOTO_32) {
                    int tIdx = target.getLocation().getIndex();
                    if (tIdx == i + 2
                        || (tIdx == i + 3 && i + 2 < insns.size()
                            && insns.get(i + 2).getOpcode() == Opcode.CONST_4)) {
                        continue;
                    }
                }
                cands.add(i);
            }
            if (!cands.isEmpty()) {
                Random rng = new Random(seed ^ (31 * c.getType().hashCode()) ^ name.hashCode());
                int nFlip = 1 + rng.nextInt(maxCondFlip);
                nFlip = Math.min(nFlip, cands.size());
                List<Integer> picks = new ArrayList<Integer>(cands);
                Collections.shuffle(picks, rng);
                picks = new ArrayList<Integer>(picks.subList(0, nFlip));
                Collections.sort(picks, Collections.reverseOrder());
                for (int idx : picks) {
                    List<BuilderInstruction> cur = mmi.getInstructions();
                    if (idx + 1 >= cur.size()) continue;
                    BuilderInstruction bi = cur.get(idx);
                    Opcode inv = inverseCond(bi.getOpcode());
                    if (inv == null || !(bi instanceof BuilderOffsetInstruction)) continue;
                    Label oldTarget = ((BuilderOffsetInstruction) bi).getTarget();
                    MethodLocation nextLoc = cur.get(idx + 1).getLocation();
                    Label newLab = nextLoc.addNewLabel();
                    if (bi.getOpcode().format == com.android.tools.smali.dexlib2.Format.Format21t) {
                        OneRegisterInstruction r = (OneRegisterInstruction) bi;
                        mmi.replaceInstruction(idx, new BuilderInstruction21t(
                            inv, r.getRegisterA(), newLab));
                    } else if (bi.getOpcode().format == com.android.tools.smali.dexlib2.Format.Format22t) {
                        com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction r =
                            (com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction) bi;
                        mmi.replaceInstruction(idx, new BuilderInstruction22t(
                            inv, r.getRegisterA(), r.getRegisterB(), newLab));
                    } else {
                        continue;
                    }
                    mmi.addInstruction(idx + 1, new BuilderInstruction30t(Opcode.GOTO_32, oldTarget));
                    e++;
                }
            }
        }

        // ── C+：每个 return 前插 1 条 const/4（仅 locals >= 4）──
        if (effLocals >= 4) {
            List<BuilderInstruction> insns = mmi.getInstructions();
            List<Integer> rets = new ArrayList<Integer>();
            for (int i = 0; i < insns.size(); i++) {
                Opcode oc = insns.get(i).getOpcode();
                if (oc == Opcode.RETURN_VOID || oc == Opcode.RETURN
                    || oc == Opcode.RETURN_WIDE || oc == Opcode.RETURN_OBJECT) {
                    rets.add(i);
                }
            }
            // 从后往前插，避免前面的插入顶偏后面的下标
            for (int k = rets.size() - 1; k >= 0; k--) {
                int idx = rets.get(k);
                List<BuilderInstruction> cur = mmi.getInstructions();
                BuilderInstruction bi = cur.get(idx);
                int banned = -1, banned2 = -1;
                if (bi instanceof OneRegisterInstruction) {
                    banned = ((OneRegisterInstruction) bi).getRegisterA();
                    if (bi.getOpcode() == Opcode.RETURN_WIDE) banned2 = banned + 1;
                }
                int reg = -1;
                for (int r = 0; r < 4; r++) {
                    if (r == banned || r == banned2) continue;
                    reg = r; break;
                }
                if (reg < 0) continue;
                // 幂等：前一条已经是 const/4 v0..v3, 0|1（我们插过的形态）→ 跳过
                if (idx > 0) {
                    BuilderInstruction prev = cur.get(idx - 1);
                    if (prev.getOpcode() == Opcode.CONST_4 && prev instanceof BuilderInstruction11n) {
                        BuilderInstruction11n pb = (BuilderInstruction11n) prev;
                        int pr = pb.getRegisterA(), pl = pb.getNarrowLiteral();
                        if (pr >= 0 && pr <= 3 && (pl == 0 || pl == 1)) continue;
                    }
                }
                int lit = ((cIns + idx) & 1);
                mmi.addInstruction(idx, new BuilderInstruction11n(Opcode.CONST_4, reg, lit));
                cIns++;
            }
        }

        if (f == 0 && d == 0 && e == 0 && cIns == 0 && c0 == 0) return strip(m, mi);
        statF += f; statD += d; statE += e; statC += cIns; statC0 += c0;
        MethodImplementation out = new ImmutableMethodImplementation(
            mmi.getRegisterCount(), mmi.getInstructions(), mmi.getTryBlocks(), null);
        return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(),
            m.getReturnType(), m.getAccessFlags(), m.getAnnotations(),
            m.getHiddenApiRestrictions(), out);
    }

    private static ImmutableMethod strip(Method m, MethodImplementation mi) {
        return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(),
            m.getReturnType(), m.getAccessFlags(), m.getAnnotations(),
            m.getHiddenApiRestrictions(),
            new ImmutableMethodImplementation(mi.getRegisterCount(), mi.getInstructions(),
                mi.getTryBlocks(), null));
    }

    private interface RegMap {
        int map(int r, int maxVal);
    }

    private static BuilderInstruction applyRegMap(BuilderInstruction bi, RegMap fn) {
        Format f = bi.getFormat();
        Opcode op = bi.getOpcode();
        switch (f) {
            case Format11n: {
                BuilderInstruction11n b = (BuilderInstruction11n) bi;
                return new BuilderInstruction11n(op, fn.map(b.getRegisterA(), 15), b.getNarrowLiteral());
            }
            case Format11x: {
                int a = ((OneRegisterInstruction) bi).getRegisterA();
                return new BuilderInstruction11x(op, fn.map(a, 255));
            }
            case Format12x: {
                TwoRegisterInstruction b = (TwoRegisterInstruction) bi;
                return new BuilderInstruction12x(op, fn.map(b.getRegisterA(), 15), fn.map(b.getRegisterB(), 15));
            }
            case Format21c: {
                int a = ((OneRegisterInstruction) bi).getRegisterA();
                return new BuilderInstruction21c(op, fn.map(a, 255), ((ReferenceInstruction) bi).getReference());
            }
            case Format21ih: {
                BuilderInstruction21ih b = (BuilderInstruction21ih) bi;
                return new BuilderInstruction21ih(op, fn.map(b.getRegisterA(), 255), b.getNarrowLiteral());
            }
            case Format21lh: {
                BuilderInstruction21lh b = (BuilderInstruction21lh) bi;
                return new BuilderInstruction21lh(op, fn.map(b.getRegisterA(), 255), b.getWideLiteral());
            }
            case Format21s: {
                BuilderInstruction21s b = (BuilderInstruction21s) bi;
                return new BuilderInstruction21s(op, fn.map(b.getRegisterA(), 255), b.getNarrowLiteral());
            }
            case Format21t: {
                int a = ((OneRegisterInstruction) bi).getRegisterA();
                return new BuilderInstruction21t(op, fn.map(a, 255), ((BuilderOffsetInstruction) bi).getTarget());
            }
            case Format22b: {
                BuilderInstruction22b b = (BuilderInstruction22b) bi;
                return new BuilderInstruction22b(op, fn.map(b.getRegisterA(), 255),
                    fn.map(b.getRegisterB(), 255), b.getNarrowLiteral());
            }
            case Format22c: {
                TwoRegisterInstruction b = (TwoRegisterInstruction) bi;
                return new BuilderInstruction22c(op, fn.map(b.getRegisterA(), 15), fn.map(b.getRegisterB(), 15),
                    ((ReferenceInstruction) bi).getReference());
            }
            case Format22cs: {
                BuilderInstruction22cs b = (BuilderInstruction22cs) bi;
                return new BuilderInstruction22cs(op, fn.map(b.getRegisterA(), 15), fn.map(b.getRegisterB(), 15),
                    b.getFieldOffset());
            }
            case Format22s: {
                TwoRegisterInstruction b = (TwoRegisterInstruction) bi;
                return new BuilderInstruction22s(op, fn.map(b.getRegisterA(), 15), fn.map(b.getRegisterB(), 15),
                    ((BuilderInstruction22s) bi).getNarrowLiteral());
            }
            case Format22t: {
                TwoRegisterInstruction b = (TwoRegisterInstruction) bi;
                return new BuilderInstruction22t(op, fn.map(b.getRegisterA(), 15), fn.map(b.getRegisterB(), 15),
                    ((BuilderOffsetInstruction) bi).getTarget());
            }
            case Format22x: {
                BuilderInstruction22x b = (BuilderInstruction22x) bi;
                return new BuilderInstruction22x(op, fn.map(b.getRegisterA(), 255), fn.map(b.getRegisterB(), 65535));
            }
            case Format23x: {
                BuilderInstruction23x b = (BuilderInstruction23x) bi;
                return new BuilderInstruction23x(op, fn.map(b.getRegisterA(), 255),
                    fn.map(b.getRegisterB(), 255), fn.map(b.getRegisterC(), 255));
            }
            case Format31c: {
                int a = ((OneRegisterInstruction) bi).getRegisterA();
                return new BuilderInstruction31c(op, fn.map(a, 255), ((ReferenceInstruction) bi).getReference());
            }
            case Format31i: {
                BuilderInstruction31i b = (BuilderInstruction31i) bi;
                return new BuilderInstruction31i(op, fn.map(b.getRegisterA(), 255), b.getNarrowLiteral());
            }
            case Format31t: {
                int a = ((OneRegisterInstruction) bi).getRegisterA();
                return new BuilderInstruction31t(op, fn.map(a, 255), ((BuilderOffsetInstruction) bi).getTarget());
            }
            case Format32x: {
                BuilderInstruction32x b = (BuilderInstruction32x) bi;
                return new BuilderInstruction32x(op, fn.map(b.getRegisterA(), 65535), fn.map(b.getRegisterB(), 65535));
            }
            case Format35c: {
                BuilderInstruction35c b = (BuilderInstruction35c) bi;
                int cnt = b.getRegisterCount();
                int c = b.getRegisterC(), d = b.getRegisterD(), e = b.getRegisterE(), f5 = b.getRegisterF(), g = b.getRegisterG();
                if (cnt > 0) c = fn.map(c, 15);
                if (cnt > 1) d = fn.map(d, 15);
                if (cnt > 2) e = fn.map(e, 15);
                if (cnt > 3) f5 = fn.map(f5, 15);
                if (cnt > 4) g = fn.map(g, 15);
                return new BuilderInstruction35c(op, cnt, c, d, e, f5, g, b.getReference());
            }
            case Format35mi: {
                BuilderInstruction35mi b = (BuilderInstruction35mi) bi;
                int cnt = b.getRegisterCount();
                int c = b.getRegisterC(), d = b.getRegisterD(), e = b.getRegisterE(), f5 = b.getRegisterF(), g = b.getRegisterG();
                if (cnt > 0) c = fn.map(c, 15);
                if (cnt > 1) d = fn.map(d, 15);
                if (cnt > 2) e = fn.map(e, 15);
                if (cnt > 3) f5 = fn.map(f5, 15);
                if (cnt > 4) g = fn.map(g, 15);
                return new BuilderInstruction35mi(op, cnt, c, d, e, f5, g, b.getInlineIndex());
            }
            case Format35ms: {
                BuilderInstruction35ms b = (BuilderInstruction35ms) bi;
                int cnt = b.getRegisterCount();
                int c = b.getRegisterC(), d = b.getRegisterD(), e = b.getRegisterE(), f5 = b.getRegisterF(), g = b.getRegisterG();
                if (cnt > 0) c = fn.map(c, 15);
                if (cnt > 1) d = fn.map(d, 15);
                if (cnt > 2) e = fn.map(e, 15);
                if (cnt > 3) f5 = fn.map(f5, 15);
                if (cnt > 4) g = fn.map(g, 15);
                return new BuilderInstruction35ms(op, cnt, c, d, e, f5, g, b.getVtableIndex());
            }
            case Format3rc: {
                BuilderInstruction3rc b = (BuilderInstruction3rc) bi;
                return new BuilderInstruction3rc(op, fn.map(b.getStartRegister(), 65535), b.getRegisterCount(), b.getReference());
            }
            case Format3rmi: {
                BuilderInstruction3rmi b = (BuilderInstruction3rmi) bi;
                return new BuilderInstruction3rmi(op, fn.map(b.getStartRegister(), 65535), b.getRegisterCount(), b.getInlineIndex());
            }
            case Format3rms: {
                BuilderInstruction3rms b = (BuilderInstruction3rms) bi;
                return new BuilderInstruction3rms(op, fn.map(b.getStartRegister(), 65535), b.getRegisterCount(), b.getVtableIndex());
            }
            case Format45cc: {
                BuilderInstruction45cc b = (BuilderInstruction45cc) bi;
                int cnt = b.getRegisterCount();
                int c = b.getRegisterC(), d = b.getRegisterD(), e = b.getRegisterE(), f5 = b.getRegisterF(), g = b.getRegisterG();
                if (cnt > 0) c = fn.map(c, 15);
                if (cnt > 1) d = fn.map(d, 15);
                if (cnt > 2) e = fn.map(e, 15);
                if (cnt > 3) f5 = fn.map(f5, 15);
                if (cnt > 4) g = fn.map(g, 15);
                return new BuilderInstruction45cc(op, cnt, c, d, e, f5, g, b.getReference(), b.getReference2());
            }
            case Format4rcc: {
                BuilderInstruction4rcc b = (BuilderInstruction4rcc) bi;
                return new BuilderInstruction4rcc(op, fn.map(b.getStartRegister(), 65535), b.getRegisterCount(),
                    b.getReference(), b.getReference2());
            }
            case Format51l: {
                BuilderInstruction51l b = (BuilderInstruction51l) bi;
                return new BuilderInstruction51l(op, fn.map(b.getRegisterA(), 255), b.getWideLiteral());
            }
            default:
                return bi; // 无寄存器格式（10x/10t/20t/30t/20bc/payload 等）原样
        }
    }

    private static Map<Integer, Integer> buildRegMapping(Method m, MethodImplementation mi,
                                                        List<BuilderInstruction> insns, long seed) {
        int nLocals = mi.getRegisterCount() - paramSlots(m);
        if (nLocals < 2) return null;
        boolean[] locked = new boolean[65536];
        int[] maxLim = new int[65536];
        Arrays.fill(maxLim, 65535);

        // 1) 锁定 range 区间、wide/long/double 涉及的寄存器（含伴生 v(r+1)）
        for (BuilderInstruction bi : insns) {
            Format f = bi.getFormat();
            if (f == Format.Format3rc || f == Format.Format3rmi || f == Format.Format3rms || f == Format.Format4rcc) {
                com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction ri =
                    (com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction) bi;
                int st = ri.getStartRegister(), cnt = ri.getRegisterCount();
                for (int k = st; k < st + cnt && k < 65536; k++) if (k >= 0) locked[k] = true;
            }
            String on = bi.getOpcode().name();
            if (on.contains("WIDE") || on.contains("LONG") || on.contains("DOUBLE")) {
                applyRegMap(bi, new RegMap() {
                    @Override public int map(int r, int maxVal) {
                        if (r >= 0 && r < 65536) {
                            locked[r] = true;
                            if (r + 1 < 65536) locked[r + 1] = true;
                        }
                        return r;
                    }
                });
            }
            // invoke 的 J/D 参数：35c/45c 列表里占连续两槽，也必须成对锁定
            // （opcode 名是 invoke-*，不含 LONG/WIDE，上面那步抓不到）
            if (f == Format.Format35c || f == Format.Format35mi || f == Format.Format35ms || f == Format.Format45cc) {
                int cnt;
                int c, d, e, f5, g;
                if (bi instanceof BuilderInstruction35c) {
                    BuilderInstruction35c b = (BuilderInstruction35c) bi;
                    cnt = b.getRegisterCount();
                    c = b.getRegisterC(); d = b.getRegisterD(); e = b.getRegisterE(); f5 = b.getRegisterF(); g = b.getRegisterG();
                } else if (bi instanceof BuilderInstruction35mi) {
                    BuilderInstruction35mi b = (BuilderInstruction35mi) bi;
                    cnt = b.getRegisterCount();
                    c = b.getRegisterC(); d = b.getRegisterD(); e = b.getRegisterE(); f5 = b.getRegisterF(); g = b.getRegisterG();
                } else if (bi instanceof BuilderInstruction35ms) {
                    BuilderInstruction35ms b = (BuilderInstruction35ms) bi;
                    cnt = b.getRegisterCount();
                    c = b.getRegisterC(); d = b.getRegisterD(); e = b.getRegisterE(); f5 = b.getRegisterF(); g = b.getRegisterG();
                } else {
                    BuilderInstruction45cc b = (BuilderInstruction45cc) bi;
                    cnt = b.getRegisterCount();
                    c = b.getRegisterC(); d = b.getRegisterD(); e = b.getRegisterE(); f5 = b.getRegisterF(); g = b.getRegisterG();
                }
                int[] regs = {c, d, e, f5, g};
                List<? extends CharSequence> params = null;
                if (bi instanceof ReferenceInstruction
                    && ((ReferenceInstruction) bi).getReference() instanceof MethodReference) {
                    params = ((MethodReference) ((ReferenceInstruction) bi).getReference()).getParameterTypes();
                }
                if (params != null) {
                    int pos = 0;
                    for (CharSequence p : params) {
                        boolean wide = p.length() == 1 && (p.charAt(0) == 'J' || p.charAt(0) == 'D');
                        if (wide) {
                            if (pos < cnt && pos < 5) {
                                int r0 = regs[pos];
                                if (r0 >= 0 && r0 < 65535) { locked[r0] = true; locked[r0 + 1] = true; }
                                if (pos + 1 < 5) { int r1 = regs[pos + 1]; if (r1 >= 0 && r1 < 65536) locked[r1] = true; }
                            }
                            pos += 2;
                        } else {
                            pos += 1;
                        }
                    }
                } else {
                    // 拿不到参数列表（odex quickened 等）：保守把所有实参对锁掉
                    for (int k = 0; k < cnt && k + 1 < 5; k += 2) {
                        int r0 = regs[k];
                        if (r0 >= 0 && r0 < 65536) locked[r0] = true;
                        int r1 = regs[k + 1];
                        if (r1 >= 0 && r1 < 65536) locked[r1] = true;
                    }
                }
            }
        }

        // 2) 统计每个寄存器在所有出现处的字段位宽上限（取最严格）
        for (BuilderInstruction bi : insns) {
            applyRegMap(bi, new RegMap() {
                @Override public int map(int r, int maxVal) {
                    if (r >= 0 && r < 65536) maxLim[r] = Math.min(maxLim[r], maxVal);
                    return r;
                }
            });
        }

        // 3) 局部槽按位宽域分池，域内洗牌置换（域内值都满足该域上界）
        List<Integer> p0 = new ArrayList<Integer>(), p1 = new ArrayList<Integer>(), p2 = new ArrayList<Integer>();
        for (int r = 0; r < nLocals; r++) {
            if (locked[r]) continue;
            if (maxLim[r] <= 15) p0.add(r);
            else if (maxLim[r] <= 255) p1.add(r);
            else p2.add(r);
        }
        Random rng = new Random(seed);
        Map<Integer, Integer> out = new HashMap<Integer, Integer>();
        for (List<Integer> pool : Arrays.asList(p0, p1, p2)) {
            List<Integer> dst = new ArrayList<Integer>(pool);
            Collections.shuffle(dst, rng);
            for (int i = 0; i < pool.size(); i++) {
                int s = pool.get(i), t = dst.get(i);
                if (s != t) out.put(s, t);
            }
        }
        return out.isEmpty() ? null : out;
    }

    private static int paramSlots(Method m) {
        int ins = ((m.getAccessFlags() & ACC_STATIC) != 0) ? 0 : 1;
        for (CharSequence p : m.getParameterTypes()) {
            ins += ("J".contentEquals(p) || "D".contentEquals(p)) ? 2 : 1;
        }
        return ins;
    }

    private static int localsCount(Method m) {
        MethodImplementation mi = m.getImplementation();
        return mi == null ? 0 : mi.getRegisterCount() - paramSlots(m);
    }

    private static Opcode inverseCond(Opcode oc) {
        if (oc == Opcode.IF_EQZ) return Opcode.IF_NEZ;
        if (oc == Opcode.IF_NEZ) return Opcode.IF_EQZ;
        if (oc == Opcode.IF_LTZ) return Opcode.IF_GEZ;
        if (oc == Opcode.IF_GEZ) return Opcode.IF_LTZ;
        if (oc == Opcode.IF_GTZ) return Opcode.IF_LEZ;
        if (oc == Opcode.IF_LEZ) return Opcode.IF_GTZ;
        if (oc == Opcode.IF_EQ) return Opcode.IF_NE;
        if (oc == Opcode.IF_NE) return Opcode.IF_EQ;
        if (oc == Opcode.IF_LT) return Opcode.IF_GE;
        if (oc == Opcode.IF_GE) return Opcode.IF_LT;
        if (oc == Opcode.IF_GT) return Opcode.IF_LE;
        if (oc == Opcode.IF_LE) return Opcode.IF_GT;
        return null;
    }

    private static void fail(String m) {
        System.err.println(m);
        System.exit(2);
    }
}
