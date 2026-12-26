import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import java.nio.file.Files;
import java.nio.file.Paths;

/** 测试用：校验 dex 结构（DexVerify）并打印类/方法/指令计数。 */
public class CheckByteDex {
    public static void main(String[] args) throws Exception {
        byte[] raw = Files.readAllBytes(Paths.get(args[0]));
        dexpatcher.DexVerify.Result r = dexpatcher.DexVerify.INSTANCE.check(raw);
        if (!r.getClean()) {
            System.out.println("VERIFY_FAIL " + r);
            System.exit(1);
        }
        DexBackedDexFile f = new DexBackedDexFile(Opcodes.getDefault(), raw);
        int cls = 0, meth = 0, ins = 0, g32 = 0, mul = 0;
        for (ClassDef c : f.getClasses()) {
            cls++;
            for (Method m : c.getMethods()) {
                meth++;
                MethodImplementation mi = m.getImplementation();
                if (mi == null) continue;
                for (Instruction i : mi.getInstructions()) {
                    ins++;
                    Opcode o = i.getOpcode();
                    if (o == Opcode.GOTO_32) g32++;
                    if (o == Opcode.MUL_INT_LIT8) mul++;
                }
            }
        }
        System.out.println("VERIFY_OK classes=" + cls + " methods=" + meth
            + " insns=" + ins + " goto32=" + g32 + " mulLit8=" + mul);
    }
}
