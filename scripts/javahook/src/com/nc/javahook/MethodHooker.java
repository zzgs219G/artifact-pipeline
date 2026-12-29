package com.nc.javahook;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * LSPlant 回调对象：目标方法被调用时由 LSPlant 调 {@link #callback_method(Object[])}。
 *
 * 支持两类动作（同一个方法可叠加多条规则，按安装顺序执行）：
 * <ul>
 *   <li>拦截（callOriginal=false）：不执行原方法，直接返回固定值（或按返回类型给默认值）；</li>
 *   <li>放行（callOriginal=true）：调用原方法（LSPlant 返回的 backup），可选覆盖返回值；
 *       不覆盖时原样返回原方法结果。</li>
 * </ul>
 * 多个动作依次遍历：遇到第一条拦截动作即直接返回；所有动作都是放行时，调用一次原方法，
 * 最后一个带覆盖值的动作生效。原方法抛出的异常会原样抛出（拆掉反射的包装）。
 */
public final class MethodHooker {

    /** 单条规则动作。{@code value} 在创建时已按目标返回类型转换好。 */
    public static final class Action {
        public final boolean callOriginal;
        public final boolean hasReturn;
        public final Object value;

        Action(boolean callOriginal, boolean hasReturn, Object value) {
            this.callOriginal = callOriginal;
            this.hasReturn = hasReturn;
            this.value = value;
        }
    }

    private final String tag;
    private final Class<?> returnType;
    private final CopyOnWriteArrayList<Action> actions = new CopyOnWriteArrayList<>();
    private volatile Method backup;

    public MethodHooker(String tag, Class<?> returnType) {
        this.tag = tag;
        this.returnType = returnType;
    }

    /** 追加一条动作（线程安全）。 */
    public void addAction(boolean callOriginal, boolean hasReturn, Object value) {
        actions.add(new Action(callOriginal, hasReturn, value));
    }

    /** 保存 LSPlant Hook() 返回的 backup 方法（静态方法，参数含 this 占位），供放行时调用。 */
    public void setBackup(Method backup) {
        this.backup = backup;
    }

    public Method getBackup() {
        return backup;
    }

    public List<Action> getActions() {
        return actions;
    }

    /** LSPlant 要求签名严格为 public Object callback_method(Object[] args)。 */
    public Object callback_method(Object[] args) throws Throwable {
        boolean invokeOriginal = false;
        Object override = null;
        boolean hasOverride = false;
        for (Action a : actions) {
            if (!a.callOriginal) {
                // 拦截：fixed value 已在 addAction 前按返回类型转换/补齐默认值
                return a.value;
            }
            invokeOriginal = true;
            if (a.hasReturn) {
                override = a.value;
                hasOverride = true;
            }
        }
        if (!invokeOriginal) {
            return defaultValue(returnType);
        }
        Method b = backup;
        Object result = null;
        if (b != null) {
            try {
                // LSPlant 生成的 backup 是静态方法：非静态原方法的 args[0] 即 this，直接整体传入
                result = b.invoke(null, args == null ? new Object[0] : args);
            } catch (InvocationTargetException e) {
                throw e.getCause() != null ? e.getCause() : e;
            }
        }
        return hasOverride ? override : result;
    }

    public String getTag() {
        return tag;
    }

    private static Object defaultValue(Class<?> t) {
        if (t == void.class) return null;
        if (t == boolean.class) return Boolean.FALSE;
        if (t == byte.class) return (byte) 0;
        if (t == char.class) return (char) 0;
        if (t == short.class) return (short) 0;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (t == float.class) return 0f;
        if (t == double.class) return 0d;
        return null;
    }
}
