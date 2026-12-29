package com.nc.javahook;

import android.content.Context;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;

/**
 * 独立的 Java 方法 Hook 引擎（基于 LSPlant，不依赖 Xposed / root / Frida）。
 *
 * 用法一（编程式）：
 * <pre>
 * HookEngine.hook(loader, "android.app.Dialog", "show", new Class[0], null); // 拦截弹窗
 * HookEngine.hook(loader, "com.foo.Bar", "isVip", new Class[0], Boolean.FALSE); // 恒 false
 * </pre>
 *
 * 用法二（配置式，与 cloudinject 对接）：
 * <pre>
 * HookEngine.installHooks(loader, "{\"hooks\":[{\"class\":\"android.app.Dialog\",\"method\":\"show\"}]}");
 * HookEngine.installAsset(ctx, "nc_javahook/hooks.json");
 * </pre>
 *
 * 规则字段：
 *   class   必填，完整类名；
 *   method  必填，方法名；
 *   params  可选，参数类型数组（省略时优先找无参同名方法）；
 *   return  可选，固定返回值；省略 = 跳过原方法并按返回类型给默认值（void→null，boolean→false，数字→0）。
 *
 * 注意：
 * - 本 dex 应放在目标 App 的 classloader（追加 classesN.dex 或同 loader）里，
 *   这样 LSPlant 生成的 stub 才能看到目标类；
 * - 只改方法运行时行为，不修改原 APK 的 smali/dex；
 * - 目标方法必须真的被调用，若被 ART 内联/编译期常量化则可能 hook 不到（可配 Deoptimize 扩展）。
 */
public final class HookEngine {
    private static final String TAG = "JavaHook";

    static {
        System.loadLibrary("javahook");
    }

    private static native boolean nativeIsReady();

    private static native Method nativeHook(Method target, Object hooker, Method callback);

    private HookEngine() {
    }

    public static boolean isReady() {
        try {
            return nativeIsReady();
        } catch (Throwable t) {
            Log.e(TAG, "nativeIsReady 失败", t);
            return false;
        }
    }

    /** 拦截/替换一个方法：returnValue 为 null 时按返回类型取默认值（void→null / boolean→false / 数字→0）。 */
    public static boolean hook(ClassLoader loader, String className, String methodName,
                               Class<?>[] paramTypes, Object returnValue) {
        if (!isReady()) {
            Log.e(TAG, "LSPlant 未就绪，无法 hook " + className + "." + methodName);
            return false;
        }
        try {
            Class<?> cls = Class.forName(className, false, loader);
            Method target = resolveMethod(cls, methodName, paramTypes);
            if (target == null) {
                Log.e(TAG, "找不到方法: " + className + "." + methodName);
                return false;
            }
            target.setAccessible(true);
            Object ret = returnValue != null ? coerceValue(target.getReturnType(), returnValue)
                    : defaultValue(target.getReturnType());
            MethodHooker hooker = new MethodHooker(className + "." + methodName, ret);
            Method callback = MethodHooker.class.getDeclaredMethod("callback_method", Object[].class);
            Method backup = nativeHook(target, hooker, callback);
            if (backup != null) {
                Log.i(TAG, "已 hook " + className + "." + methodName + " → " + (ret == null ? "skip" : ret));
                return true;
            }
            Log.e(TAG, "LSPlant Hook 失败: " + className + "." + methodName);
            return false;
        } catch (Throwable t) {
            Log.e(TAG, "hook 异常: " + className + "." + methodName, t);
            return false;
        }
    }

    /** 解析 JSON 规则并批量安装，返回成功条数。 */
    public static int installHooks(ClassLoader loader, String json) {
        int ok = 0;
        try {
            JSONObject root = new JSONObject(json);
            JSONArray hooks = root.optJSONArray("hooks");
            if (hooks == null) return 0;
            for (int i = 0; i < hooks.length(); i++) {
                JSONObject h = hooks.optJSONObject(i);
                if (h == null) continue;
                String cls = h.optString("class", "");
                String method = h.optString("method", "");
                if (cls.isEmpty() || method.isEmpty()) {
                    Log.e(TAG, "规则 #" + i + " 缺 class/method，跳过");
                    continue;
                }
                Class<?>[] params = parseParams(loader, h.optJSONArray("params"));
                Object ret = h.has("return") ? h.opt("return") : null;
                if (ret == JSONObject.NULL) ret = null;
                if (hook(loader, cls, method, params, ret)) ok++;
            }
        } catch (Throwable t) {
            Log.e(TAG, "解析 hooks JSON 失败", t);
        }
        return ok;
    }

    /** 从 assets 读取 JSON 并安装（如 assets/nc_javahook/hooks.json）。 */
    public static int installAsset(Context ctx, String assetPath) {
        try {
            InputStream in = ctx.getAssets().open(assetPath);
            try {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
                return installHooks(ctx.getClassLoader(), new String(bos.toByteArray(), "UTF-8"));
            } finally {
                in.close();
            }
        } catch (Throwable t) {
            Log.e(TAG, "读取 asset 失败: " + assetPath, t);
            return 0;
        }
    }

    // ── 内部工具 ─────────────────────────────────────────────

    private static Method resolveMethod(Class<?> cls, String name, Class<?>[] params) throws NoSuchMethodException {
        if (params != null) {
            for (Class<?> c = cls; c != null; c = c.getSuperclass()) {
                try {
                    return c.getDeclaredMethod(name, params);
                } catch (NoSuchMethodException ignored) {
                }
            }
            throw new NoSuchMethodException(cls.getName() + "." + name + "(" + params.length + " params)");
        }
        // 未给参数类型：优先无参，其次唯一同名方法
        Method only = null;
        for (Class<?> c = cls; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (!m.getName().equals(name)) continue;
                if (m.getParameterTypes().length == 0) return m;
                if (only == null) only = m;
            }
            if (only != null) return only;
        }
        return null;
    }

    private static Class<?>[] parseParams(ClassLoader loader, JSONArray arr) throws ClassNotFoundException {
        if (arr == null) return null;
        Class<?>[] out = new Class<?>[arr.length()];
        for (int i = 0; i < arr.length(); i++) {
            String s = arr.optString(i, "").trim();
            out[i] = parseType(loader, s);
        }
        return out;
    }

    private static Class<?> parseType(ClassLoader loader, String s) throws ClassNotFoundException {
        if (s.endsWith("[]")) {
            Class<?> comp = parseType(loader, s.substring(0, s.length() - 2));
            return java.lang.reflect.Array.newInstance(comp, 0).getClass();
        }
        switch (s) {
            case "boolean": return boolean.class;
            case "byte": return byte.class;
            case "char": return char.class;
            case "short": return short.class;
            case "int": return int.class;
            case "long": return long.class;
            case "float": return float.class;
            case "double": return double.class;
            case "void": return void.class;
            default: return Class.forName(s, false, loader);
        }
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

    private static Object coerceValue(Class<?> t, Object v) {
        if (t == boolean.class || t == Boolean.class) {
            return v instanceof Boolean ? v : Boolean.parseBoolean(String.valueOf(v));
        }
        if (t == byte.class || t == Byte.class) return v instanceof Number ? ((Number) v).byteValue() : Byte.parseByte(String.valueOf(v));
        if (t == short.class || t == Short.class) return v instanceof Number ? ((Number) v).shortValue() : Short.parseShort(String.valueOf(v));
        if (t == int.class || t == Integer.class) return v instanceof Number ? ((Number) v).intValue() : Integer.parseInt(String.valueOf(v));
        if (t == long.class || t == Long.class) return v instanceof Number ? ((Number) v).longValue() : Long.parseLong(String.valueOf(v));
        if (t == float.class || t == Float.class) return v instanceof Number ? ((Number) v).floatValue() : Float.parseFloat(String.valueOf(v));
        if (t == double.class || t == Double.class) return v instanceof Number ? ((Number) v).doubleValue() : Double.parseDouble(String.valueOf(v));
        if (t == char.class || t == Character.class) {
            String s = String.valueOf(v);
            return s.isEmpty() ? (char) 0 : s.charAt(0);
        }
        return v;
    }
}
