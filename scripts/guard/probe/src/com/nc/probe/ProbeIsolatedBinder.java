package com.nc.probe;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * 隔离进程 Binder 实现 + 跨进程共享的 dex 状态哈希算法。
 *
 * 事务说明（客户端先 writeInterfaceToken(DESCRIPTOR)）：
 *   2: readString pkg, readString expectedPath
 *      → 返回 "uid=..;isolated=..;path=..;v1=..;v2=..;v3=..;err=.."
 *   3: readByteArray nonce, readString pkg
 *      → 返回 "uid=..;pid=..;isolated=..;elements=..;cookies=..;unstable=..;zero=..;hash=..[;err=..]"
 *
 * 第 17 项要求两端算出的 hash 一致，所以主进程和隔离进程都必须调用
 * {@link #computeDexState(Context, byte[])}，不要各写一份。
 */
public final class ProbeIsolatedBinder extends Binder {

    public static final String DESCRIPTOR = "com.nc.probe.ProbeIsolatedBinder";
    public static final int TRANSACT_PARSE_APK = 2;
    public static final int TRANSACT_DEX_STATE = 3;

    private final Context ctx;

    public ProbeIsolatedBinder(Context ctx) {
        Context app = null;
        try {
            app = ctx.getApplicationContext();
        } catch (Throwable ignored) {
        }
        this.ctx = app != null ? app : ctx;
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        try {
            if (code == TRANSACT_PARSE_APK) {
                data.enforceInterface(DESCRIPTOR);
                String pkg = data.readString();
                String expectedPath = data.readString();
                reply.writeNoException();
                reply.writeString(handleParseApk(pkg, expectedPath));
                return true;
            }
            if (code == TRANSACT_DEX_STATE) {
                data.enforceInterface(DESCRIPTOR);
                byte[] nonce = data.createByteArray();
                String pkg = data.readString();
                reply.writeNoException();
                reply.writeString(handleDexState(nonce, pkg));
                return true;
            }
        } catch (Throwable t) {
            try {
                reply.writeNoException();
                reply.writeString("err=" + sanitize(t.getClass().getSimpleName()
                        + (t.getMessage() == null ? "" : ": " + t.getMessage())));
                return true;
            } catch (Throwable ignored) {
            }
        }
        return super.onTransact(code, data, reply, flags);
    }

    private String handleParseApk(String pkg, String expectedPath) {
        StringBuilder sb = new StringBuilder();
        sb.append("uid=").append(Process.myUid());
        sb.append(";isolated=").append(isIsolatedSafe());
        String path = "";
        String v1 = "";
        String v2 = "";
        String v3 = "";
        String fdlink = "";
        String err = "";
        try {
            path = ctx.getApplicationInfo().sourceDir;
            android.os.ParcelFileDescriptor pfd = null;
            try {
                pfd = android.os.ParcelFileDescriptor.open(
                        new File(path), android.os.ParcelFileDescriptor.MODE_READ_ONLY);
                int fd = pfd.getFd();
                fdlink = android.system.Os.readlink("/proc/self/fd/" + fd);
                if (fdlink == null) fdlink = "";
            } catch (Throwable t) {
                fdlink = "readlink-failed:" + t.getClass().getSimpleName();
            } finally {
                if (pfd != null) try { pfd.close(); } catch (Throwable ignored) {}
            }
            ProbeUtil.ApkCerts c = ProbeUtil.parseApk(path);
            if (c.v1 != null) v1 = c.v1;
            if (c.v2 != null) v2 = c.v2;
            if (c.v3 != null) v3 = c.v3;
            if (!c.errors.isEmpty()) {
                StringBuilder es = new StringBuilder();
                for (int i = 0; i < c.errors.size(); i++) {
                    if (i > 0) es.append("|");
                    es.append(c.errors.get(i));
                }
                err = es.toString();
            }
        } catch (Throwable t) {
            err = t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ": " + t.getMessage());
        }
        sb.append(";path=").append(sanitize(path));
        sb.append(";fdlink=").append(sanitize(fdlink));
        sb.append(";v1=").append(v1);
        sb.append(";v2=").append(v2);
        sb.append(";v3=").append(v3);
        sb.append(";err=").append(sanitize(err));
        return sb.toString();
    }

    private String handleDexState(byte[] nonce, String pkg) {
        StringBuilder sb = new StringBuilder();
        sb.append("uid=").append(Process.myUid());
        sb.append(";pid=").append(Process.myPid());
        sb.append(";isolated=").append(isIsolatedSafe());
        StateInfo st = computeDexState(ctx, nonce);
        sb.append(";elements=").append(st.elements);
        sb.append(";cookies=").append(st.cookies);
        sb.append(";unstable=").append(st.unstable);
        sb.append(";zero=").append(st.zero);
        sb.append(";hash=").append(st.hash == null ? "" : st.hash);
        if (st.err != null && !st.err.isEmpty()) {
            sb.append(";err=").append(sanitize(st.err));
        }
        return sb.toString();
    }

    private static boolean isIsolatedSafe() {
        try {
            return Process.isIsolated();
        } catch (Throwable t) {
            return false;
        }
    }

    private static String sanitize(String s) {
        if (s == null) return "";
        return s.replace(';', ',').replace('\n', ' ').replace('\r', ' ');
    }

    /** 解析 "k=v;k2=v2"（value 里可含 '='，按第一个 '=' 切）。 */
    public static Map<String, String> parseKv(String s) {
        Map<String, String> out = new HashMap<>();
        if (s == null) return out;
        String[] parts = s.split(";");
        for (String p : parts) {
            if (p == null || p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (eq <= 0) continue;
            out.put(p.substring(0, eq), p.substring(eq + 1));
        }
        return out;
    }

    /** 隔离服务绑定时使用的 ServiceConnection（8 秒超时）。 */
    public static final class Bind implements ServiceConnection {
        private final CountDownLatch latch = new CountDownLatch(1);
        public volatile IBinder binder;
        public volatile Throwable error;

        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            binder = service;
            latch.countDown();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            latch.countDown();
        }

        @Override
        public void onBindingDied(ComponentName name) {
            latch.countDown();
        }

        @Override
        public void onNullBinding(ComponentName name) {
            latch.countDown();
        }

        public IBinder await(long timeoutMs) throws Exception {
            if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                throw new TimeoutException("隔离服务绑定超时");
            }
            if (binder == null) {
                if (error != null) throw new IllegalStateException(error);
                throw new IllegalStateException("隔离服务返回空 binder");
            }
            return binder;
        }
    }

    // ───────────────────── 跨进程一致的 dex 状态算法 ─────────────────────

    public static final class StateInfo {
        public int elements;
        public int cookies;
        public int unstable;
        public int zero;
        public String hash;
        public String err;
        public List<String> paths = new ArrayList<>();
    }

    /**
     * 在主进程/隔离进程都用这一份算法：
     *   hash = sha256(nonce || '\n' || sorted(dexElement path) joined by '\n')
     * paths 排序后与进程无关（native cookie 是进程内指针，不参与 hash）。
     */
    public static StateInfo computeDexState(Context ctx, byte[] nonce) {
        StateInfo st = new StateInfo();
        try {
            ClassLoader cl = null;
            if (ctx != null) {
                try {
                    cl = ctx.getClassLoader();
                } catch (Throwable ignored) {
                }
            }
            if (cl == null) cl = ProbeIsolatedBinder.class.getClassLoader();
            if (cl == null) {
                st.err = "classloader=null";
                return st;
            }
            Object pathList = getField(cl, "pathList");
            if (pathList == null) {
                st.err = "pathList=null";
                return st;
            }
            Object elements = getField(pathList, "dexElements");
            if (elements == null || !elements.getClass().isArray()) {
                st.err = "dexElements=null";
                return st;
            }
            int n = Array.getLength(elements);
            st.elements = n;
            List<String> paths = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                Object el;
                try {
                    el = Array.get(elements, i);
                } catch (Throwable t) {
                    el = null;
                }
                String p = dexPath(el);
                paths.add(p == null ? "" : p);
                Object c1 = findCookie(el);
                if (c1 != null) {
                    st.cookies++;
                    if (isZeroCookie(c1)) st.zero++;
                    Object c2 = findCookie(el);
                    if (!cookieStr(c1).equals(cookieStr(c2))) st.unstable++;
                }
            }
            Collections.sort(paths);
            st.paths = paths;

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            if (nonce != null) bos.write(nonce);
            bos.write('\n');
            for (String p : paths) {
                // 与签名探针原版一致：路径之外还要带上文件元数据
                // （size/mtime）—— IO 重定向会让主进程 stat 读到 origin.apk
                // 而隔离进程读到真实 base.apk，这里就是分叉点。
                String meta = "";
                try {
                    File f = new File(p);
                    meta = "|" + f.length() + "|" + f.lastModified();
                } catch (Throwable ignored) {
                }
                bos.write((p + meta).getBytes("UTF-8"));
                bos.write('\n');
            }
            st.hash = ProbeUtil.sha256Hex(bos.toByteArray());
            if (st.hash == null) st.err = "sha256=null";
        } catch (Throwable t) {
            st.err = t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ": " + t.getMessage());
        }
        return st;
    }

    private static Object getField(Object obj, String name) {
        if (obj == null) return null;
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            } catch (Throwable ignored) {
            }
            c = c.getSuperclass();
        }
        return null;
    }

    private static String dexPath(Object element) {
        if (element == null) return null;
        try {
            Object p = getField(element, "path");
            if (p instanceof String) return (String) p;
        } catch (Throwable ignored) {
        }
        Object dexFile = getField(element, "dexFile");
        if (dexFile == null) return null;
        try {
            Method m = dexFile.getClass().getMethod("getName");
            m.setAccessible(true);
            Object r = m.invoke(dexFile);
            if (r instanceof String) return (String) r;
        } catch (Throwable ignored) {
        }
        Object fn = getField(dexFile, "mFileName");
        if (fn instanceof String) return (String) fn;
        Object p = getField(dexFile, "path");
        if (p instanceof String) return (String) p;
        return null;
    }

    private static Object findCookie(Object element) {
        if (element == null) return null;
        Object v = getField(element, "cookie");
        if (v != null) return v;
        Object dexFile = getField(element, "dexFile");
        if (dexFile == null) return null;
        v = getField(dexFile, "mCookie");
        if (v != null) return v;
        v = getField(dexFile, "cookie");
        if (v != null) return v;
        try {
            Method m = dexFile.getClass().getMethod("getCookie");
            m.setAccessible(true);
            return m.invoke(dexFile);
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean isZeroCookie(Object c) {
        if (c == null) return true;
        if (c instanceof Number) return ((Number) c).longValue() == 0L;
        if (c.getClass().isArray()) {
            if (Array.getLength(c) == 0) return true;
            if (Array.getLength(c) == 1) {
                Object only = Array.get(c, 0);
                return only instanceof Number && ((Number) only).longValue() == 0L;
            }
        }
        return false;
    }

    private static String cookieStr(Object c) {
        if (c == null) return "null";
        if (c.getClass().isArray()) {
            try {
                if (c instanceof Object[]) return Arrays.deepToString((Object[]) c);
                int n = Array.getLength(c);
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < n; i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(Array.get(c, i));
                }
                return sb.append(']').toString();
            } catch (Throwable ignored) {
            }
        }
        return String.valueOf(c);
    }
}
