package com.nc.javahook.demo;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.util.Log;

import com.nc.javahook.HookEngine;

/**
 * 演示用 ContentProvider：App 启动早期（Application.onCreate 之前）安装 javahook 规则。
 * 规则文件放在 assets/nc_javahook/hooks.json。
 */
public final class DemoProvider extends ContentProvider {
    private static final String TAG = "JavaHookDemo";

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        try {
            boolean ready = HookEngine.isReady();
            int installed = HookEngine.installAsset(ctx, "nc_javahook/hooks.json");
            boolean hooked = HookEngine.isHooked(ctx.getClassLoader(),
                    "android.os.Environment", "isExternalStorageManager", null);
            Log.i(TAG, "ready=" + ready + " installed=" + installed
                    + " hookCount=" + HookEngine.getHookCount() + " isHooked=" + hooked);
        } catch (Throwable t) {
            Log.e(TAG, "install hooks failed", t);
        }
        return true;
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) { return null; }
    @Override public String getType(Uri uri) { return null; }
    @Override public Uri insert(Uri uri, ContentValues values) { return null; }
    @Override public int delete(Uri uri, String selection, String[] selectionArgs) { return 0; }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) { return 0; }
}
