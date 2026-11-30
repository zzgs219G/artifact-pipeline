/*
 * MainActivity.java — 探针 App 的 LAUNCHER activity。
 *
 * 只为让 `am start` / monkey 能把进程拉起来（Application.onCreate 里跑测量）。
 * 无 UI、无逻辑 —— 别往里加东西。
 */
package com.nc.probe;

import android.app.Activity;
import android.os.Bundle;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
    }
}