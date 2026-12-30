package com.nc.probe;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/**
 * 隔离进程探针服务。
 *
 * 真实使用时必须在被测 App 的 AndroidManifest.xml 中声明：
 *
 *   <service
 *       android:name="com.nc.probe.ProbeIsolatedService"
 *       android:isolatedProcess="true"
 *       android:exported="false" />
 *
 * 未声明时第 4/17 项会返回 NA（隔离进程方案不可用），不影响其它检查。
 * 事务码见 {@link ProbeIsolatedBinder}：2 = 隔离进程解析 APK，3 = 多进程 dex 状态哈希。
 */
public class ProbeIsolatedService extends Service {

    @Override
    public IBinder onBind(Intent intent) {
        return new ProbeIsolatedBinder(this);
    }
}
