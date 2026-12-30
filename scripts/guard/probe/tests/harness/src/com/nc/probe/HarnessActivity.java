package com.nc.probe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

/**
 * 真机测试壳 UI：计数卡片 + 23 项红黄绿卡片列表 + 复制全部日志按钮。
 *
 * 颜色：通过=绿，异常=红，未知=黄，错误=灰红。
 * 报告同时写入 <getExternalFilesDir>/probe_report.txt 与 logcat(NCProbe)。
 */
public class HarnessActivity extends Activity {
    private static final String TAG = "NCProbe";

    private TextView summaryView;
    private LinearLayout listView;
    private Button copyBtn;
    private String fullReport = "";

    private static final int C_GREEN = 0xFF2E7D32;
    private static final int C_GREEN_BG = 0xFFE8F5E9;
    private static final int C_RED = 0xFFC62828;
    private static final int C_RED_BG = 0xFFFFEBEE;
    private static final int C_YELLOW = 0xFFF9A825;
    private static final int C_YELLOW_BG = 0xFFFFF8E1;
    private static final int C_GRAY = 0xFF5D4037;
    private static final int C_GRAY_BG = 0xFFEFEBE9;
    private static final int C_BG = 0xFFF5F5F5;
    private static final int C_CARD = 0xFFFFFFFF;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        buildUi();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final ProbeResult[] results = runProbe();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        showResults(results);
                    }
                });
            }
        }, "nc-probe").start();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(C_BG);

        // 顶部标题区
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setPadding(dp(16), dp(16), dp(16), dp(8));

        TextView title = new TextView(this);
        title.setText("签名探针 · 检测报告");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        title.setTextColor(0xFF222222);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title);

        summaryView = new TextView(this);
        summaryView.setText("检测中…");
        summaryView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        summaryView.setTextColor(0xFF555555);
        summaryView.setPadding(0, dp(6), 0, 0);
        header.addView(summaryView);

        copyBtn = new Button(this);
        copyBtn.setText("复制全部日志");
        copyBtn.setAllCaps(false);
        copyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyAll();
            }
        });
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        blp.topMargin = dp(6);
        header.addView(copyBtn, blp);
        root.addView(header);

        ScrollView sv = new ScrollView(this);
        listView = new LinearLayout(this);
        listView.setOrientation(LinearLayout.VERTICAL);
        listView.setPadding(dp(12), dp(4), dp(12), dp(24));
        sv.addView(listView);
        root.addView(sv, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
    }

    private ProbeResult[] runProbe() {
        try {
            String expected = readAsset("expected.txt");
            String cert = "";
            String key = "";
            for (String line : expected.split("\n")) {
                if (line.startsWith("cert=")) cert = line.substring(5).trim();
                if (line.startsWith("key=")) key = line.substring(4).trim();
            }
            ProbeResult[] all = ProbeEngine.runAll(this, cert, key);
            ProbeEngine.Statistical st = ProbeEngine.summarize(all);
            StringBuilder sb = new StringBuilder();
            sb.append("签名探针 · 检测报告\n结果：通过 ").append(st.ok)
                    .append(" / 异常 ").append(st.mismatch)
                    .append(" / 未知 ").append(st.na)
                    .append(" / 错误 ").append(st.err).append('\n');
            for (int i = 1; i <= ProbeEngine.CHECK_COUNT; i++) {
                ProbeResult r = all[i];
                sb.append('\n').append(i).append(". ").append(r.title)
                        .append("\n  状态：").append(r.status).append("  ·  ").append(r.ms).append(" ms\n");
                if (r.value != null && !r.value.isEmpty()) sb.append("  取值：").append(r.value).append('\n');
                if (r.detail != null && !r.detail.isEmpty()) sb.append("  详情：").append(r.detail).append('\n');
            }
            fullReport = sb.toString();
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            File out = new File(dir, "probe_report.txt");
            FileOutputStream fos = new FileOutputStream(out);
            try {
                fos.write(fullReport.getBytes("UTF-8"));
            } finally {
                fos.close();
            }
            Log.i(TAG, "REPORT file=" + out.getAbsolutePath());
            Log.i(TAG, "SUMMARY ok=" + st.ok + " mismatch=" + st.mismatch
                    + " na=" + st.na + " err=" + st.err);
            return all;
        } catch (Throwable t) {
            fullReport = "Probe crashed: " + t;
            Log.e(TAG, "REPORT_ERR", t);
            return null;
        }
    }

    private void showResults(ProbeResult[] all) {
        listView.removeAllViews();
        if (all == null) {
            summaryView.setText("探针运行失败，点复制查看异常");
            addCard(0, "运行失败", "ERR", fullReport, 0);
            return;
        }
        ProbeEngine.Statistical st = ProbeEngine.summarize(all);
        summaryView.setText("通过 " + st.ok + "  ·  异常 " + st.mismatch
                + "  ·  未知 " + st.na + "  ·  错误 " + st.err
                + "  （共 " + st.total() + " 项）");
        for (int i = 1; i <= ProbeEngine.CHECK_COUNT; i++) {
            ProbeResult r = all[i];
            if (r == null) continue;
            addCard(i, r.title, r.status, buildDetail(r), r.ms);
        }
    }

    private String buildDetail(ProbeResult r) {
        StringBuilder sb = new StringBuilder();
        if (r.value != null && !r.value.isEmpty()) {
            sb.append(r.value);
        }
        if (r.detail != null && !r.detail.isEmpty()) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(r.detail);
        }
        return sb.toString();
    }

    private void addCard(int index, String title, String status, String detail, long ms) {
        int color;
        int bg;
        String label;
        if ("OK".equals(status)) {
            color = C_GREEN; bg = C_GREEN_BG; label = "通过";
        } else if ("MISMATCH".equals(status)) {
            color = C_RED; bg = C_RED_BG; label = "异常";
        } else if ("NA".equals(status)) {
            color = C_YELLOW; bg = C_YELLOW_BG; label = "未知";
        } else {
            color = C_GRAY; bg = C_GRAY_BG; label = "错误";
        }

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(C_CARD);
        cardBg.setCornerRadius(dp(10));
        cardBg.setStroke(dp(1), 0xFFE0E0E0);
        card.setBackground(cardBg);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        clp.bottomMargin = dp(10);
        // 左侧色条用背景内嵌? 用一个小 View 更直观
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        TextView head = new TextView(this);
        head.setText((index > 0 ? index + ". " : "") + title);
        head.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        head.setTextColor(0xFF222222);
        head.setTypeface(Typeface.DEFAULT_BOLD);
        row.addView(head, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView badge = new TextView(this);
        badge.setText(label + " " + status);
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        badge.setTextColor(Color.WHITE);
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(color);
        badgeBg.setCornerRadius(dp(20));
        badge.setBackground(badgeBg);
        badge.setPadding(dp(10), dp(3), dp(10), dp(3));
        row.addView(badge);
        card.addView(row);

        if (ms >= 0) {
            TextView time = new TextView(this);
            time.setText(ms + " ms");
            time.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            time.setTextColor(0xFF999999);
            time.setPadding(0, dp(2), 0, dp(4));
            card.addView(time);
        }

        if (detail != null && !detail.isEmpty()) {
            TextView body = new TextView(this);
            body.setText(detail);
            body.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            body.setTextColor(0xFF444444);
            body.setLineSpacing(dp(2), 1f);
            body.setTextIsSelectable(true);
            // 左侧竖条颜色的容器背景
            GradientDrawable lineBg = new GradientDrawable();
            lineBg.setColor(bg);
            lineBg.setCornerRadius(dp(6));
            body.setBackground(lineBg);
            body.setPadding(dp(8), dp(6), dp(8), dp(6));
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            blp.topMargin = dp(4);
            card.addView(body, blp);
        }
        listView.addView(card, clp);
    }

    private void copyAll() {
        if (fullReport == null || fullReport.isEmpty()) {
            Toast.makeText(this, "还没有报告", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("NCProbe", fullReport));
            Toast.makeText(this, "已复制全部日志", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, "剪贴板不可用", Toast.LENGTH_SHORT).show();
        }
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private String readAsset(String name) throws Exception {
        InputStream in = getAssets().open(name);
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] b = new byte[1024];
            int n;
            while ((n = in.read(b)) > 0) bos.write(b, 0, n);
            return new String(bos.toByteArray(), "UTF-8");
        } finally {
            in.close();
        }
    }
}
