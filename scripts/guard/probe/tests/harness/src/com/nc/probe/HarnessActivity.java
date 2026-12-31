package com.nc.probe;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/**
 * 真机测试壳 UI（2026-12-31 重做）：渐变头部 + 四项统计 + 筛选 chips +
 * 紧凑卡片列表；点击卡片弹窗查看/复制完整详情。
 *
 * 报告格式与旧版完全一致（复制全部日志 / probe_report.txt 不受影响）。
 */
public class HarnessActivity extends Activity {
    private static final String TAG = "NCProbe";

    private static final int C_BG = 0xFFF4F6FB;
    private static final int C_CARD = 0xFFFFFFFF;
    private static final int C_TEXT = 0xFF111827;
    private static final int C_SUB = 0xFF6B7280;
    private static final int C_BORDER = 0xFFE5E7EB;
    private static final int C_PRIMARY = 0xFF2563EB;
    private static final int C_PRIMARY_END = 0xFF4F46E5;
    private static final int C_GREEN = 0xFF16A34A;
    private static final int C_GREEN_BG = 0xFFECFDF3;
    private static final int C_RED = 0xFFDC2626;
    private static final int C_RED_BG = 0xFFFEF2F2;
    private static final int C_AMBER = 0xFFD97706;
    private static final int C_AMBER_BG = 0xFFFFFBEB;
    private static final int C_SLATE = 0xFF64748B;
    private static final int C_SLATE_BG = 0xFFF1F5F9;

    private LinearLayout listView;
    private LinearLayout filterChips;
    private ProgressBar progressBar;
    private TextView subtitleView;
    private TextView sigBadgeView;
    private TextView sigExpectedView;
    private TextView rerunBtn;
    private final TextView[] countViews = new TextView[4];
    private final TextView[] chipViews = new TextView[5];

    private ProbeResult[] results;
    private String filter = "ALL";
    private boolean running = false;
    private String fullReport = "";

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Window w = getWindow();
        w.setStatusBarColor(C_PRIMARY);
        w.setNavigationBarColor(C_BG);
        buildUi();
        startProbe();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(C_BG);

        // ── 渐变头部 ───────────────────────────────────────────
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setPadding(dp(18), dp(18), dp(18), dp(16));
        GradientDrawable heroBg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{C_PRIMARY, C_PRIMARY_END});
        heroBg.setCornerRadii(new float[]{
                0, 0, 0, 0,
                dp(24), dp(24), dp(24), dp(24)});
        header.setBackground(heroBg);

        TextView title = new TextView(this);
        title.setText("签名探针");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        title.setTextColor(Color.WHITE);
        title.setTypeface(Typeface.create("sans-serif-black", Typeface.BOLD));
        header.addView(title);

        subtitleView = new TextView(this);
        subtitleView.setText("23 项运行时签名 / 完整性检测");
        subtitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        subtitleView.setTextColor(0xFFDBEAFE);
        subtitleView.setPadding(0, dp(2), 0, dp(12));
        header.addView(subtitleView);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        btnRow.setGravity(Gravity.CENTER_VERTICAL);

        rerunBtn = makePillButton("重新检测", 0x22FFFFFF, Color.WHITE);
        rerunBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startProbe();
            }
        });
        btnRow.addView(rerunBtn);

        TextView copyBtn = makePillButton("复制全部日志", Color.WHITE, C_PRIMARY);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyAll();
            }
        });
        LinearLayout.LayoutParams copyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        copyLp.leftMargin = dp(8);
        btnRow.addView(copyBtn, copyLp);
        header.addView(btnRow);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setIndeterminate(true);
        progressBar.setProgressTintList(ColorStateList.valueOf(Color.WHITE));
        LinearLayout.LayoutParams probLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(3));
        probLp.topMargin = dp(12);
        header.addView(progressBar, probLp);

        // 四项统计（也可点击筛选）
        LinearLayout stats = new LinearLayout(this);
        stats.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams statsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        statsLp.topMargin = dp(14);
        header.addView(stats, statsLp);
        String[] labels = {"通过", "异常", "未知", "错误"};
        String[] keys = {"OK", "MISMATCH", "NA", "ERR"};
        for (int i = 0; i < 4; i++) {
            final String key = keys[i];
            LinearLayout box = new LinearLayout(this);
            box.setOrientation(LinearLayout.VERTICAL);
            box.setGravity(Gravity.CENTER);
            box.setPadding(dp(4), dp(8), dp(4), dp(8));
            GradientDrawable boxBg = new GradientDrawable();
            boxBg.setColor(0x26FFFFFF);
            boxBg.setCornerRadius(dp(12));
            box.setBackground(boxBg);
            box.setClickable(true);
            box.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    filter = key;
                    rebuildList();
                }
            });
            LinearLayout.LayoutParams boxLp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) boxLp.leftMargin = dp(6);

            TextView num = new TextView(this);
            num.setText("—");
            num.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21);
            num.setTextColor(Color.WHITE);
            num.setTypeface(Typeface.DEFAULT_BOLD);
            num.setGravity(Gravity.CENTER);
            countViews[i] = num;
            box.addView(num);

            TextView lab = new TextView(this);
            lab.setText(labels[i]);
            lab.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            lab.setTextColor(0xFFCBD5E1);
            lab.setGravity(Gravity.CENTER);
            box.addView(lab);
            stats.addView(box, boxLp);
        }
        root.addView(header);

        // 当前安装包签名卡片：打开即见「原签名 xxxx…」/「陌生签名 xxxx…」
        root.addView(buildSignatureBanner());

        // ── 筛选 chips ────────────────────────────────────────
        LinearLayout filterRow = new LinearLayout(this);
        filterRow.setOrientation(LinearLayout.HORIZONTAL);
        filterRow.setGravity(Gravity.CENTER_VERTICAL);
        filterRow.setPadding(dp(12), dp(10), dp(12), dp(4));

        HorizontalScrollView hsv = new HorizontalScrollView(this);
        hsv.setHorizontalScrollBarEnabled(false);
        filterChips = new LinearLayout(this);
        filterChips.setOrientation(LinearLayout.HORIZONTAL);
        hsv.addView(filterChips);
        filterRow.addView(hsv, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        String[] chipTexts = {"全部", "通过", "异常", "未知", "错误"};
        String[] chipKeys = {"ALL", "OK", "MISMATCH", "NA", "ERR"};
        for (int i = 0; i < 5; i++) {
            TextView chip = new TextView(this);
            chip.setText(chipTexts[i]);
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            chip.setPadding(dp(12), dp(6), dp(12), dp(6));
            final String key = chipKeys[i];
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    filter = key;
                    rebuildList();
                }
            });
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i > 0) clp.leftMargin = dp(6);
            filterChips.addView(chip, clp);
            chipViews[i] = chip;
        }
        root.addView(filterRow);

        // ── 列表 ───────────────────────────────────────────────
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setClipToPadding(false);
        listView = new LinearLayout(this);
        listView.setOrientation(LinearLayout.VERTICAL);
        listView.setPadding(dp(12), dp(4), dp(12), dp(24));
        sv.addView(listView, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(sv, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
        updateChipStyles();
    }

    private TextView makePillButton(String text, int bgColor, int textColor) {
        TextView b = new TextView(this);
        b.setText(text);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setTextColor(textColor);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setPadding(dp(14), dp(8), dp(14), dp(8));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(bgColor);
        bg.setCornerRadius(dp(20));
        b.setBackground(bg);
        b.setClickable(true);
        b.setFocusable(true);
        return b;
    }

    private View buildSignatureBanner() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(C_CARD);
        bg.setCornerRadius(dp(14));
        bg.setStroke(dp(1), C_BORDER);
        box.setBackground(bg);
        box.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(12), dp(10), dp(12), 0);
        box.setLayoutParams(lp);

        TextView cap = new TextView(this);
        cap.setText("当前安装包签名");
        cap.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        cap.setTextColor(C_SUB);
        box.addView(cap);

        sigBadgeView = new TextView(this);
        sigBadgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 19);
        sigBadgeView.setTypeface(Typeface.create("sans-serif-black", Typeface.BOLD));
        sigBadgeView.setPadding(0, dp(2), 0, 0);
        box.addView(sigBadgeView);

        sigExpectedView = new TextView(this);
        sigExpectedView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        sigExpectedView.setTextColor(C_SUB);
        sigExpectedView.setPadding(0, dp(2), 0, 0);
        box.addView(sigExpectedView);

        refreshSignatureBanner();
        return box;
    }

    /** 刷新顶部签名卡片：实际安装证书指纹 vs assets/expected.txt 原证书。 */
    private void refreshSignatureBanner() {
        if (sigBadgeView == null) return;
        String expected = readExpectedCert();
        String[] actuals = readInstalledCertFps();
        String expShort = shortFp(expected);
        if (actuals.length == 0) {
            sigBadgeView.setText("签名读取失败");
            sigBadgeView.setTextColor(C_AMBER);
            sigExpectedView.setText(expShort.isEmpty() ? "" : ("预期原签名：" + expShort + "…"));
            return;
        }
        String actual = actuals[0];
        if (expected.isEmpty()) {
            sigBadgeView.setText("陌生签名 " + shortFp(actual) + "…");
            sigBadgeView.setTextColor(C_RED);
            sigExpectedView.setText("未找到预期原签名（assets/expected.txt）");
            return;
        }
        boolean match = actual.equalsIgnoreCase(expected);
        if (match) {
            sigBadgeView.setText("原签名 " + shortFp(actual) + "…");
            sigBadgeView.setTextColor(C_GREEN);
        } else {
            sigBadgeView.setText("陌生签名 " + shortFp(actual) + "…");
            sigBadgeView.setTextColor(C_RED);
        }
        String line = "预期原签名：" + expShort + "…";
        if (actuals.length > 1) line += "  ·  当前包共 " + actuals.length + " 个签名者";
        sigExpectedView.setText(line);
    }

    private String readExpectedCert() {
        try {
            String txt = readAsset("expected.txt");
            for (String line : txt.split("\n")) {
                if (line.startsWith("cert=")) return line.substring(5).trim();
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    /** 读取当前安装包真实签名证书（SHA-256 大写 hex，可能多个签名者）。 */
    private String[] readInstalledCertFps() {
        try {
            PackageManager pm = getPackageManager();
            Signature[] sigs = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo pi = pm.getPackageInfo(getPackageName(),
                        PackageManager.GET_SIGNING_CERTIFICATES);
                SigningInfo si = pi == null ? null : pi.signingInfo;
                if (si != null) {
                    sigs = si.getApkContentsSigners();
                    if (sigs == null || sigs.length == 0) {
                        sigs = si.getSigningCertificateHistory();
                    }
                }
            } else {
                PackageInfo pi = pm.getPackageInfo(getPackageName(),
                        PackageManager.GET_SIGNATURES);
                sigs = pi == null ? null : pi.signatures;
            }
            if (sigs == null || sigs.length == 0) return new String[0];
            String[] out = new String[sigs.length];
            for (int i = 0; i < sigs.length; i++) {
                out[i] = sha256Hex(sigs[i].toByteArray());
            }
            return out;
        } catch (Throwable t) {
            Log.w(TAG, "读取安装包签名失败", t);
            return new String[0];
        }
    }

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(data);
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString().toUpperCase();
    }

    private static String shortFp(String fp) {
        if (fp == null) return "";
        String s = fp.trim().toUpperCase();
        return s.length() <= 8 ? s : s.substring(0, 8);
    }

    private void startProbe() {
        if (running) return;
        running = true;
        filter = "ALL";
        results = null;
        subtitleView.setText("正在检测 23 项…");
        progressBar.setVisibility(View.VISIBLE);
        rerunBtn.setAlpha(0.45f);
        rerunBtn.setEnabled(false);
        for (int i = 0; i < 4; i++) countViews[i].setText("—");
        updateChipStyles();
        listView.removeAllViews();
        TextView loading = new TextView(this);
        loading.setText("检测中，请稍候…");
        loading.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        loading.setTextColor(C_SUB);
        loading.setGravity(Gravity.CENTER);
        loading.setPadding(0, dp(48), 0, 0);
        listView.addView(loading);

        new Thread(new Runnable() {
            @Override
            public void run() {
                final ProbeResult[] out = runProbe();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        running = false;
                        progressBar.setVisibility(View.GONE);
                        rerunBtn.setAlpha(1f);
                        rerunBtn.setEnabled(true);
                        subtitleView.setText("23 项运行时签名 / 完整性检测");
                        results = out;
                        showResults(out);
                    }
                });
            }
        }, "nc-probe").start();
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
                        .append("\n  状态：").append(r.status)
                        .append("  ·  ").append(r.ms).append(" ms\n");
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
        if (all == null) {
            listView.removeAllViews();
            TextView fail = new TextView(this);
            fail.setText("探针运行失败，点「复制全部日志」查看异常");
            fail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            fail.setTextColor(C_RED);
            fail.setGravity(Gravity.CENTER);
            fail.setPadding(0, dp(48), 0, 0);
            listView.addView(fail);
            return;
        }
        ProbeEngine.Statistical st = ProbeEngine.summarize(all);
        countViews[0].setText(String.valueOf(st.ok));
        countViews[1].setText(String.valueOf(st.mismatch));
        countViews[2].setText(String.valueOf(st.na));
        countViews[3].setText(String.valueOf(st.err));
        rebuildList();
    }

    private void rebuildList() {
        if (results == null) return;
        listView.removeAllViews();
        ProbeEngine.Statistical st = ProbeEngine.summarize(results);
        setChipText(0, "全部 " + st.total());
        setChipText(1, "通过 " + st.ok);
        setChipText(2, "异常 " + st.mismatch);
        setChipText(3, "未知 " + st.na);
        setChipText(4, "错误 " + st.err);
        updateChipStyles();

        int shown = 0;
        for (int i = 1; i <= ProbeEngine.CHECK_COUNT; i++) {
            ProbeResult r = results[i];
            if (r == null || !matchesFilter(r.status)) continue;
            listView.addView(buildCard(i, r));
            shown++;
        }
        if (shown == 0) {
            TextView empty = new TextView(this);
            empty.setText("没有符合条件的检测项");
            empty.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            empty.setTextColor(C_SUB);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(0, dp(48), 0, 0);
            listView.addView(empty);
        }
    }

    private boolean matchesFilter(String status) {
        if ("ALL".equals(filter)) return true;
        if ("ERR".equals(filter)) {
            return !ProbeUtil.OK.equals(status)
                    && !ProbeUtil.MISMATCH.equals(status)
                    && !ProbeUtil.NA.equals(status);
        }
        return filter.equals(status);
    }

    private void setChipText(int idx, String text) {
        chipViews[idx].setText(text);
    }

    private void updateChipStyles() {
        String[] keys = {"ALL", "OK", "MISMATCH", "NA", "ERR"};
        for (int i = 0; i < chipViews.length; i++) {
            TextView chip = chipViews[i];
            boolean active = keys[i].equals(filter);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(dp(18));
            if (active) {
                bg.setColor(C_PRIMARY);
                chip.setTextColor(Color.WHITE);
                chip.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            } else {
                bg.setColor(C_CARD);
                bg.setStroke(dp(1), C_BORDER);
                chip.setTextColor(0xFF475569);
                chip.setTypeface(Typeface.DEFAULT);
            }
            chip.setBackground(bg);
        }
    }

    private View buildCard(final int index, final ProbeResult r) {
        final int color;
        final int bg;
        final String label;
        if (ProbeUtil.OK.equals(r.status)) {
            color = C_GREEN; bg = C_GREEN_BG; label = "通过";
        } else if (ProbeUtil.MISMATCH.equals(r.status)) {
            color = C_RED; bg = C_RED_BG; label = "异常";
        } else if (ProbeUtil.NA.equals(r.status)) {
            color = C_AMBER; bg = C_AMBER_BG; label = "未知";
        } else {
            color = C_SLATE; bg = C_SLATE_BG; label = "错误";
        }

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(C_CARD);
        cardBg.setCornerRadius(dp(14));
        cardBg.setStroke(dp(1), C_BORDER);
        card.setBackground(cardBg);
        card.setElevation(dp(1));
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        clp.bottomMargin = dp(8);

        TextView num = new TextView(this);
        num.setText(String.valueOf(index));
        num.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        num.setTextColor(color);
        num.setTypeface(Typeface.DEFAULT_BOLD);
        num.setGravity(Gravity.CENTER);
        GradientDrawable numBg = new GradientDrawable();
        numBg.setColor(bg);
        numBg.setCornerRadius(dp(16));
        num.setBackground(numBg);
        card.addView(num, new LinearLayout.LayoutParams(dp(32), dp(32)));

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams tclp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tclp.leftMargin = dp(10);
        card.addView(titleCol, tclp);

        TextView title = new TextView(this);
        title.setText(r.title);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        title.setTextColor(C_TEXT);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        titleCol.addView(title);

        TextView meta = new TextView(this);
        meta.setText(label + " · " + r.status + " · " + r.ms + " ms");
        meta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        meta.setTextColor(C_SUB);
        meta.setPadding(0, dp(2), 0, 0);
        titleCol.addView(meta);

        TextView badge = new TextView(this);
        badge.setText(label);
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        badge.setTextColor(Color.WHITE);
        badge.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(color);
        badgeBg.setCornerRadius(dp(14));
        badge.setBackground(badgeBg);
        badge.setPadding(dp(9), dp(3), dp(9), dp(3));
        card.addView(badge);

        card.setClickable(true);
        card.setFocusable(true);
        card.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showDetailDialog(index, r, color, bg, label);
            }
        });
        card.setOnLongClickListener(new View.OnLongClickListener() {
            @Override
            public boolean onLongClick(View v) {
                copyItem(index, r);
                return true;
            }
        });
        return card;
    }

    /** 点击卡片弹出的详情弹窗：可滚动、可选中、复制本项。 */
    private void showDetailDialog(int index, ProbeResult r, int color, int bg, String label) {
        final Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(18), dp(20), dp(16));
        GradientDrawable rootBg = new GradientDrawable();
        rootBg.setColor(C_CARD);
        rootBg.setCornerRadius(dp(20));
        root.setBackground(rootBg);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView num = new TextView(this);
        num.setText(String.valueOf(index));
        num.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        num.setTextColor(color);
        num.setTypeface(Typeface.DEFAULT_BOLD);
        num.setGravity(Gravity.CENTER);
        GradientDrawable numBg = new GradientDrawable();
        numBg.setColor(bg);
        numBg.setCornerRadius(dp(18));
        num.setBackground(numBg);
        header.addView(num, new LinearLayout.LayoutParams(dp(36), dp(36)));

        TextView title = new TextView(this);
        title.setText(r.title);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTextColor(C_TEXT);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tlp.leftMargin = dp(10);
        header.addView(title, tlp);

        TextView badge = new TextView(this);
        badge.setText(label);
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        badge.setTextColor(Color.WHITE);
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(color);
        badgeBg.setCornerRadius(dp(14));
        badge.setBackground(badgeBg);
        badge.setPadding(dp(9), dp(3), dp(9), dp(3));
        header.addView(badge);
        root.addView(header);

        TextView meta = new TextView(this);
        meta.setText("状态：" + r.status + "  ·  " + r.ms + " ms");
        meta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        meta.setTextColor(C_SUB);
        meta.setPadding(0, dp(6), 0, 0);
        root.addView(meta);

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bodyBg = new GradientDrawable();
        bodyBg.setColor(0xFFF8FAFC);
        bodyBg.setCornerRadius(dp(12));
        body.setBackground(bodyBg);
        body.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams bodyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bodyLp.topMargin = dp(12);
        root.addView(body, bodyLp);

        ScrollView bodyScroll = new ScrollView(this);
        body.addView(bodyScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        bodyScroll.addView(content);

        if (r.value != null && !r.value.isEmpty()) {
            TextView vt = new TextView(this);
            vt.setText(r.value);
            vt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            vt.setTextColor(0xFF334155);
            vt.setTextIsSelectable(true);
            vt.setLineSpacing(dp(2), 1f);
            content.addView(vt);
        }
        if (r.detail != null && !r.detail.isEmpty()) {
            TextView dt = new TextView(this);
            dt.setText(r.detail);
            dt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            dt.setTextColor(0xFF475569);
            dt.setTextIsSelectable(true);
            dt.setLineSpacing(dp(2), 1f);
            if (r.value != null && !r.value.isEmpty()) {
                LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                dlp.topMargin = dp(8);
                content.addView(dt, dlp);
            } else {
                content.addView(dt);
            }
        }
        // 限制滚动区高度：内容多时在弹窗内滚动，不撑出屏幕
        int chars = (r.value == null ? 0 : r.value.length())
                + (r.detail == null ? 0 : r.detail.length());
        int estDp = 90 + Math.min(360, chars / 3);
        bodyScroll.getLayoutParams().height = dp(Math.max(80, Math.min(360, estDp)));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        alp.topMargin = dp(14);
        root.addView(actions, alp);

        TextView copy = makePillButton("复制本项", C_PRIMARY, Color.WHITE);
        copy.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyItem(index, r);
            }
        });
        actions.addView(copy);

        TextView close = makePillButton("关闭", 0xFFE2E8F0, 0xFF334155);
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                dialog.dismiss();
            }
        });
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        closeLp.leftMargin = dp(8);
        actions.addView(close, closeLp);

        dialog.setContentView(root);
        dialog.show();
        Window w = dialog.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = (int) (getResources().getDisplayMetrics().widthPixels * 0.92f);
            w.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
    }

    private String itemReport(int index, ProbeResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append(index).append(". ").append(r.title)
                .append("\n  状态：").append(r.status)
                .append("  ·  ").append(r.ms).append(" ms\n");
        if (r.value != null && !r.value.isEmpty()) sb.append("  取值：").append(r.value).append('\n');
        if (r.detail != null && !r.detail.isEmpty()) sb.append("  详情：").append(r.detail).append('\n');
        return sb.toString();
    }

    private void copyItem(int index, ProbeResult r) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("NCProbe", itemReport(index, r)));
            Toast.makeText(this, "已复制第 " + index + " 项", Toast.LENGTH_SHORT).show();
        }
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
