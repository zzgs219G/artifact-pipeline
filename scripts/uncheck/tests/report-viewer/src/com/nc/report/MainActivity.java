/*
 * MainActivity.java — uncheck 红绿测试报告的 UI 查看器（测试专用 App）。
 *
 * 为什么需要一个 App 来显示：测试跑在 Termux 里，结论只有终端文本；
 * 装到同一台真机上的查看器把 G1/G2/G3 判定渲染成红绿卡片 + 总判定横幅，
 * "哪条过、哪条挂、挂在哪条路径"一眼可见，不用翻 logcat。
 *
 * 数据流（无网络、无权限申请）：
 *   test-usign-redgreen.sh 生成 report.json
 *     → adb push 到 /sdcard/Download/
 *     → adb shell run-as com.nc.report cp 进 App 私有目录（debuggable 专属，
 *       不碰存储权限）
 *     → am start 启动本 Activity
 *   Activity 读 getFilesDir()/report.json 渲染。
 *
 * UI 全代码构建（无 res/无 R 类）：测试查看器不值得为它养一套资源工程。
 *
 * 报告 JSON schema（新增字段查看器应容错，不许崩）：
 *   {"test": "...", "device": "...", "time": "...",
 *    "pass": N, "fail": M,
 *    "cases": [{"name": "...", "pass": true, "lines": ["...", "..."]}, ...]}
 */
package com.nc.report;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;

public class MainActivity extends Activity {

    private static final String TAG = "ReportViewer";
    private static final int COLOR_PASS_BG = 0xFFE8F5E9;   /* 浅绿 */
    private static final int COLOR_PASS_TX = 0xFF1B5E20;   /* 深绿 */
    private static final int COLOR_FAIL_BG = 0xFFFFEBEE;   /* 浅红 */
    private static final int COLOR_FAIL_TX = 0xFFB71C1C;   /* 深红 */
    private static final int COLOR_HEAD   = 0xFF212121;    /* 深灰底 */
    private static final int COLOR_OK_BANNER  = 0xFF2E7D32;
    private static final int COLOR_BAD_BANNER = 0xFFC62828;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);

        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        TextView title = addText(root, "uncheck 红绿测试报告", 20, true, Color.WHITE);
        title.setBackgroundColor(COLOR_HEAD);
        title.setPadding(dp(12), dp(8), dp(12), dp(8));

        try {
            File f = new File(getFilesDir(), "report.json");
            if (!f.exists()) {
                Log.w(TAG, "report.json 不存在（files 目录为空或未送达）");
                addCard(root, false, "没有报告文件",
                        new String[]{"files/report.json 不存在",
                                     "先跑 test-usign-redgreen.sh（它会自动推送并拉起本页）"});
                setContentView(scroll);
                return;
            }
            JSONObject o = new JSONObject(readAll(f));
            Log.i(TAG, "渲染报告: " + o.optString("test") + " device=" + o.optString("device")
                    + " pass=" + o.optInt("pass") + " fail=" + o.optInt("fail"));

            /* 头部信息 */
            StringBuilder meta = new StringBuilder();
            if (o.has("device")) meta.append("设备: ").append(o.optString("device"));
            if (o.has("time"))   meta.append("    时间: ").append(o.optString("time"));
            if (o.has("test"))   meta.insert(0, "测试: ").append("\n");
            addText(root, meta.toString(), 13, false, 0xFF424242);
            /* 说明区：测什么/三个包什么关系/两条路径对应哪层 ——
             * 报告是给不熟悉本模块的人看的，这行比任何卡片都重要 */
            String explain = o.optString("explain", "");
            if (!explain.isEmpty()) {
                addText(root, explain, 12, false, 0xFF616161);
            }

            /* 总判定横幅 */
            int nPass = o.optInt("pass");
            int nFail = o.optInt("fail");
            TextView banner = addText(root,
                    (nFail == 0 ? "🟢 全部通过（" : "🔴 " + nFail + " 项失败（") + nPass + " 通过）",
                    18, true, Color.WHITE);
            banner.setBackgroundColor(nFail == 0 ? COLOR_OK_BANNER : COLOR_BAD_BANNER);
            banner.setGravity(Gravity.CENTER);
            banner.setPadding(0, dp(10), 0, dp(10));

            /* 逐条卡片 */
            JSONArray cases = o.optJSONArray("cases");
            if (cases == null) {
                addCard(root, false, "报告缺 cases 字段", new String[]{"schema 不匹配"});
            } else {
                for (int i = 0; i < cases.length(); i++) {
                    JSONObject c = cases.optJSONObject(i);
                    if (c == null) continue;
                    String name = c.optString("name", "case " + i);
                    JSONArray ln = c.optJSONArray("lines");
                    String[] lines;
                    if (ln == null) {
                        lines = new String[]{c.optString("detail", "")};
                    } else {
                        lines = new String[ln.length()];
                        for (int j = 0; j < ln.length(); j++) lines[j] = ln.optString(j);
                    }
                    addCard(root, c.optBoolean("pass"), name, lines);
                    Log.i(TAG, (c.optBoolean("pass") ? "[PASS] " : "[FAIL] ") + name);
                }
            }
        } catch (Exception e) {
            /* 解析失败也要显示出来，白屏比错误页难排查 */
            addCard(root, false, "报告解析失败", new String[]{String.valueOf(e)});
        }

        setContentView(scroll);
    }

    /** 一张判定卡片：绿底/红底 + 名称 + 细节行。 */
    private void addCard(LinearLayout root, boolean pass, String name, String[] lines) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(pass ? COLOR_PASS_BG : COLOR_FAIL_BG);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(12));
        card.setLayoutParams(lp);

        TextView head = new TextView(this);
        head.setText((pass ? "✅ " : "❌ ") + name);
        head.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        head.setTypeface(null, android.graphics.Typeface.BOLD);
        head.setTextColor(pass ? COLOR_PASS_TX : COLOR_FAIL_TX);
        card.addView(head);

        if (lines != null) {
            for (String l : lines) {
                if (l == null || l.isEmpty()) continue;
                TextView t = new TextView(this);
                t.setText(l);
                t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
                t.setTextColor(0xFF424242);
                t.setPadding(0, dp(4), 0, 0);
                card.addView(t);
            }
        }
        root.addView(card);
    }

    private TextView addText(LinearLayout root, String s, int sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTypeface(null, bold ? android.graphics.Typeface.BOLD
                                 : android.graphics.Typeface.NORMAL);
        t.setTextColor(color);
        t.setPadding(0, dp(6), 0, dp(6));
        root.addView(t);
        return t;
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private static String readAll(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int r;
            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
            return out.toString("UTF-8");
        } finally {
            in.close();
        }
    }
}