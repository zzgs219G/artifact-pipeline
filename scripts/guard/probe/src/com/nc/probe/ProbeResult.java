package com.nc.probe;

import java.util.LinkedHashMap;

/** 单项探针结果。 */
public final class ProbeResult {
    public String title;
    public String status; // OK / MISMATCH / NA / ERR
    public String value = "";
    public String detail = "";
    public long ms = -1;

    public ProbeResult(String title) {
        this.title = title;
    }

    public ProbeResult status(String s) {
        status = s;
        return this;
    }

    public ProbeResult value(String s) {
        value = s == null ? "" : s;
        return this;
    }

    public ProbeResult detail(String s) {
        detail = s == null ? "" : s;
        return this;
    }

    public LinkedHashMap<String, Object> toMap() {
        LinkedHashMap<String, Object> m = new LinkedHashMap<>();
        m.put("title", title);
        m.put("status", status);
        m.put("value", value);
        m.put("detail", detail);
        m.put("ms", ms);
        return m;
    }
}
