package org.json;

/** Fixed synthetic JSON response; not a general-purpose JSON implementation. */
public final class JSONObject {
    private final String data;
    public JSONObject(String data) { this.data = data; }
    public JSONArray getJSONArray(String ignored) { return new JSONArray(); }
    private String field(String key) {
        var p = java.util.regex.Pattern.compile("\\\"" + java.util.regex.Pattern.quote(key) + "\\\"\\s*:\\s*(?:\\\"([^\\\"]*)\\\"|(-?[0-9]+|true|false|null))");
        var m = p.matcher(data);
        return m.find() ? (m.group(1) != null ? m.group(1) : m.group(2)) : null;
    }
    public String getString(String key) {
        var v = field(key);
        return v != null ? v : (data.contains("\"failed\"") ? "failed" : "running");
    }
    public String optString(String key) {
        var v = field(key);
        return v != null ? v : (data.contains("\"failed\"") ? "start" : "");
    }
    public boolean optBoolean(String key) { return "true".equals(field(key)); }
    public long optLong(String key, long fallback) {
        var v = field(key);
        if (v == null) return fallback;
        try { return Long.parseLong(v); } catch (NumberFormatException ignored) { return fallback; }
    }
    public boolean has(String key) { return field(key) != null; }
    public Object opt(String key) {
        var v = field(key);
        if (v == null || "null".equals(v)) return null;
        if ("true".equals(v)) return Boolean.TRUE;
        if ("false".equals(v)) return Boolean.FALSE;
        try { return Long.valueOf(v); } catch (NumberFormatException ignored) { return v; }
    }
}
