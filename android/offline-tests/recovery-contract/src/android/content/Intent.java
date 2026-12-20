package android.content;

import java.util.HashMap;
import java.util.Map;

public final class Intent {
    private String action;
    private final Map<String, Object> extras = new HashMap<>();
    public Intent(Context ignored, Class<?> target) { }
    public Intent setAction(String value) { action = value; return this; }
    public String getAction() { return action; }
    public Intent putExtra(String name, String value) { extras.put(name, value); return this; }
    public Intent putExtra(String name, long value) { extras.put(name, value); return this; }
    public String getStringExtra(String name) { Object v = extras.get(name); return v instanceof String ? (String) v : null; }
    public long getLongExtra(String name, long fallback) { Object v = extras.get(name); return v instanceof Long ? (Long) v : fallback; }
    public boolean hasExtra(String name) { return extras.containsKey(name); }
}
