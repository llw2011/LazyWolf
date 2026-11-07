package org.json;

/** One synthetic endpoint, with no name lookup or connection. */
public final class JSONArray {
    public int length() { return 1; }
    public String getString(int index) {
        if (index != 0) throw new IndexOutOfBoundsException();
        return "example.invalid:1";
    }
}
