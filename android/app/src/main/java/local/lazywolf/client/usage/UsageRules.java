package local.lazywolf.client.usage;

import java.util.*;

/** Small validated schema. Unknown/corrupt rules never enable enforcement. */
public final class UsageRules {
    private static final int MAX_LEGACY_TEXT=32768;
    // The version-2 header costs exactly one extra character over the old header.
    private static final int MAX_TEXT=MAX_LEGACY_TEXT+1;
    public final boolean enabled; public final Map<String,Integer> minutes;
    public UsageRules(boolean enabled,Map<String,Integer> minutes) {
        if(minutes.size()>256) throw new IllegalArgumentException("count");
        TreeMap<String,Integer> copy=new TreeMap<>();
        int encodedLength=3; // "2:0" or "2:1"
        for(Map.Entry<String,Integer> e:minutes.entrySet()) {
            if(!validPackage(e.getKey()) || e.getValue()==null || e.getValue()<1 || e.getValue()>1440)
                throw new IllegalArgumentException("rule");
            copy.put(e.getKey(),e.getValue());
            encodedLength+=e.getKey().length()+Integer.toString(e.getValue()).length()+2;
            if(encodedLength>MAX_TEXT) throw new IllegalArgumentException("size");
        }
        this.enabled=enabled; this.minutes=Collections.unmodifiableMap(copy);
    }
    public String encode() {
        // Ending in LF makes older Android XML serializers append indentation inside
        // the preference value. Version 2 has no XML-sensitive or trailing whitespace.
        StringBuilder out=new StringBuilder(enabled?"2:1":"2:0");
        for(Map.Entry<String,Integer> e:minutes.entrySet()) out.append('|').append(e.getKey()).append('=').append(e.getValue());
        return out.toString();
    }
    public static UsageRules decode(String text) {
        if(text==null || text.length()>MAX_LEGACY_TEXT+4) throw new IllegalArgumentException("size");
        String[] lines;
        boolean enabled;
        int end;
        if(text.startsWith("2:")) {
            if(text.length()>MAX_TEXT) throw new IllegalArgumentException("size");
            lines=text.split("\\|",-1);
            if(!(lines[0].equals("2:0")||lines[0].equals("2:1"))) throw new IllegalArgumentException("format");
            enabled=lines[0].equals("2:1"); end=lines.length;
        } else {
            // Narrow compatibility for the known old map/string serializer: its
            // closing string tag adds exactly four spaces after the final LF.
            // Never trim an entry, a value, a leading space, tabs or arbitrary tails.
            if(text.endsWith("\n    ")) text=text.substring(0,text.length()-4);
            if(text.length()>MAX_LEGACY_TEXT) throw new IllegalArgumentException("size");
            lines=text.split("\n",-1);
            if(lines.length<2 || !(lines[0].equals("0")||lines[0].equals("1")) || !lines[lines.length-1].isEmpty())
                throw new IllegalArgumentException("format");
            enabled=lines[0].equals("1"); end=lines.length-1;
        }
        Map<String,Integer> entries=new HashMap<>();
        for(int i=1;i<end;i++) {
            int p=lines[i].indexOf('=');
            if(p<=0) throw new IllegalArgumentException("format");
            String pkg=lines[i].substring(0,p), number=lines[i].substring(p+1);
            if(!number.matches("[1-9][0-9]{0,3}") || entries.put(pkg,Integer.parseInt(number))!=null)
                throw new IllegalArgumentException("duplicate");
        }
        return new UsageRules(enabled,entries);
    }
    public static boolean validPackage(String value) {
        return value!=null&&value.length()<=255&&value.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    }
    public static boolean eligible(boolean own,boolean system,boolean enabled,boolean protectedRole,
                                   boolean applicationUid,int sharedPackages) {
        return !own && !system && enabled && !protectedRole && applicationUid && sharedPackages==1;
    }
}
