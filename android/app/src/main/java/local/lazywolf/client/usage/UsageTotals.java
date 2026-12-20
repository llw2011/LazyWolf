package local.lazywolf.client.usage;

import java.util.*;
import java.util.function.Predicate;
import java.util.function.Supplier;

/** Only the local calendar day, selected packages and confirmed milliseconds are persisted. */
public final class UsageTotals {
    public final long day; public final Map<String,Long> millis;
    public UsageTotals(long day,Map<String,Long> millis) {
        if(day<0 || millis.size()>256) throw new IllegalArgumentException("totals");
        TreeMap<String,Long> copy=new TreeMap<>();
        for(Map.Entry<String,Long> e:millis.entrySet()) {
            if(!UsageRules.validPackage(e.getKey()) || e.getValue()==null || e.getValue()<0 || e.getValue()>172_800_000)
                throw new IllegalArgumentException("total");
            copy.put(e.getKey(),e.getValue());
        }
        this.day=day; this.millis=Collections.unmodifiableMap(copy);
        if(encode().length()>32768) throw new IllegalArgumentException("size");
    }
    public long used(long onDay,String pkg) { return onDay==day?millis.getOrDefault(pkg,0L):0; }
    public UsageTotals with(long onDay,String pkg,long value) {
        Map<String,Long> next=new TreeMap<>(onDay==day?millis:Collections.emptyMap());
        next.put(pkg,value); return new UsageTotals(onDay,next);
    }
    public String encode() {
        StringBuilder text=new StringBuilder("1:").append(day);
        for(Map.Entry<String,Long> e:millis.entrySet()) text.append('|').append(e.getKey()).append('=').append(e.getValue());
        return text.toString();
    }
    public static UsageTotals decode(String text) {
        if(text==null) return new UsageTotals(0,Collections.emptyMap());
        if(text.length()>32768) throw new IllegalArgumentException("size");
        String[] fields=text.split("\\|",-1);
        if(!fields[0].matches("1:(0|[1-9][0-9]{0,15})")) throw new IllegalArgumentException("header");
        Map<String,Long> totals=new HashMap<>();
        for(int i=1;i<fields.length;i++) {
            String[] pair=fields[i].split("=",-1);
            if(pair.length!=2 || !pair[1].matches("0|[1-9][0-9]{0,8}") || totals.put(pair[0],Long.parseLong(pair[1]))!=null)
                throw new IllegalArgumentException("entry");
        }
        return new UsageTotals(Long.parseLong(fields[0].substring(2)),totals);
    }
    /** SharedPreferences can mutate memory before a failed disk commit: only publish committed values. */
    public static final class Gate {
        private boolean failed,writing,writeFailed; private UsageTotals committed;
        public synchronized UsageTotals read(Supplier<String> source) {
            if(failed||writing) return null;
            try { committed=decode(source.get()); return committed; }
            catch(RuntimeException error) { failed=true; writeFailed=false; return null; }
        }
        public synchronized boolean write(UsageTotals value,Predicate<String> sink) {
            if(failed||writing) return false;
            return save(value,sink);
        }
        public synchronized boolean retry(Predicate<String> sink) {
            return committed!=null && !writing && save(committed,sink);
        }
        public synchronized boolean removePackages(Set<String> packages,Supplier<String> source,Predicate<String> sink) {
            UsageTotals current=read(source);
            if(current==null&&writeFailed) current=committed;
            if(current==null) return false;
            Map<String,Long> kept=new TreeMap<>(current.millis);
            kept.keySet().removeAll(packages);
            return save(new UsageTotals(current.day,kept),sink);
        }
        private boolean save(UsageTotals value,Predicate<String> sink) {
            writing=true; boolean success=false;
            try { success=sink.test(value.encode()); if(success) committed=value; return success; }
            catch(RuntimeException error) { return false; }
            finally { writing=false; failed=!success; writeFailed=!success; }
        }
    }
}
