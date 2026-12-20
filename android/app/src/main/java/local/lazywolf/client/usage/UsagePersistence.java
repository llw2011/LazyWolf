package local.lazywolf.client.usage;

import java.util.Collections;
import java.util.HashMap;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Supplier;

/** SharedPreferences may publish memory before commit fails. Never execute such rules. */
public final class UsagePersistence {
    private boolean writing, failed;
    private UsageRules committed;
    public synchronized UsageRules read(Supplier<String> load) {
        if(writing || failed) return null;
        try {
            String value=load.get();
            committed=value==null ? new UsageRules(false,Collections.emptyMap()) : UsageRules.decode(value);
            return committed;
        } catch(RuntimeException failure) { return null; }
    }
    public synchronized boolean write(UsageRules rules,Predicate<String> persist) {
        writing=true;
        try {
            boolean ok=persist.test(rules.encode());
            if(ok) committed=rules;
            failed=!ok;
            return ok;
        } catch(RuntimeException failure) {
            failed=true;
            return false;
        } finally { writing=false; }
    }
    public synchronized boolean removePackages(Set<String> packages,Supplier<String> load,Predicate<String> persist) {
        UsageRules current=read(load);
        if(current==null&&failed) current=committed; // Only recover a known write failure, never overwrite newly corrupt/unknown data.
        if(current==null) return false;
        HashMap<String,Integer> kept=new HashMap<>(current.minutes);
        kept.keySet().removeAll(packages);
        return write(new UsageRules(current.enabled,kept),persist);
    }
}
