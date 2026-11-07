package local.lazywolf.client.filter;

import java.util.Collection;
import java.util.Set;
import java.util.HashSet;
import java.util.Arrays;

/** Local safety gates for package-name suggestions, never a verdict about an app. */
public final class PrivacySafety {
    private PrivacySafety() {}

    private static final Set<String> CORE = new HashSet<>(Arrays.asList(
            "android", "com.android.systemui", "com.android.phone", "com.android.settings",
            "com.android.providers.settings", "com.android.permissioncontroller",
            "com.google.android.permissioncontroller", "com.android.networkstack",
            "com.google.android.networkstack", "com.android.networkstack.tethering",
            "com.google.android.networkstack.tethering", "com.android.shell"));

    public static boolean coreUid(int uid) {
        return uid < 0 || uid % 100000 < 10000;
    }

    public static boolean protectedGroup(int uid, int ownUid, Collection<String> packages, boolean complete) {
        if (!complete || uid == ownUid || coreUid(uid) || packages.isEmpty()) return true;
        for (String name : packages) if (CORE.contains(name)) return true;
        return false;
    }
}
