package local.lazywolf.client.filter;

import java.net.IDN;
import java.util.Locale;

/** Exact DNS names, or *.suffix matching subdomains only. No network lookups. */
public final class PrivacyDomains {
    private PrivacyDomains() {}

    public static String canonical(String input) {
        if (input == null || input.isEmpty() || !input.equals(input.trim()) || input.length() > 1024)
            throw new IllegalArgumentException("domain");
        boolean wildcard = input.startsWith("*.");
        String name = wildcard ? input.substring(2) : input;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isISOControl(c) || Character.isWhitespace(c) || "/\\:@?#*[]".indexOf(c) >= 0)
                throw new IllegalArgumentException("domain");
        }
        String ascii = IDN.toASCII(name, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        if (ascii.length() > 253 || ascii.startsWith(".") || ascii.endsWith(".") || !ascii.contains("."))
            throw new IllegalArgumentException("domain");
        String[] labels = ascii.split("\\.", -1);
        boolean numeric = true;
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-"))
                throw new IllegalArgumentException("domain");
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                    throw new IllegalArgumentException("domain");
                if (c < '0' || c > '9') numeric = false;
            }
        }
        boolean numericLast = true;
        for (char c : labels[labels.length - 1].toCharArray()) if (c < '0' || c > '9') numericLast = false;
        if (numeric || numericLast || ascii.equals("localhost") || ascii.endsWith(".localhost"))
            throw new IllegalArgumentException("domain");
        return wildcard ? "*." + ascii : ascii;
    }

    public static boolean matches(String canonicalRule, String query) {
        if (query == null) return false;
        // The DNS root terminator is legal in observed questions, not in rules.
        String name = query.endsWith(".") ? query.substring(0, query.length() - 1) : query;
        try {
            name = canonical(name);
            if (name.startsWith("*.")) return false;
            if (!canonicalRule.equals(canonical(canonicalRule))) return false;
            return canonicalRule.startsWith("*.") ? name.endsWith(canonicalRule.substring(1)) : name.equals(canonicalRule);
        } catch (IllegalArgumentException ignored) { return false; }
    }
}
