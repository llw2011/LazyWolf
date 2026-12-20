package local.lazywolf.client.vpn.filter;

import java.io.IOException;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import local.lazywolf.client.filter.PrivacyDomains;

/** Exact DNS names and explicitly opted-in subdomains; no substring heuristics. */
final class DnsPrivacyRules {
    private final Set<String> rules;
    DnsPrivacyRules(Set<String> input) {
        if (input == null || input.size() > 1024) throw new IllegalArgumentException("dns_rules");
        Set<String> copy = new HashSet<>();
        for (String rule : input) {
            if (!rule.equals(PrivacyDomains.canonical(rule))) throw new IllegalArgumentException("dns_rules");
            copy.add(rule);
        }
        rules = Collections.unmodifiableSet(copy);
    }
    private boolean blocked(String name) {
        for (String rule : rules) if (PrivacyDomains.matches(rule, name)) return true;
        return false;
    }
    boolean blocksQuestion(byte[] query) throws IOException {
        return !rules.isEmpty() && blocked(name(query, 12).text);
    }
    boolean blocksResponse(byte[] response) throws IOException {
        if (rules.isEmpty()) return false;
        if (response.length < 12 || response.length > 65535) throw new IOException("dns_response");
        int questions = u16(response, 4), records = u16(response, 6) + u16(response, 8) + u16(response, 10);
        if (questions != 1 || records > 2048) throw new IOException("dns_response");
        Name question = name(response, 12);
        int pos = question.next + 4;
        if (pos > response.length) throw new IOException("dns_response");
        if (blocked(question.text)) return true;
        for (int i = 0; i < records; i++) {
            Name owner = name(response, pos); pos = owner.next;
            if (pos + 10 > response.length) throw new IOException("dns_response");
            int type = u16(response, pos), count = u16(response, pos + 8);
            pos += 10;
            int end = pos + count;
            if (end > response.length) throw new IOException("dns_response");
            if (blocked(owner.text)) return true;
            // CNAME/DNAME and SVCB/HTTPS targets must not turn an allowed alias
            // into a listed target. Addresses are not globally blacklisted:
            // unrelated names can share the same CDN address.
            if (type == 5 || type == 39 || type == 64 || type == 65) {
                int target = pos + ((type == 64 || type == 65) ? 2 : 0);
                if (target >= end) throw new IOException("dns_alias");
                Name alias = name(response, target);
                if (alias.next > end || ((type == 5 || type == 39) && alias.next != end)) throw new IOException("dns_alias");
                if (blocked(alias.text)) return true;
            }
            pos = end;
        }
        if (pos != response.length) throw new IOException("dns_response");
        return false;
    }
    private static int u16(byte[] bytes, int at) throws IOException {
        if (at < 0 || at + 2 > bytes.length) throw new IOException("dns_bounds");
        return ((bytes[at] & 255) << 8) | (bytes[at + 1] & 255);
    }
    private static Name name(byte[] bytes, int at) throws IOException {
        StringBuilder text = new StringBuilder();
        Set<Integer> visited = new HashSet<>();
        int next = -1;
        for (int steps = 0; steps < 256; steps++) {
            if (at < 0 || at >= bytes.length || !visited.add(at)) throw new IOException("dns_name");
            int n = bytes[at++] & 255;
            if (n == 0) return new Name(text.toString().toLowerCase(Locale.ROOT), next < 0 ? at : next);
            if ((n & 0xc0) == 0xc0) {
                if (at >= bytes.length) throw new IOException("dns_name");
                if (next < 0) next = at + 1;
                at = ((n & 63) << 8) | (bytes[at] & 255);
                continue;
            }
            if (n > 63 || at + n > bytes.length) throw new IOException("dns_name");
            if (text.length() != 0) text.append('.');
            for (int j = 0; j < n; j++) {
                int c = bytes[at++] & 255;
                // Preserve label boundaries. No escapes, dots inside labels or
                // binary strings may be interpreted as a different hostname.
                if (c <= 32 || c >= 127 || c == '.' || c == '\\') throw new IOException("dns_name");
                text.append((char)c);
            }
            if (text.length() > 253) throw new IOException("dns_name");
        }
        throw new IOException("dns_name");
    }
    private static final class Name {
        final String text; final int next;
        Name(String text, int next) { this.text = text; this.next = next; }
    }
}
