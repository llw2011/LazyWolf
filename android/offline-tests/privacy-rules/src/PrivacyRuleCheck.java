import java.util.Arrays;
import java.util.Collections;
import local.lazywolf.client.filter.PrivacyDomains;
import local.lazywolf.client.filter.PrivacySafety;

public final class PrivacyRuleCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }
    private static void invalid(String value) {
        boolean rejected = false;
        try { PrivacyDomains.canonical(value); } catch (IllegalArgumentException expected) { rejected = true; }
        check(rejected, "invalid rule accepted: " + value);
    }
    public static void main(String[] args) {
        check(PrivacyDomains.canonical("Metrics.Example.com").equals("metrics.example.com"), "case normalization");
        check(PrivacyDomains.canonical("例子.测试").equals("xn--fsqu00a.xn--0zwm56d"), "IDN normalization");
        check(PrivacyDomains.matches("metrics.example.com", "METRICS.EXAMPLE.COM."), "observed absolute name");
        check(!PrivacyDomains.matches("metrics.example.com", "x.metrics.example.com"), "exact rule excludes subdomain");
        check(PrivacyDomains.matches("*.metrics.example.com", "a.b.metrics.example.com"), "nested subdomain");
        check(!PrivacyDomains.matches("*.metrics.example.com", "metrics.example.com"), "wildcard excludes apex");
        check(!PrivacyDomains.matches("*.metrics.example.com", "evilmetrics.example.com"), "suffix label boundary");
        check(!PrivacyDomains.matches("*.metrics.example.com", "metrics.example.com.evil.test"), "suffix cannot be prefix");
        check(!PrivacyDomains.matches("metrics.example.com", null), "missing query");
        for (String value : Arrays.asList("", " localhost", "localhost", "a.localhost", "127.0.0.1", "[::1]", "::1",
                "example", "https://example.com", "example.com:443", "example.com/path", "x@host.example", "example..com",
                "example.com.", "*.example", "*example.com", "a.*.example.com", "a_b.example.com", "-a.example.com", "a-.example.com",
                "a\n.example.com", "a b.example.com", "0x7f.0.0.1", "0177.0.0.1", "a".repeat(64) + ".example.com")) invalid(value);
        check(PrivacySafety.coreUid(1000), "system UID");
        check(PrivacySafety.coreUid(101000), "secondary-user system appId");
        check(!PrivacySafety.coreUid(110065), "secondary-user application appId");
        check(PrivacySafety.protectedGroup(10065, 10065, Collections.singleton("local.lazywolf.client"), true), "own UID");
        check(PrivacySafety.protectedGroup(10065, 10123, Arrays.asList("com.example.telemetry", "com.android.phone"), true), "core member protects shared group");
        check(PrivacySafety.protectedGroup(10065, 10123, Collections.singleton("com.example.app"), false), "incomplete group");
        check(!PrivacySafety.protectedGroup(10065, 10123, Arrays.asList("com.example.app", "com.example.telemetry"), true), "ordinary shared app group can be reviewed");
        System.out.println("PASS privacy rule checks: " + checks);
    }
}
