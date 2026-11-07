package local.lazywolf.client.usage;

import java.util.*;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import javax.xml.parsers.DocumentBuilderFactory;

/** Executed directly by offline-tests/usage-time/run.ps1; no Android or network dependency. */
public final class UsageCheck {
    private static int checks;
    private static final String A="example.a", B="example.b";
    private static UsageTimeline.Event e(long t,int kind,String p,int id) { return new UsageTimeline.Event(t,kind,p,id); }
    private static UsageTimeline.Result calc(UsageTimeline.Event... events) { return UsageTimeline.calculate(Arrays.asList(events),1000,2000); }
    private static void eq(long want,long actual) { checks++; if(want!=actual) throw new AssertionError(want+" != "+actual); }
    private static void yes(boolean value) { checks++; if(!value) throw new AssertionError(); }
    private static long used(UsageTimeline.Result r,String p) { return r.millis.getOrDefault(p,0L); }
    private static void invalid(String value) { checks++; try { UsageRules.decode(value); throw new AssertionError(value); } catch(IllegalArgumentException expected) {} }
    /** Synthetic AOSP map/string output shape, not a phone preference or Android implementation. */
    private static String xmlRoundTrip(String value) throws Exception {
        String text=value.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\n","&#10;");
        // Android 10 FastXmlSerializer.text marks line-start from the original LF;
        // endTag then adds one map level (four spaces) inside the string element.
        if(value.endsWith("\n")) text+="    ";
        byte[] bytes=("<?xml version=\"1.0\" encoding=\"UTF-8\"?><map><string name=\"v1\">"+text+"</string></map>")
                .getBytes(StandardCharsets.UTF_8);
        DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        return factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes)).getElementsByTagName("string").item(0).getTextContent();
    }
    private static void oversized(Map<String,Integer> limits) {
        checks++;
        try { new UsageRules(true,limits); throw new AssertionError("oversized"); } catch(IllegalArgumentException expected) { }
    }
    public static void main(String[] args) throws Exception {
        // Midnight clips an already resumed activity, not a whole expanded daily bucket.
        eq(500,used(calc(e(700,1,A,1),e(1500,2,A,1)),A));
        eq(1000,used(calc(e(700,1,A,1)),A));
        // Multiple activities in one package are a union, not doubled time.
        UsageTimeline.Result union=calc(e(1100,1,A,1),e(1200,1,A,2),e(1300,2,A,1),e(1600,2,A,2),e(1700,23,A,2));
        eq(500,used(union,A)); yes(union.uncertain.isEmpty());
        UsageTimeline.Result duplicate=calc(e(1100,1,A,1),e(1300,2,A,1),e(1400,2,A,1),e(1500,23,A,1));
        eq(200,used(duplicate,A)); yes(duplicate.uncertain.isEmpty());
        yes(calc(e(1100,1,A,1),e(1500,23,A,1)).uncertain.contains(A));
        // Screen-off and lock do not accrue; PAUSE after screen-off cannot add it back.
        eq(200,used(calc(e(1000,1,A,1),e(1200,16,null,0),e(1500,2,A,1)),A));
        eq(500,used(calc(e(1000,1,A,1),e(1200,16,null,0),e(1250,17,null,0),e(1500,15,null,0),e(1700,18,null,0)),A));
        // Normal foreground changes count independently; unmatched PAUSE is unknown, never zero.
        UsageTimeline.Result missing=calc(e(1100,2,A,9),e(1200,1,B,1),e(1500,2,B,1));
        yes(missing.uncertain.contains(A)); eq(300,used(missing,B));
        yes(!calc().available);
        // Restart without shutdown does not invent the old activity's closing time.
        UsageTimeline.Result restart=calc(e(1100,1,A,1),e(1500,27,null,0),e(1600,18,null,0),e(1700,1,B,1));
        eq(0,used(restart,A)); yes(restart.uncertain.contains(A)); eq(300,used(restart,B));
        eq(300,used(calc(e(1100,1,A,1),e(1400,26,null,0),e(1500,1,A,2),e(1600,27,null,0)),A));
        // Missing component identity cannot disambiguate overlapping activity transitions.
        yes(calc(e(1100,1,A,0),e(1200,1,A,0),e(1300,2,A,0)).uncertain.contains(A));
        yes(!calc(e(1600,1,A,1),e(1200,2,A,1)).available);
        // A non-midnight day boundary also works (timezone/DST range comes from java.time).
        eq(50,used(UsageTimeline.calculate(Arrays.asList(e(900,1,A,1),e(1150,2,A,1)),1100,2000),A));

        // Public component IDs collide for old/new same-class instances. Never guess a STOP's owner.
        UsageTimeline.Result beforeLateStop=calc(e(1050,1,A,1),e(1100,2,A,1),e(1200,1,A,1));
        eq(850,used(beforeLateStop,A)); yes(beforeLateStop.foreground.equals(Set.of(A)));
        UsageTimeline.Result lateStop=calc(e(1050,1,A,1),e(1100,2,A,1),e(1200,1,A,1),e(1300,23,A,1));
        eq(50,used(lateStop,A)); yes(lateStop.uncertain.contains(A));
        yes(lateStop.foreground.isEmpty()); yes(lateStop.foregroundUncertain);
        UsageTimeline.Result recovered=calc(e(1050,1,A,1),e(1100,2,A,1),e(1200,1,A,1),e(1300,23,A,1),
                e(1400,2,A,1),e(1450,23,A,1),e(1500,1,A,1),e(1700,2,A,1),e(1800,23,A,1));
        eq(250,used(recovered,A)); eq(250,recovered.knownMillis(A)); yes(recovered.uncertain.contains(A));
        yes(!recovered.foregroundUncertain); yes(recovered.foreground.isEmpty());
        UsageTimeline.Result freshSession=calc(e(1050,1,A,1),e(1100,23,A,1),e(1200,2,A,1),e(1500,1,A,1));
        eq(500,freshSession.knownMillis(A)); yes(freshSession.foreground.equals(Set.of(A)));
        yes(!freshSession.foregroundUncertain); yes(freshSession.uncertain.contains(A));
        UsageTimeline.Result emptyGap=calc(e(1100,1,A,1),e(1300,23,A,1),e(1500,2,A,1));
        yes(emptyGap.knownMillis(A)==null); yes(!emptyGap.foregroundUncertain);
        UsageTimeline.Result loneStop=calc(e(1200,23,A,1));
        yes(loneStop.uncertain.contains(A)); yes(loneStop.knownMillis(A)==null);

        // Every screen-off fragment belongs to its unclosed session, not the confirmed total.
        UsageTimeline.Result slicedStop=calc(e(1010,1,A,1),e(1060,2,A,1),e(1100,1,A,1),e(1200,16,null,0),
                e(1250,17,null,0),e(1350,15,null,0),e(1400,18,null,0),e(1500,23,A,1));
        eq(50,used(slicedStop,A)); yes(slicedStop.foregroundUncertain);
        UsageTimeline.Result slicedResume=calc(e(1000,1,A,1),e(1200,16,null,0),e(1300,15,null,0),e(1400,1,A,1));
        eq(0,used(slicedResume,A)); yes(slicedResume.knownMillis(A)==null); yes(slicedResume.foregroundUncertain);
        UsageTimeline.Result pendingOff=calc(e(1000,1,A,1),e(1200,16,null,0));
        eq(0,used(pendingOff,A)); yes(pendingOff.knownMillis(A)==null); yes(pendingOff.foreground.isEmpty());
        eq(300,used(calc(e(1000,1,A,1),e(1200,16,null,0),e(1300,15,null,0),e(1400,2,A,1)),A));
        eq(200,used(calc(e(1000,1,A,1),e(1200,16,null,0),e(1300,26,null,0)),A));
        UsageTimeline.Result slicedRestart=calc(e(1000,1,A,1),e(1200,16,null,0),e(1300,27,null,0),
                e(1400,18,null,0),e(1500,1,A,1),e(1700,2,A,1));
        eq(200,used(slicedRestart,A)); yes(slicedRestart.uncertain.contains(A));

        // Dropping one ambiguous package must not manufacture a unique trusted foreground.
        UsageTimeline.Result split=calc(e(1000,1,A,1),e(1100,1,B,1),e(1200,23,A,1));
        yes(split.foreground.equals(Set.of(B))); yes(split.foregroundUncertain);
        UsageTimeline.Result splitResolved=calc(e(1000,1,A,1),e(1100,1,B,1),e(1200,23,A,1),e(1300,2,A,1));
        yes(splitResolved.foreground.equals(Set.of(B))); yes(!splitResolved.foregroundUncertain);
        UsageTimeline.Result repeated=calc(e(1000,1,A,1),e(1100,1,B,1),e(1200,1,A,1),e(1300,2,A,1));
        yes(repeated.foregroundUncertain); yes(repeated.foreground.equals(Set.of(B)));
        // A STOP after a clean PAUSE of a different component does not poison the remaining union.
        UsageTimeline.Result otherComponent=calc(e(1000,1,A,1),e(1100,1,A,2),e(1200,2,A,1),e(1300,23,A,1));
        eq(1000,used(otherComponent,A)); yes(!otherComponent.foregroundUncertain);

        // Unlock never repairs ambiguous activity identity; screen-on alone never resumes time.
        UsageTimeline.Result lockedGap=calc(e(1000,1,A,1),e(1200,16,null,0),e(1250,17,null,0),
                e(1300,23,A,1),e(1400,15,null,0),e(1500,18,null,0));
        eq(0,used(lockedGap,A)); yes(lockedGap.foregroundUncertain);
        eq(200,used(calc(e(1000,1,A,1),e(1200,16,null,0),e(1250,17,null,0),e(1400,15,null,0),e(1600,2,A,1)),A));
        // A resolved gap entirely before today must not label today's clear records incomplete.
        UsageTimeline.Result yesterday=calc(e(600,1,A,1),e(700,23,A,1),e(800,2,A,1),e(1100,1,A,1),e(1500,2,A,1));
        eq(400,used(yesterday,A)); yes(!yesterday.uncertain.contains(A));
        UsageTimeline.Result midnightGap=calc(e(700,1,A,1),e(900,16,null,0),e(1100,15,null,0),e(1200,23,A,1),
                e(1300,2,A,1),e(1400,1,A,1),e(1600,2,A,1));
        eq(200,used(midnightGap,A)); yes(midnightGap.uncertain.contains(A));
        UsageTimeline.Result midnightRestart=calc(e(700,1,A,1),e(1200,27,null,0),e(1300,18,null,0),e(1400,1,A,1));
        eq(600,used(midnightRestart,A)); yes(midnightRestart.uncertain.contains(A));
        // Fresh lower bounds may shrink; an older monotonic estimate cannot authorize Home.
        UsageBudget beforeStopBudget=new UsageBudget(850,0,700,3000);
        yes(beforeStopBudget.reached(100,2000)); yes(!beforeStopBudget.confirmed(lateStop.knownMillis(A),2000));

        UsageRules rules=new UsageRules(true,Map.of(A,1,B,1440));
        UsageRules round=UsageRules.decode(rules.encode()); yes(round.enabled); yes(round.minutes.equals(rules.minutes));
        yes(!UsageRules.decode("0\n").enabled);
        for(String text:new String[]{"", "1", "2\n", "1\nexample.a=0\n", "1\nexample.a=1441\n", "1\nexample.a=1\nexample.a=2\n", "1\n../app=1\n", "1\nexample.a=01\n"}) invalid(text);
        // Real byte/XML round trips, including the exact old serializer's appended tail.
        yes(xmlRoundTrip("1\n").equals("1\n    "));
        for(boolean enabled:new boolean[]{false,true}) {
            UsageRules empty=new UsageRules(enabled,Map.of());
            yes(!empty.encode().endsWith("\n"));
            yes(xmlRoundTrip(empty.encode()).equals(empty.encode()));
            yes(UsageRules.decode(xmlRoundTrip(empty.encode())).enabled==enabled);
            yes(UsageRules.decode(xmlRoundTrip(empty.encode())).minutes.isEmpty());
        }
        yes(xmlRoundTrip(rules.encode()).equals(rules.encode()));
        yes(UsageRules.decode(xmlRoundTrip(rules.encode())).minutes.equals(rules.minutes));
        UsageRules disabled=UsageRules.decode(xmlRoundTrip(new UsageRules(false,rules.minutes).encode()));
        yes(!disabled.enabled); yes(disabled.minutes.equals(rules.minutes));
        yes(UsageRules.decode("1\n").enabled);
        yes(UsageRules.decode(xmlRoundTrip("1\n")).enabled);
        yes(!UsageRules.decode(xmlRoundTrip("0\n")).enabled);
        yes(UsageRules.decode("1\nexample.a=1\nexample.b=1440\n").minutes.equals(rules.minutes));
        yes(UsageRules.decode(xmlRoundTrip("1\nexample.a=1\nexample.b=1440\n")).minutes.equals(rules.minutes));
        UsageRules oldDisabled=UsageRules.decode(xmlRoundTrip("0\nexample.a=1\nexample.b=1440\n"));
        yes(!oldDisabled.enabled); yes(oldDisabled.minutes.equals(rules.minutes));
        for(String text:new String[]{"2:2", "3:1", "2:1|", "2:1\n", "2:1|example.a=1|example.a=2", "2:1|example.a=0",
                "2:1|example.a=1441", "2:1|../app=1", "2:1|example.a=01", "2:1|example.a=1 ", "2:1|example.a= 1",
                " 1\n", "1\n\t", "1\n        ", "1\n \n", "1\nexample.a=1 \n    ", "1\nexample.a=1\n    bad"}) invalid(text);
        Map<String,Integer> many=new HashMap<>();
        for(int i=0;i<256;i++) many.put("example.app"+i,1440);
        yes(UsageRules.decode(xmlRoundTrip(new UsageRules(true,many).encode())).minutes.equals(many));
        many.put("example.overflow",1); oversized(many);
        Map<String,Integer> longNames=new HashMap<>();
        for(int i=0;i<256;i++) longNames.put("example."+"a".repeat(240)+i,1);
        oversized(longNames); // A constructor may never create a value too large to read back.
        invalid("2:1|"+"a".repeat(32768));
        Map<String,Integer> legacyMaximum=new TreeMap<>();
        for(int i=0;i<127;i++) legacyMaximum.put("example."+"a".repeat(243)+String.format(Locale.ROOT,"%04d",i),1);
        StringBuilder legacyText=new StringBuilder("1\n");
        for(Map.Entry<String,Integer> entry:legacyMaximum.entrySet()) legacyText.append(entry.getKey()).append("=1\n");
        eq(32768,legacyText.length());
        String legacyDisk=xmlRoundTrip(legacyText.toString());
        eq(32772,legacyDisk.length());
        UsageRules migratedMaximum=UsageRules.decode(legacyDisk);
        yes(migratedMaximum.minutes.equals(legacyMaximum));
        eq(32769,migratedMaximum.encode().length());
        yes(UsageRules.decode(xmlRoundTrip(migratedMaximum.encode())).minutes.equals(legacyMaximum));
        invalid(migratedMaximum.encode()+"|");
        invalid(legacyText+"     ");
        yes(UsageRules.eligible(false,false,true,false,true,1));
        yes(!UsageRules.eligible(true,false,true,false,true,1));
        yes(!UsageRules.eligible(false,true,true,false,true,1));
        yes(!UsageRules.eligible(false,false,true,true,true,1));
        yes(!UsageRules.eligible(false,false,true,false,true,2));
        yes(!UsageRules.eligible(false,false,true,false,false,1));
        UsageBudget b=new UsageBudget(20_000,100_000,60_000,500_000);
        eq(40_000,b.delay(100_000,200_000)); eq(10_000,b.delay(100_000,490_000));
        yes(b.reached(140_000,240_000)); yes(!b.reached(140_000,500_000));
        eq(0,b.delay(150_000,250_000)); eq(20_000,b.usedAt(99_000));
        // A stale window estimate can schedule a check, but cannot authorize Home.
        yes(b.reached(150_000,250_000)); yes(!b.confirmed(45_000,250_000));
        UsageBudget fresh=new UsageBudget(45_000,150_000,60_000,500_000);
        eq(15_000,fresh.delay(150_000,250_000)); yes(fresh.confirmed(60_000,265_000));
        yes(!fresh.confirmed(60_000,500_000));
        // Android preferences can mutate memory and notify before a failed disk commit.
        UsagePersistence gate=new UsagePersistence(); final String[] memory={"0\n"};
        yes(!gate.read(()->memory[0]).enabled);
        yes(!gate.write(rules,value->{ memory[0]=value; yes(gate.read(()->memory[0])==null); return false; }));
        yes(gate.read(()->memory[0])==null); // No failed-memory policy may enforce Home.
        yes(!gate.write(rules,value->{ throw new IllegalStateException("disk"); }));
        yes(gate.read(()->memory[0])==null);
        yes(gate.write(new UsageRules(false,Map.of()),value->{memory[0]=value;return true;}));
        yes(!gate.read(()->memory[0]).enabled); // Only an explicitly successful write clears the gate.
        yes(gate.write(rules,value->{memory[0]=value;return true;}));
        yes(gate.read(()->memory[0]).minutes.equals(rules.minutes));
        System.out.println("Usage timeline, rules, safety and deadline checks passed: "+checks);
    }
}
