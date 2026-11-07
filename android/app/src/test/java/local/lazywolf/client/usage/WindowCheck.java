package local.lazywolf.client.usage;

import java.util.*;
import java.io.PrintWriter;
import java.io.StringWriter;

/** Synthetic window metadata only. No Android process, screenshot, window content or network. */
public final class WindowCheck {
    private static int checks;
    private static final String A="example.a",B="example.b";
    private static final List<WindowPolicy.Window> ONE=List.of(w(1,1,true,true),w(10,3,false,false));
    private static final List<WindowPolicy.Window> TWO=List.of(w(2,1,true,true));
    private static WindowPolicy.Window w(int id,int type,boolean active,boolean focus) { return new WindowPolicy.Window(id,type,active,focus); }
    private static void yes(boolean value) { checks++; if(!value) throw new AssertionError("check "+checks); }
    private static void eq(long expected,long actual) { checks++; if(expected!=actual) throw new AssertionError("check "+checks+": "+expected+" != "+actual); }
    private static WindowPolicy.Proof start(WindowPolicy p,long now) { return p.event(true,1,A,false,now,now,ONE,true); }
    public static void main(String[] args) {
        WindowPolicy p=new WindowPolicy();
        yes(p.confirm(ONE,true,1000)==null); // A snapshot cannot invent a package binding.
        WindowPolicy.Proof first=start(p,1000); yes(first!=null);
        eq(60_000,p.continuous(p.confirm(ONE,true,61_000),61_000));
        WindowPolicy.Proof repeated=p.event(true,1,A,false,61_000,61_000,ONE,true);
        yes(WindowPolicy.same(first,repeated)); eq(60_000,p.continuous(first,61_000));
        yes(p.confirm(ONE,false,61_001)==null); eq(0,p.continuous(first,61_002));
        yes(p.confirm(ONE,true,61_003)==null); // Unlock alone cannot recover a lost segment.
        start(p,62_000); yes(p.confirm(List.of(w(1,1,true,true),w(2,1,false,false)),true,62_100)==null);
        start(p,63_000); yes(p.confirm(List.of(w(1,1,true,true),w(10,3,false,true)),true,63_100)==null);
        start(p,64_000); yes(p.confirm(List.of(w(1,1,true,true),w(11,99,false,false)),true,64_100)==null);
        start(p,65_000); yes(p.confirm(List.of(w(1,1,false,true)),true,65_100)==null);
        start(p,66_000); yes(p.confirm(List.of(w(1,1,true,false)),true,66_100)==null);
        start(p,67_000); yes(p.event(false,1,null,true,67_100,67_100,ONE,true)==null);
        yes(p.confirm(ONE,true,67_200)==null); // Reused ID requires another real state event.
        start(p,68_000); yes(p.event(true,1,B,false,68_100,68_100,ONE,true)==null);
        yes(p.event(true,1,B,false,68_200,68_200,ONE,true)!=null);
        p = new WindowPolicy(); yes(p.event(true,-1,A,false,70_000,70_000,ONE,true)==null);
        yes(p.event(true,1,A,false,70_000,73_000,ONE,true)==null);
        yes(p.event(true,1,A,false,74_000,73_000,ONE,true)==null);
        WindowPolicy.Proof reordered=start(p,75_000);
        yes(WindowPolicy.same(reordered,p.event(true,1,A,false,74_000,75_100,ONE,true)));

        // State may arrive during a two-window transition. Keep a bounded binding, never its elapsed time.
        p = new WindowPolicy();
        yes(p.event(true,1,A,false,1000,1000,List.of(w(1,1,false,false),w(2,1,true,true)),true)==null);
        yes(p.confirm(List.of(w(1,1,false,false),w(2,1,true,true)),true,1100)==null);
        p.breakFocus();
        WindowPolicy.Proof pending=p.event(false,1,null,false,1200,1200,ONE,true);
        yes(pending!=null); eq(1200,pending.since); eq(0,p.continuous(pending,1200));
        p = new WindowPolicy(); p.event(true,1,A,false,1000,1000,List.of(w(1,1,false,false),w(2,1,true,true)),true);
        yes(p.event(false,1,null,false,4000,4000,ONE,true)==null);
        p = new WindowPolicy(); p.event(true,1,A,false,1000,1000,List.of(w(1,1,false,false),w(2,1,true,true)),true);
        yes(p.event(false,1,null,true,1100,1100,ONE,true)==null);

        p = new WindowPolicy(); first=start(p,1000);
        eq(31_000,p.endedAt(true,2,31_000,31_200,TWO,true)); // Excludes callback delay.
        yes(p.endedAt(true,2,31_000,34_000,TWO,true)==null);
        yes(p.endedAt(true,2,31_000,31_200,List.of(w(1,1,false,false),w(2,1,true,true)),true)==null);
        yes(p.endedAt(true,2,31_000,31_200,TWO,false)==null);
        yes(p.endedAt(false,2,31_000,31_200,TWO,true)==null);
        WindowPolicy.Proof nextDay=p.restart(p.confirm(ONE,true,40_000),40_000);
        yes(nextDay!=null); yes(!WindowPolicy.same(first,nextDay)); eq(0,p.continuous(nextDay,40_000));
        p = new WindowPolicy(); yes(p.restart(first,50_000)==null);

        // Two clean 30-second segments, persisted and reopened, satisfy a one-minute daily limit.
        UsageTotals.Gate gate=new UsageTotals.Gate(); final String[] disk={null};
        UsageTotals totals=gate.read(()->disk[0]); eq(0,totals.used(0,A));
        UsageSegment s1=new UsageSegment(0,86_400_000,1000,10_000,0,0);
        long firstTotal=s1.total(31_000,40_000); eq(30_000,firstTotal);
        yes(gate.write(totals.with(0,A,firstTotal),value->{disk[0]=value;return true;}));
        UsageTotals reopened=new UsageTotals.Gate().read(()->disk[0]); eq(30_000,reopened.used(0,A));
        // The earlier system 20 seconds overlap the local 30 seconds, so take max before adding.
        UsageSegment s2=new UsageSegment(0,86_400_000,50_000,59_000,20_000,reopened.used(0,A));
        eq(60_000,s2.total(80_000,89_000));
        yes(gate.write(reopened.with(0,A,s2.total(80_000,89_000)),value->{disk[0]=value;return true;}));
        eq(60_000,new UsageTotals.Gate().read(()->disk[0]).used(0,A));
        eq(0,new UsageTotals.Gate().read(()->disk[0]).used(86_400_000,A));
        UsageSegment systemHigher=new UsageSegment(0,86_400_000,1000,10_000,50_000,30_000);
        eq(60_000,systemHigher.total(11_000,20_000));
        yes(systemHigher.clockMatches(11_000,20_000)); yes(!systemHigher.clockMatches(11_000,90_000));
        yes(systemHigher.clockMatches(86_391_000,86_400_000)); // Natural next-day boundary remains monotonic.
        yes(!systemHigher.clockMatches(86_391_000,90_000_000)); // A jumped clock cannot reuse the old window interval.
        try { systemHigher.total(11_000,86_400_000); throw new AssertionError(); } catch(IllegalArgumentException expected) { checks++; }
        // Failed disk writes must never make their new value authoritative, even if memory changed.
        UsageTotals last=gate.read(()->disk[0]);
        yes(!gate.write(last.with(0,A,90_000),value->{disk[0]=value;return false;}));
        yes(gate.read(()->disk[0])==null);
        yes(!gate.write(last,value->true));
        yes(gate.retry(value->{disk[0]=value;return true;})); eq(60_000,gate.read(()->disk[0]).used(0,A));
        // Ambiguous segments have no valid end proof and therefore never reach the writer.
        p = new WindowPolicy(); start(p,1000); yes(p.endedAt(true,2,31_000,31_000,List.of(w(1,1,true,true),w(2,1,false,false)),true)==null);
        eq(60_000,gate.read(()->disk[0]).used(0,A));
        for(String bad:new String[]{"", "1:01", "1:0|example.a=-1", "1:0|example.a=1|example.a=2", "1:0|../bad=1", "1:0\n"}) {
            try { UsageTotals.decode(bad); throw new AssertionError(bad); } catch(IllegalArgumentException expected) { checks++; }
        }
        yes(UsageTotals.decode(new UsageTotals(1000,Map.of(A,60_000L)).encode()).millis.equals(Map.of(A,60_000L)));
        // Dumping never probes windows or mutates the active proof, and omits observed values.
        WindowPolicy dumpPolicy=new WindowPolicy();
        WindowPolicy.Proof dumpProof=dumpPolicy.event(true,7654321,A,false,12345678,12345678,
                List.of(w(7654321,1,true,true)),true);
        StringWriter dumpText=new StringWriter(); dumpPolicy.dump(new PrintWriter(dumpText));
        yes(!dumpText.toString().contains(A)); yes(!dumpText.toString().contains("7654321"));
        yes(!dumpText.toString().contains("12345678")); yes(WindowPolicy.same(dumpProof,dumpPolicy.current()));
        yes(dumpText.toString().contains("POLICY_BIND=1"));

        // Production coordinator, including the same confirm calls made by reconcile/worker/deadline.
        UsageWindowTracker<UsageSegment> tracker=new UsageWindowTracker<>();
        WindowPolicy.Proof firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        yes(firstApp!=null); yes(WindowPolicy.same(firstApp,tracker.confirm(ONE,true,1100)));
        UsageSegment firstPart=new UsageSegment(0,86_400_000,firstApp.since,10_000,0,0);
        UsageWindowTracker.Update<UsageSegment> handoff=tracker.event(true,2,B,false,false,false,
                31_000,31_100,ONE,true,firstPart,firstApp);
        yes(tracker.pending()); yes(handoff.proof==null); yes(handoff.closed==null);
        yes(tracker.confirm(ONE,true,31_110)==null); // Reconcile cannot restart the old deadline.
        yes(!WindowPolicy.same(firstApp,tracker.confirm(ONE,true,31_120))); // Old worker cannot reinstall it.
        handoff=tracker.event(false,2,null,true,false,false,31_130,31_150,TWO,true,null,null);
        yes(handoff.proof!=null); yes(!tracker.pending()); yes(handoff.closed!=null);
        eq(29_150,handoff.closed.end); eq(33_000,handoff.closed.expires); eq(31_150,handoff.proof.since);
        long firstThirty=handoff.closed.value.total(handoff.closed.end,40_150); eq(28_150,firstThirty);
        WindowPolicy.Proof secondApp=handoff.proof;
        yes(WindowPolicy.same(secondApp,tracker.event(false,1,null,false,true,false,31_160,31_160,TWO,true,null,null).proof));
        yes(WindowPolicy.same(secondApp,tracker.confirm(TWO,true,31_170)));
        List<WindowPolicy.Window> THIRD=List.of(w(3,1,true,true));
        tracker.event(true,3,A,false,false,false,33_000,33_000,TWO,true,null,null);
        yes(tracker.confirm(THIRD,true,33_010)==null); // Late old worker may see the new list before ADDED.
        WindowPolicy.Proof back=tracker.event(false,3,null,true,false,false,33_020,33_100,THIRD,true,null,null).proof;
        yes(back!=null&&back.pkg.equals(A)); eq(33_100,back.since);
        tracker.event(false,2,null,false,true,false,33_110,33_110,THIRD,true,null,null);
        UsageSegment secondPart=new UsageSegment(0,86_400_000,back.since,42_100,20_000,firstThirty);
        yes(WindowPolicy.same(back,tracker.confirm(THIRD,true,63_100)));
        eq(58_150,secondPart.total(63_100,72_100)); // A short uncertain transition tail is not charged.
        eq(60_000,secondPart.total(64_950,73_950)); // The second visit continues from the saved daily total.
        yes(WindowPolicy.same(back,tracker.confirm(THIRD,true,63_101))); // Save/HOME proof recheck.

        // Cross-source ordering is allowed only inside the fresh window, with no backdated time.
        p = new WindowPolicy(); p.event(false,1,null,true,false,2000,2000,ONE,true);
        WindowPolicy.Proof crossSource=p.event(true,1,A,false,false,1900,2100,ONE,true);
        yes(crossSource!=null); eq(2100,crossSource.since);
        yes(WindowPolicy.same(crossSource,p.event(false,1,null,true,false,2150,2150,ONE,true)));
        p = new WindowPolicy(); yes(p.event(true,2,B,false,false,1000,1000,ONE,true)==null);
        yes(p.confirm(ONE,true,1100)==null);
        yes(p.event(false,2,null,true,false,1200,1200,TWO,true)!=null);
        p = new WindowPolicy(); yes(p.event(true,-1,A,false,false,1000,1000,ONE,true)==null);
        yes(p.event(false,1,null,true,false,1100,1100,ONE,true)==null); // Never guess undefined STATE from focused window.
        p = new WindowPolicy(); start(p,1000); p.event(false,1,null,false,true,1200,1200,ONE,true);
        yes(p.event(true,1,A,false,false,1100,1300,ONE,true)==null); // Removed identity cannot revive via a late STATE.
        yes(p.event(true,1,B,false,false,1400,1400,ONE,true)!=null); // Fresh STATE can identify a new lifetime.
        p = new WindowPolicy(); start(p,1000); yes(p.event(false,1,null,true,false,4000,4000,ONE,true)==null);
        yes(p.event(true,1,A,false,false,3500,4100,ONE,true)==null);
        p = new WindowPolicy(); for(int id=1;id<=65;id++) p.event(false,id,null,false,true,1000,1000,ONE,true);
        yes(p.event(true,1,A,false,false,1500,1500,ONE,true)==null); // Barrier overflow fails open, never forgets into enforcement.
        yes(p.event(true,1,A,false,false,3001,3001,ONE,true)!=null);

        // A transition expires without a timer creating proof or saving any duration.
        tracker = new UsageWindowTracker<>(); firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        tracker.event(true,2,B,false,false,false,31_000,31_000,ONE,true,firstPart,firstApp);
        yes(tracker.expire(33_000)); yes(!tracker.pending()); yes(tracker.current()==null);
        yes(tracker.event(false,2,null,true,false,false,33_010,33_010,TWO,true,null,null).closed==null);
        tracker = new UsageWindowTracker<>(); firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        tracker.event(true,2,B,false,false,false,31_000,31_000,ONE,true,firstPart,firstApp);
        yes(tracker.event(false,2,null,false,true,false,31_100,31_100,ONE,true,null,null).closed==null);
        yes(!tracker.pending());
        yes(tracker.event(true,2,B,false,false,false,31_050,31_200,TWO,true,null,null).proof==null);
        tracker = new UsageWindowTracker<>(); firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        tracker.event(true,2,B,false,false,false,31_000,31_000,ONE,true,firstPart,firstApp);
        yes(tracker.confirm(ONE,false,31_100)==null); yes(!tracker.pending());
        tracker = new UsageWindowTracker<>(); firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        tracker.event(true,2,B,false,false,false,31_000,31_000,ONE,true,firstPart,firstApp);
        yes(tracker.event(false,2,null,true,false,false,31_100,31_100,
                List.of(w(1,1,false,false),w(2,1,true,true)),true,null,null).closed==null);
        yes(!tracker.pending());
        // Lifecycle cancellation cannot erase a still-fresh removed-ID barrier.
        tracker = new UsageWindowTracker<>();
        tracker.event(false,1,null,false,true,false,1000,1000,ONE,true,null,null);
        tracker.clear();
        yes(tracker.event(true,1,A,false,false,false,950,1100,ONE,true,null,null).proof==null);
        yes(tracker.event(true,1,B,false,false,false,1200,1200,ONE,true,null,null).proof!=null);
        tracker = new UsageWindowTracker<>();
        firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        tracker.event(true,2,B,false,false,false,31_000,31_000,ONE,true,firstPart,firstApp);
        tracker.event(false,7,null,false,true,false,32_900,32_900,ONE,true,null,null);
        yes(tracker.expire(33_000));
        yes(tracker.event(true,7,A,false,false,false,32_800,33_100,List.of(w(7,1,true,true)),true,null,null).proof==null);
        p = new WindowPolicy();
        for(int id=1;id<=65;id++) p.event(false,id,null,false,true,1000,1000,ONE,true);
        p.clear();
        yes(p.event(true,1,A,false,false,1500,1500,ONE,true)==null);
        yes(p.event(true,1,A,false,false,3001,3001,ONE,true)!=null);
        tracker = new UsageWindowTracker<>();
        firstApp=tracker.event(true,1,A,false,false,false,1000,1000,ONE,true,null,null).proof;
        tracker.event(true,2,B,false,false,false,31_000,31_000,ONE,true,firstPart,firstApp);
        UsageWindowTracker.Update<UsageSegment> earlyRemoval=tracker.event(false,1,null,false,true,false,
                30_500,31_200,TWO,true,null,null);
        yes(earlyRemoval.closed==null); yes(earlyRemoval.proof!=null&&earlyRemoval.proof.pkg.equals(B));
        yes(WindowPolicy.same(earlyRemoval.proof,tracker.event(false,2,null,true,false,false,
                31_250,31_250,TWO,true,null,null).proof));
        // An uninstall epoch rejects a pre-uninstall UI submission and unsaved active segment,
        // even when there was no old aggregate entry for that segment yet.
        UsageWriteEpoch cleanupEpoch=new UsageWriteEpoch();
        long oldUi=cleanupEpoch.stamp(), oldSegment=cleanupEpoch.stamp();
        yes(cleanupEpoch.accepts(oldUi)); cleanupEpoch.beginCleanup();
        yes(!cleanupEpoch.accepts(oldSegment)); cleanupEpoch.finishCleanup();
        yes(!cleanupEpoch.accepts(oldUi)); yes(cleanupEpoch.accepts(cleanupEpoch.stamp()));
        UsagePersistence cleanupRules=new UsagePersistence();
        final String[] ruleDisk={new UsageRules(false,Map.of(A,1,B,30)).encode()};
        yes(cleanupRules.read(()->ruleDisk[0])!=null);
        yes(!cleanupRules.removePackages(Set.of(A),()->ruleDisk[0],value->{ruleDisk[0]=value;return false;}));
        yes(cleanupRules.read(()->ruleDisk[0])==null);
        yes(cleanupRules.removePackages(Set.of(A),()->ruleDisk[0],value->{ruleDisk[0]=value;return true;}));
        UsageRules cleanedRules=cleanupRules.read(()->ruleDisk[0]);
        yes(!cleanedRules.enabled); yes(cleanedRules.minutes.equals(Map.of(B,30)));
        UsageTotals.Gate cleanupTotals=new UsageTotals.Gate();
        final String[] totalDisk={new UsageTotals(1000,Map.of(A,60_000L,B,42_000L)).encode()};
        yes(cleanupTotals.read(()->totalDisk[0])!=null);
        yes(!cleanupTotals.removePackages(Set.of(A),()->totalDisk[0],value->{totalDisk[0]=value;return false;}));
        yes(cleanupTotals.read(()->totalDisk[0])==null);
        yes(cleanupTotals.removePackages(Set.of(A),()->totalDisk[0],value->{totalDisk[0]=value;return true;}));
        UsageTotals cleanedTotals=cleanupTotals.read(()->totalDisk[0]);
        eq(1000,cleanedTotals.day); yes(cleanedTotals.millis.equals(Map.of(B,42_000L)));
        yes(!new UsagePersistence().removePackages(Set.of(A),()->"corrupt",value->{throw new AssertionError("must preserve unknown data");}));
        yes(!new UsageTotals.Gate().removePackages(Set.of(A),()->"corrupt",value->{throw new AssertionError("must preserve unknown data");}));
        yes(!cleanupRules.removePackages(Set.of(B),()->"corrupt",value->{throw new AssertionError("do not overwrite new corruption with an old snapshot");}));
        yes(!cleanupTotals.removePackages(Set.of(B),()->"corrupt",value->{throw new AssertionError("do not overwrite new corruption with an old snapshot");}));
        yes(UsageDisplay.millis(null,0)==null); eq(60_000,UsageDisplay.millis(null,60_000));
        eq(60_000,UsageDisplay.millis(20_000L,60_000)); eq(70_000,UsageDisplay.millis(70_000L,60_000));
        System.out.println("Window identity, daily accumulation and persistence checks passed: "+checks);
    }
}
