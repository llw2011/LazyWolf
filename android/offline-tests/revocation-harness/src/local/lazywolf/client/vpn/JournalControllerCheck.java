package local.lazywolf.client.vpn;

import android.content.Intent;
import android.net.Network;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;
import java.util.UUID;

/** Runs the actual compiled controller with deterministic fake journal/backend/host queues. */
public final class JournalControllerCheck {
    static int checks;
    static void check(boolean ok,String why) { checks++; if(!ok) throw new AssertionError(why); }
    static final class Storage implements DesiredConnectionJournal.Storage {
        DesiredConnectionJournal.Record value=DesiredConnectionJournal.Companion.getFIRST_INSTALL();
        boolean failStop,failActive,failRead;
        public DesiredConnectionJournal.Record read() {
            return failRead ? DesiredConnectionJournal.Companion.getUNKNOWN() : value;
        }
        public boolean write(DesiredConnectionJournal.Record next) {
            if ((failStop && next.getDesired()!=DesiredConnectionJournal.Desired.ACTIVE) ||
                    (failActive && next.getDesired()==DesiredConnectionJournal.Desired.ACTIVE)) return false;
            value=next; return true;
        }
    }
    static AppStartCommand command(RevocationOrderCheck.Rig r,int index) {
        Intent i=r.context.serviceIntents.get(index);
        return new AppStartCommand(i.getStringExtra("local.lazywolf.client.START_PROCESS"),
            i.getLongExtra("local.lazywolf.client.START_SEQUENCE",-1));
    }
    static void start(RevocationOrderCheck.Rig r,RevocationOrderCheck.Host h) {
        r.enableSession(h); int before=r.context.serviceRequests;
        r.controller.connect();
        check(r.context.serviceRequests==before,"service launched before ACTIVE write");
        r.settle();
        check(r.context.serviceRequests==before+1,"confirmed ACTIVE did not launch");
        check(r.controller.acceptsStartCommand(command(r,before),true),"fresh token rejected");
        r.controller.start(h,null,false); r.settle();
        check(r.backend.starts>0,"fake backend not started");
    }
    static void stopBeforeActiveCompletes() {
        var r=new RevocationOrderCheck.Rig(); int[] done={0};
        r.controller.connect();
        check(r.context.serviceRequests==0,"ACTIVE must be async");
        r.controller.disconnect(() -> {done[0]++;return Unit.INSTANCE;});
        check(done[0]==0 && r.state.getPhase()==VpnState.Phase.STOPPING,"STOP confirmed before persistence");
        check(!r.controller.acceptsStartCommand(null,false),"unmarked start during STOP");
        r.settle();
        check(r.context.serviceRequests==0 && done[0]==1 && r.state.getPhase()==VpnState.Phase.STOPPED,"cancelled ACTIVE launched");
        check(r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.STOPPED,"final intent not STOPPED");
    }
    static void stopWaitsForBothAndFailure() {
        var r=new RevocationOrderCheck.Rig(); var h=new RevocationOrderCheck.Host(); start(r,h); int[] done={0};
        r.controller.disconnect(() -> {done[0]++;return Unit.INSTANCE;});
        r.worker.drain(); Handler.drain();
        check(done[0]==0 && r.state.getPhase()==VpnState.Phase.STOPPING,"cleanup alone confirmed STOP");
        r.journalWorker.drain(); Handler.drain(); r.settle();
        check(done[0]==1 && r.state.getPhase()==VpnState.Phase.STOPPED && r.backend.stops==1,"both acknowledgements not honored");
        var again=new RevocationOrderCheck.Host(); start(r,again);
        r.intentStore.failStop=true; int[] bad={0};
        r.controller.disconnect(() -> {bad[0]++;return Unit.INSTANCE;}); r.settle();
        check(bad[0]==0 && r.state.getPhase()==VpnState.Phase.ERROR && "vpn_cleanup".equals(r.state.getErrorCode()),
            "failed STOP reported success");
        check(!r.controller.acceptsStartCommand(null,false),"failed STOP reopened in same process");
        int requests=r.context.serviceRequests; r.controller.connect();
        check(r.context.serviceRequests==requests,"uncertain journal allowed reconnect");
        r.intentStore.failStop=false; r.controller.disconnect(null); r.settle();
        check(r.state.getPhase()==VpnState.Phase.STOPPED,"explicit STOP retry did not recover");
    }
    static void coldAndFreshGeneration() {
        var stopped=new RevocationOrderCheck.Rig();
        check(!stopped.controller.acceptsStartCommand(null,false),"cold STOP accepted");
        var activeStore=new Storage();
        activeStore.value=new DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE,UUID.randomUUID());
        var active=new RevocationOrderCheck.Rig(activeStore);
        check(active.state.getPhase()==VpnState.Phase.ERROR,"cold ACTIVE claimed disconnected");
        check(active.controller.acceptsStartCommand(null,false),"cold ACTIVE must attempt platform-authorized recovery");
        var unknownStore=new Storage(); unknownStore.failRead=true;
        var unknown=new RevocationOrderCheck.Rig(unknownStore);
        check(unknown.state.getPhase()==VpnState.Phase.ERROR && !unknown.controller.acceptsStartCommand(null,false),"unknown cold started");
        var r=new RevocationOrderCheck.Rig(); var oldHost=new RevocationOrderCheck.Host(); start(r,oldHost);
        AppStartCommand old=command(r,0); UUID oldGen=r.intentStore.value.getGeneration();
        r.controller.disconnect(null); r.settle(); var next=new RevocationOrderCheck.Host(); start(r,next);
        check(!oldGen.equals(r.intentStore.value.getGeneration()),"explicit reconnect reused generation");
        check(!r.controller.acceptsStartCommand(old,true),"old process token accepted");
        r.controller.disconnect(null); r.settle();
    }
    static void revokeAndServiceDestroy() {
        var r=new RevocationOrderCheck.Rig(); var h=new RevocationOrderCheck.Host(); start(r,h);
        r.controller.platformRevoked(h,null);
        check(!r.controller.acceptsStartCommand(null,false),"unbound revoke did not fence immediately");
        r.settle();
        check(r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.REVOKED,"revoke not persisted");
        check(r.state.getPhase()==VpnState.Phase.ERROR,"revoke shown as user STOP");
        var s=new RevocationOrderCheck.Rig(); var h2=new RevocationOrderCheck.Host(); start(s,h2);
        s.controller.stop(h2); s.settle();
        check(s.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.ACTIVE &&
              s.state.getPhase()==VpnState.Phase.ERROR,"system service destruction reported confirmed STOP");
    }
    static void alwaysOnChangesDuringDeletion() {
        var r=new RevocationOrderCheck.Rig(); var host=new LwVpnService();
        r.controller.start(host,null,false); int[] calls={0}; boolean[] result={true};
        r.controller.disconnectForDeletion(ok -> { calls[0]++;result[0]=ok;return Unit.INSTANCE; });
        check(calls[0]==1 && !result[0],"always-on change left deletion waiter pending");
        check(!r.controller.beginProfileEdit(),"active session should block profile edit");
    }
    /** A late delivery of a command withdrawn by deletion must not start a profile saved afterwards. */
    static void cancelledCommandCannotStartAfterDeletion() {
        var r=new RevocationOrderCheck.Rig(); var oldHost=new RevocationOrderCheck.Host(); var late=new RevocationOrderCheck.Host();
        r.enableSession(late);
        r.controller.connect(); r.settle();
        check(r.context.serviceRequests==1,"connect did not request the Service");
        AppStartCommand cmd=command(r,0); int[] deletion={0};
        r.controller.disconnectForDeletion(ok -> { deletion[0]=ok?1:-1; if(ok) r.controller.endProfileEdit(); return Unit.INSTANCE; });
        // Synthetic unrelated pre-start failure consumes the pending cancellation.
        r.controller.fail(oldHost,"vpn_permission"); r.settle();
        check(deletion[0]==1,"synthetic precondition: deletion not completed");
        check(!r.controller.acceptsStartCommand(cmd,true),"withdrawn command token accepted");
        r.controller.start(late,null,false); r.settle();
        check(r.backend.starts==0 && late.finishes==1,"withdrawn command started a profile saved after deletion");
        var next=new RevocationOrderCheck.Host(); start(r,next);
        r.controller.disconnect(null); r.settle();
        check(r.state.getPhase()==VpnState.Phase.STOPPED,"fresh command after fence did not stop cleanly");
    }
    static final DesiredConnectionJournal.Desired ACTIVE=DesiredConnectionJournal.Desired.ACTIVE;
    /** SERVICE_INTERFACE (system always-on / boot) records ACTIVE, then connects; null intents keep journal gating. */
    static void systemAlwaysOnStart(DesiredConnectionJournal.Record initial,String label) {
        var store=new Storage(); store.value=initial;
        var r=new RevocationOrderCheck.Rig(store); var h=new RevocationOrderCheck.Host(); r.enableSession(h);
        check(!r.controller.acceptsStartCommand(null,false),label+": null intent bypassed journal gating");
        check(!r.controller.acceptsStartCommand(null,true,true),label+": app action treated as system start");
        check(r.controller.acceptsStartCommand(null,false,true),label+": SERVICE_INTERFACE rejected");
        r.controller.startSystemAlwaysOn(h,null);
        check(r.backend.starts==0 && store.value==initial,label+": started before the ACTIVE write");
        r.settle();
        check(store.value.getDesired()==ACTIVE && store.value.getGeneration()!=null,label+": ACTIVE not recorded");
        check(r.backend.starts==1 && h.finishes==0,label+": always-on start did not connect");
        // In-app Disconnect before establish confirms always-on: STOPPED is written...
        r.controller.disconnect(null); r.settle();
        check(store.value.getDesired()==DesiredConnectionJournal.Desired.STOPPED && r.state.getPhase()==VpnState.Phase.STOPPED,
            label+": in-app disconnect did not stop");
        check(!r.controller.acceptsStartCommand(null,false),label+": sticky restart after disconnect accepted");
        // ...and a later system always-on start records ACTIVE again.
        var again=new RevocationOrderCheck.Host(); r.enableSession(again);
        check(r.controller.acceptsStartCommand(null,false,true),label+": system relaunch after disconnect rejected");
        r.controller.startSystemAlwaysOn(again,null); r.settle();
        check(store.value.getDesired()==ACTIVE && r.backend.starts==2,label+": system relaunch did not reconnect");
        r.controller.disconnect(null); r.settle();
    }
    static void systemAlwaysOnSafety() {
        // UNKNOWN stays fail-closed and is not overwritten.
        var unknown=new Storage(); unknown.failRead=true;
        var u=new RevocationOrderCheck.Rig(unknown);
        check(!u.controller.acceptsStartCommand(null,false,true),"SERVICE_INTERFACE overrode UNKNOWN");
        check(unknown.value==DesiredConnectionJournal.Companion.getFIRST_INSTALL(),"UNKNOWN journal rewritten");
        check(u.controller.desiredStateUncertain(),"UNKNOWN rejection not reported for the user notification");
        // Existing ACTIVE keeps its generation.
        var activeStore=new Storage(); UUID gen=UUID.randomUUID();
        activeStore.value=new DesiredConnectionJournal.Record(ACTIVE,gen);
        var a=new RevocationOrderCheck.Rig(activeStore); var ah=new RevocationOrderCheck.Host(); a.enableSession(ah);
        check(a.controller.acceptsStartCommand(null,false,true),"SERVICE_INTERFACE rejected on cold ACTIVE");
        a.controller.startSystemAlwaysOn(ah,null); a.settle();
        check(a.backend.starts==1 && gen.equals(activeStore.value.getGeneration()),"system start replaced ACTIVE generation");
        a.controller.disconnect(null); a.settle();
        // A user stop issued after acceptance but before the ACTIVE write completes wins.
        var s=new RevocationOrderCheck.Rig(); var sh=new RevocationOrderCheck.Host(); s.enableSession(sh);
        check(s.controller.acceptsStartCommand(null,false,true),"fresh SERVICE_INTERFACE rejected");
        check(!s.controller.desiredStateUncertain(),"readable journal reported as uncertain");
        s.controller.startSystemAlwaysOn(sh,null);
        s.controller.disconnect(null); s.settle();
        check(s.backend.starts==0 && sh.finishes==1,"stop after always-on acceptance lost");
        check(s.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.STOPPED && s.state.getPhase()==VpnState.Phase.STOPPED,
            "stop after always-on acceptance not persisted last");
        // A failed ACTIVE write fails closed.
        var failStore=new Storage(); failStore.failActive=true;
        var f=new RevocationOrderCheck.Rig(failStore); var fh=new RevocationOrderCheck.Host(); f.enableSession(fh);
        check(f.controller.acceptsStartCommand(null,false,true),"SERVICE_INTERFACE rejected before failure");
        f.controller.startSystemAlwaysOn(fh,null); f.settle();
        check(f.backend.starts==0 && fh.finishes==1 && f.state.getPhase()==VpnState.Phase.ERROR &&
            "vpn_cleanup".equals(f.state.getErrorCode()),"failed ACTIVE write still connected");
        check(fh.abandoned==1,"failed ACTIVE write did not notify the user");
        check(!f.controller.acceptsStartCommand(null,false,true),"uncertain journal accepted another system start");
        // A pending app command is not raced by a system start.
        var p=new RevocationOrderCheck.Rig(); p.controller.connect(); p.settle();
        check(!p.controller.acceptsStartCommand(null,false,true),"system start raced a pending app command");
        // A host destroyed while its ACTIVE write is queued never starts.
        var d=new RevocationOrderCheck.Rig(); var dh=new RevocationOrderCheck.Host(); d.enableSession(dh);
        check(d.controller.acceptsStartCommand(null,false,true),"SERVICE_INTERFACE rejected before destroy");
        d.controller.startSystemAlwaysOn(dh,null); d.controller.stop(dh); d.settle();
        check(d.backend.starts==0,"destroyed system host started a session");
        check(d.intentStore.value.getDesired()!=ACTIVE,"destroyed system host left ACTIVE with no tunnel");
        check(dh.abandoned==1,"destroyed system host did not notify the user");
        // ...and when replacing its ACTIVE fails, the journal is uncertain and reported.
        var du=new Storage(); du.failStop=true;
        var e=new RevocationOrderCheck.Rig(du); var eh=new RevocationOrderCheck.Host(); e.enableSession(eh);
        e.controller.startSystemAlwaysOn(eh,null); e.controller.stop(eh); e.settle();
        check(e.backend.starts==0 && eh.abandoned==1,"destroyed system host (failed REVOKED) not notified");
        check(e.controller.desiredStateUncertain() && e.state.getPhase()==VpnState.Phase.ERROR &&
            "vpn_cleanup".equals(e.state.getErrorCode()),"failed REVOKED after destroy not uncertain: "+e.state);
        // A user stop after acceptance owns the journal: destroying the host then is no failure.
        var g=new RevocationOrderCheck.Rig(); var gh=new RevocationOrderCheck.Host(); g.enableSession(gh);
        g.controller.startSystemAlwaysOn(gh,null); g.controller.disconnect(null); g.controller.stop(gh); g.settle();
        check(g.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.STOPPED && gh.abandoned==0,
            "user stop then destroy not STOPPED or notified as a failure");
    }
    /** A SERVICE_INTERFACE start for a new Service instance accepted while the old instance's session is still stopping. */
    static RevocationOrderCheck.Host[] queueSystemStartWhileStopping(RevocationOrderCheck.Rig r,boolean userDisconnect,String label) {
        var old=new RevocationOrderCheck.Host(); r.enableSession(old);
        check(r.controller.acceptsStartCommand(null,false,true),label+": first system start rejected");
        r.controller.startSystemAlwaysOn(old,null); r.settle();
        check(r.backend.starts==1 && old.finishes==0,label+": first system start did not connect");
        if (userDisconnect) r.controller.disconnect(null);
        // Android destroys the old instance; its cleanup is still queued on the worker.
        r.controller.stop(old);
        check(r.state.getPhase()==VpnState.Phase.STOPPING,label+": old session not stopping");
        var fresh=new RevocationOrderCheck.Host(); fresh.enabled=true;
        check(r.controller.acceptsStartCommand(null,false,true),label+": SERVICE_INTERFACE rejected while stopping");
        r.controller.startSystemAlwaysOn(fresh,null);
        // The ACTIVE write completes before the old session's cleanup does.
        r.journalWorker.drain(); Handler.drain(); r.journalWorker.drain(); Handler.drain();
        check(fresh.finishes==0,label+": system start for the new instance was dropped while stopping");
        check(r.backend.starts==1,label+": new instance started before the old cleanup finished");
        check(r.intentStore.value.getDesired()==ACTIVE,label+": ACTIVE not recorded");
        return new RevocationOrderCheck.Host[]{old,fresh};
    }
    static void systemStartQueuedBehindStoppingSession() {
        for (boolean disconnect : new boolean[]{false,true}) {
            String label=disconnect?"system start after in-app disconnect":"system start after old instance destroyed";
            var r=new RevocationOrderCheck.Rig(); var hosts=queueSystemStartWhileStopping(r,disconnect,label);
            r.settle();
            check(hosts[0].finishes==1,label+": old instance not finished");
            check(r.backend.starts==2 && hosts[1].finishes==0,label+": queued start did not connect the new instance");
            check(r.intentStore.value.getDesired()==ACTIVE,label+": journal not ACTIVE after queued start");
            check(r.state.getPhase()!=VpnState.Phase.STOPPED && r.state.getPhase()!=VpnState.Phase.STOPPING &&
                r.state.getPhase()!=VpnState.Phase.ERROR,label+": new instance not running: "+r.state);
            r.controller.disconnect(null); r.settle();
            check(r.state.getPhase()==VpnState.Phase.STOPPED && hosts[1].finishes==1,label+": new instance did not stop");
        }
        // A user stop, a revoke (either instance) or destroying the new instance while queued wins.
        for (String action : new String[]{"stop","revoke_old","revoke_new","destroy_new","cleanup_failure"}) {
            String label="queued system start then "+action;
            var r=new RevocationOrderCheck.Rig();
            var hosts=queueSystemStartWhileStopping(r,false,label);
            switch (action) {
                case "stop": r.controller.disconnect(null); break;
                case "revoke_old": r.controller.platformRevoked(hosts[0],null); break;
                case "revoke_new": r.controller.platformRevoked(hosts[1],null); break;
                case "destroy_new": r.controller.discardDeferredStart(hosts[1]); r.controller.stop(hosts[1]); break;
                default: r.backend.failStop=true; break;
            }
            r.settle();
            check(r.backend.starts==1,label+": queued system start still connected");
            check(hosts[0].finishes==1,label+": old instance not finished");
            if (!action.equals("destroy_new")) check(hosts[1].finishes==1,label+": queued instance not finished");
            if (action.equals("stop")) check(r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.STOPPED,label+": STOPPED not last");
            if (action.startsWith("revoke")) check(r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.REVOKED,label+": REVOKED not last");
            if (action.equals("cleanup_failure") || action.equals("destroy_new")) {
                if (action.equals("cleanup_failure")) check(r.state.getPhase()==VpnState.Phase.ERROR &&
                    "vpn_cleanup".equals(r.state.getErrorCode()),label+": cleanup failure not reported: "+r.state);
                check(r.intentStore.value.getDesired()!=ACTIVE,label+": dropped start left ACTIVE with no tunnel");
                check(hosts[1].abandoned==1,label+": dropped start did not notify the user");
            } else check(hosts[1].abandoned==0,label+": user stop or revoke notified as a failure");
        }
    }
    static boolean running(RevocationOrderCheck.Rig r) {
        var p=r.state.getPhase();
        return p!=VpnState.Phase.STOPPED && p!=VpnState.Phase.STOPPING && p!=VpnState.Phase.ERROR;
    }
    /**
     * One LwVpnService instance as Android drives it. onRevoke records the fence on
     * the Binder thread and posts to main. finish() is stopSelfResult(latest start
     * id): with no newer start registered it stops the instance, and onDestroy runs
     * later on main. A start delivered while the instance is alive reuses it.
     */
    static final class InstanceHost implements VpnHost {
        final VpnController controller;
        final RevocationFence revocations=new RevocationFence();
        boolean finished,destroyed;
        // stopSelfResult(latest start id) is refused: a newer start id is registered.
        boolean keepAlive;
        int finishes,abandoned;
        InstanceHost(VpnController c) { controller=c; }
        public boolean isRecoveryAllowed() { return !destroyed && !finished && revocations.allowsRecovery(); }
        public boolean hasRecordedRevocation(long lease) { Long v=revocations.recorded(); return v!=null && v==lease; }
        public ParcelFileDescriptor openTun(TunPlan plan) { return isRecoveryAllowed() ? new ParcelFileDescriptor() : null; }
        public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> listener) {
            return new StartableNetworkWatcher() { public void start() { } public void close() { } };
        }
        public void setUnderlying(Network[] networks) { }
        public void notifyState(VpnState state) { }
        public void systemStartAbandoned() { abandoned++; }
        public void finish() {
            if (destroyed || finished || keepAlive) return;
            finishes++; finished=true;
            new Handler((Looper) null).post(this::onDestroy);
        }
        void onDestroy() {
            destroyed=true;
            Long revoked=revocations.recorded();
            boolean retained=revoked!=null && controller.revokeRetainedIfOwned(this,revoked);
            controller.discardDeferredStart(this);
            if (!retained && (revoked==null || !controller.revokeIfOwned(this,revoked))) controller.stop(this);
        }
        void revoke() {
            Long lease=revocations.capture();
            new Handler((Looper) null).post(() -> controller.platformRevoked(this,lease));
        }
        /** onStartCommand(SERVICE_INTERFACE) delivered to this live instance. */
        void deliverSystemStart(String label) {
            check(!destroyed,label+": delivery to a destroyed instance");
            check(controller.acceptsStartCommand(null,false,true),label+": SERVICE_INTERFACE rejected");
            finished=false;
            revocations.rearm();
            controller.startSystemAlwaysOn(this,lease -> { revocations.bind(lease); return Unit.INSTANCE; });
        }
        /** onStartCommand(ACTION_CONNECT) for this process's current app command, delivered to this live instance. */
        void deliverAppStart(AppStartCommand command,String label) {
            check(!destroyed,label+": delivery to a destroyed instance");
            check(controller.acceptsStartCommand(command,true),label+": app command rejected");
            check(controller.isCurrentProcessCommand(command),label+": not this process's command");
            finished=false;
            revocations.rearm();
            controller.start(this,lease -> { revocations.bind(lease); return Unit.INSTANCE; },false);
        }
    }
    static RevocationOrderCheck.Rig revokedStoppingInstance(InstanceHost[] out,String label) {
        var r=new RevocationOrderCheck.Rig(); r.store.enabled=true; r.backend.enabled=true;
        var h=new InstanceHost(r.controller); out[0]=h;
        h.deliverSystemStart(label); r.settle();
        check(r.backend.starts==1 && h.finishes==0 && running(r),label+": first system start did not connect");
        // Always-on switched away: onRevoke stops the session on this instance.
        h.revoke(); Handler.drain();
        check(r.state.getPhase()==VpnState.Phase.STOPPING,label+": revoke did not stop the session");
        return r;
    }
    /**
     * Device acceptance 6.2 #2: always-on turned off and straight back on. Android
     * delivers the new SERVICE_INTERFACE start to the same, still stopping instance.
     * It must connect there; it must not leave ACTIVE recorded with the instance
     * finished and destroyed, whichever of the ACTIVE write and the old cleanup ends first.
     */
    static void systemStartOnRevokedStoppingInstance() {
        for (boolean journalFirst : new boolean[]{true,false}) {
            String label="same-instance system start, "+(journalFirst?"ACTIVE write first":"cleanup first");
            var hs=new InstanceHost[1]; var r=revokedStoppingInstance(hs,label); var h=hs[0];
            h.deliverSystemStart(label);
            if (journalFirst) { r.journalWorker.drain(); Handler.drain(); } else { r.worker.drain(); Handler.drain(); }
            r.settle();
            check(!h.destroyed && h.finishes==0,label+": reused instance was finished");
            check(r.backend.starts==2,label+": start on the reused instance did not connect: "+r.state);
            check(r.intentStore.value.getDesired()==ACTIVE && running(r),label+": not running with ACTIVE: "+r.state);
            check(h.abandoned==0,label+": successful start notified as a failure");
            r.controller.disconnect(null); r.settle();
            check(r.state.getPhase()==VpnState.Phase.STOPPED && h.destroyed,label+": did not stop");
        }
        // A failed cleanup drops that start: never ACTIVE without a tunnel, and the user is told.
        String label="same-instance system start, cleanup failure";
        var hs=new InstanceHost[1]; var r=revokedStoppingInstance(hs,label); var h=hs[0];
        r.backend.failStop=true;
        h.deliverSystemStart(label); r.settle();
        check(r.backend.starts==1 && h.destroyed,label+": dropped start still ran or kept the instance");
        check(r.state.getPhase()==VpnState.Phase.ERROR && "vpn_cleanup".equals(r.state.getErrorCode()),label+": not reported: "+r.state);
        check(r.intentStore.value.getDesired()!=ACTIVE,label+": ACTIVE left with no tunnel");
        check(h.abandoned==1,label+": dropped start did not notify the user");
        // A second revoke while the start waits on the same instance still wins.
        label="same-instance system start, revoked again";
        r=revokedStoppingInstance(hs,label); h=hs[0];
        h.deliverSystemStart(label); h.revoke(); r.settle();
        check(r.backend.starts==1 && h.destroyed,label+": start ran after a later revoke");
        check(r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.REVOKED && h.abandoned==0,label+": REVOKED not last");
    }
    /**
     * An in-app Connect delivered to a still-live instance whose session was
     * revoked (its stopSelfResult was refused, so it was not destroyed). The
     * Activity ran prepare() for that Connect, so an accepted app command
     * re-arms the instance the way an accepted SERVICE_INTERFACE start does:
     * the old revoked lease still cannot act on the new session, and a later
     * revoke latches again.
     */
    static void userConnectOnRevokedLiveInstance() {
        String label="user connect on a revoked live instance";
        var r=new RevocationOrderCheck.Rig(); r.store.enabled=true; r.backend.enabled=true;
        var h=new InstanceHost(r.controller);
        h.deliverSystemStart(label); r.settle();
        check(r.backend.starts==1 && running(r),label+": first start did not connect");
        h.keepAlive=true; h.revoke(); r.settle(); h.keepAlive=false;
        check(!h.destroyed && r.state.getPhase()==VpnState.Phase.ERROR &&
            r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.REVOKED,label+": revoke did not stop: "+r.state);
        Long old=h.revocations.recorded();
        check(old!=null,label+": revoke recorded no lease");
        int before=r.context.serviceRequests; r.controller.connect(); r.settle();
        check(r.context.serviceRequests==before+1,label+": Connect did not request the Service");
        h.deliverAppStart(command(r,before),label); r.settle();
        check(r.backend.starts==2 && running(r) && r.intentStore.value.getDesired()==ACTIVE,
            label+": accepted Connect on the revoked instance did not connect: "+r.state);
        check(!r.controller.revokeIfOwned(h,old) && running(r),label+": old revoked lease acted on the new session");
        h.revoke(); r.settle();
        check(!running(r) && r.backend.starts==2 && h.destroyed &&
            r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.REVOKED,label+": later revoke did not latch again: "+r.state);
    }
    /** Always-on enabled in system settings during a manual session: a stale notification Disconnect is refused. */
    static void staleNotificationDisconnectUnderAlwaysOn() {
        var r=new RevocationOrderCheck.Rig(); var host=new LwVpnService(); host.alwaysOn=Boolean.FALSE;
        r.store.enabled=true; r.backend.enabled=true;
        r.controller.connect(); r.settle();
        check(r.controller.acceptsStartCommand(command(r,0),true),"manual command rejected");
        long[] lease={-1};
        r.controller.start(host,l -> { lease[0]=l; return Unit.INSTANCE; },false); r.settle();
        var active=r.intentStore.value; var phase=r.state.getPhase();
        check(r.backend.starts==1 && active.getDesired()==ACTIVE && lease[0]>=0,"manual session did not start");
        host.alwaysOn=Boolean.TRUE; host.lastChecked=null;
        check(!r.controller.disconnectHostIfOwned(host,lease[0]),"stale notification Disconnect accepted under always-on");
        r.settle();
        check(r.intentStore.value==active && r.backend.stops==0 && host.finishes==0 && r.state.getPhase()==phase,
            "refused notification Disconnect changed the journal or the session");
        check(Boolean.TRUE.equals(host.lastChecked),"refused notification Disconnect did not refresh the notification");
        host.lastChecked=null;
        check(r.controller.systemAlwaysOnConfirmed() && Boolean.TRUE.equals(host.lastChecked),
            "the app's always-on check did not reach the notification");
        host.alwaysOn=Boolean.FALSE;
        check(!r.controller.systemAlwaysOnConfirmed() && Boolean.FALSE.equals(host.lastChecked),
            "always-on turned off was not passed to the notification");
        check(r.controller.disconnectHostIfOwned(host,lease[0]),"Disconnect refused after always-on was turned off");
        r.settle();
        check(r.intentStore.value.getDesired()==DesiredConnectionJournal.Desired.STOPPED && r.backend.stops==1 &&
            r.state.getPhase()==VpnState.Phase.STOPPED,"Disconnect after always-on was turned off did not stop");
    }
    public static void main(String[] args) {
        stopBeforeActiveCompletes(); stopWaitsForBothAndFailure(); coldAndFreshGeneration(); revokeAndServiceDestroy(); alwaysOnChangesDuringDeletion();
        cancelledCommandCannotStartAfterDeletion();
        systemAlwaysOnStart(DesiredConnectionJournal.Companion.getFIRST_INSTALL(),"fresh install");
        systemAlwaysOnStart(new DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.STOPPED,UUID.randomUUID()),"STOPPED");
        systemAlwaysOnStart(new DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.REVOKED,UUID.randomUUID()),"REVOKED");
        systemAlwaysOnSafety();
        systemStartQueuedBehindStoppingSession();
        systemStartOnRevokedStoppingInstance();
        userConnectOnRevokedLiveInstance();
        staleNotificationDisconnectUnderAlwaysOn();
        System.out.println("PASS JournalControllerCheck: "+checks+" assertions");
    }
}
