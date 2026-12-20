import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.Looper;
import local.lazywolf.client.vpn.*;
import java.lang.reflect.Field;

public final class ServiceLifecycleCheck {
    static void check(boolean ok, String message) { if (!ok) throw new AssertionError(message); }
    static void inject(Object obj, String name, Object val) throws Exception { Field f = obj.getClass().getDeclaredField(name); f.setAccessible(true); f.set(obj, val); }
    static final class Fixture {
        final LwVpnService svc = new LwVpnService();
        final VpnController controller = new VpnController();
        final NotificationManager manager = new NotificationManager();
        Fixture() throws Exception { inject(svc,"controller",controller); inject(svc,"notifications",manager); }
        int deliver(String action,int id) { return svc.onStartCommand(new Intent(svc,LwVpnService.class).setAction(action),0,id); }
        PendingIntent action() { check(manager.last != null && manager.last.actions.size()==1,"bound notification must have one disconnect action"); return manager.last.actions.get(0).pending; }
    }
    static void generations() throws Exception {
        Fixture f=new Fixture();
        check(f.deliver(LwVpnService.ACTION_CONNECT,1)==VpnService.START_STICKY,"connect must be sticky");
        check(f.svc.lastForeground.actions.isEmpty(),"unbound initial notification must not offer disconnect");
        PendingIntent old=f.action(); String oldAction=old.intent.getAction();
        f.controller.lease=2; f.deliver(LwVpnService.ACTION_CONNECT,2); PendingIntent latest=f.action();
        check(latest!=old && !latest.intent.getAction().equals(oldAction),"new lease needs a distinct action and PendingIntent");
        check(old.cancelled,"old handle is cancelled when the lease changes");
        f.deliver(oldAction,3); check(f.controller.disconnects==0,"late old action must not stop new connection");
        f.deliver(LwVpnService.ACTION_DISCONNECT,4); check(f.controller.disconnects==0,"legacy action must not stop new connection");
        Fixture other=new Fixture(); other.controller.lease=2; other.deliver(LwVpnService.ACTION_CONNECT,1);
        other.deliver(latest.intent.getAction(),2); check(other.controller.disconnects==0,"another service epoch must reject action");
        f.deliver(latest.intent.getAction(),5); check(f.controller.disconnects==1,"current action must stop current lease");
        f.svc.onDestroy(); check(latest.cancelled,"destroy must cancel active action");
    }
    static void pendingIntentFailures() throws Exception {
        Fixture f=new Fixture(); f.deliver(LwVpnService.ACTION_CONNECT,1); PendingIntent old=f.action();
        f.controller.lease=2; PendingIntent.failCancel=true;
        try { f.deliver(LwVpnService.ACTION_CONNECT,2); } finally { PendingIntent.failCancel=false; }
        PendingIntent latest=f.action(); check(!old.cancelled && latest!=old,"failed cancellation leaves a stale handle and distinct replacement");
        f.deliver(old.intent.getAction(),3); check(f.controller.disconnects==0,"uncancelled stale handle must be ignored");
        f.deliver(latest.intent.getAction(),4); check(f.controller.disconnects==1,"current action still works after cancellation failure");
        Fixture creation=new Fixture(); creation.deliver(LwVpnService.ACTION_CONNECT,1); PendingIntent previous=creation.action();
        creation.controller.lease=2; PendingIntent.failGetService=true;
        try { creation.deliver(LwVpnService.ACTION_CONNECT,2); } finally { PendingIntent.failGetService=false; }
        check(previous.cancelled,"old handle must be cancelled when replacement creation fails");
        creation.deliver(previous.intent.getAction(),3); check(creation.controller.disconnects==0,"old action must not remain authorized after creation failure");
    }
    static void pendingAndPromotionFailure() throws Exception {
        Fixture f=new Fixture(); f.controller.accepted=false; f.controller.pending=true;
        check(f.deliver(LwVpnService.ACTION_CONNECT,1)==VpnService.START_STICKY,"rejected old delivery keeps pending request");
        check(f.svc.foregroundCalls==1 && f.svc.lastForeground.actions.isEmpty(),"temporary foreground has no disconnect");
        check(f.controller.starts==0 && f.svc.lastStop==-1,"old delivery must not retire pending request");
        f.controller.accepted=true; f.deliver(LwVpnService.ACTION_CONNECT,2);
        check(f.svc.foregroundCalls==2 && f.controller.starts==1,"accepted delayed request replaces provisional foreground"); f.action();
        Fixture failed=new Fixture(); failed.controller.accepted=false; failed.controller.pending=true; failed.svc.failForeground=true;
        check(failed.deliver(LwVpnService.ACTION_CONNECT,3)==VpnService.START_NOT_STICKY,"failed promotion and stopped delivery is not sticky");
        check(failed.svc.lastStop==3 && failed.controller.failures==1 && "vpn_foreground".equals(failed.controller.failure),"stopped pending request is completed as failure");
        Fixture race=new Fixture(); race.controller.accepted=false; race.controller.pending=true; race.svc.failForeground=true; race.svc.stopResult=false;
        check(race.deliver(LwVpnService.ACTION_CONNECT,4)==VpnService.START_STICKY,"newer start retains ownership after failed promotion");
        check(race.controller.failures==0,"must not fail newer pending request");
    }
    static void editForegroundFailure() throws Exception {
        Fixture first=new Fixture(); first.controller.edit=true; first.controller.editForegroundResult=true; first.svc.failForeground=true;
        check(first.svc.onStartCommand(null,0,11)==VpnService.START_NOT_STICKY,"failed first edit delivery is not sticky");
        check(first.controller.editForegroundCalls==1 && first.controller.editForegroundHost==first.svc && first.controller.failures==0,"first edit failure must reach retained handler with the actual Service host");
        check(first.controller.starts==0 && first.svc.lastStop==11,"first edit failure finishes delivery without starting");
        Fixture repeat=new Fixture(); repeat.controller.edit=true; repeat.controller.owned=false; repeat.controller.editForegroundResult=true;
        repeat.svc.onStartCommand(null,0,20); repeat.svc.failForeground=true; repeat.svc.stopResult=false;
        check(repeat.svc.onStartCommand(null,0,21)==VpnService.START_NOT_STICKY,"failed repeat edit delivery is not sticky");
        check(repeat.controller.editForegroundCalls==1 && repeat.controller.editForegroundHost==repeat.svc && repeat.controller.starts==1 && repeat.controller.failures==0,"repeat edit failure reaches retained handler once without a second start");
        check(repeat.svc.lastStop==21 && repeat.svc.removeCalls==0,"finish preserves foreground when a newer start is registered");
        Fixture rejected=new Fixture(); rejected.controller.edit=true; rejected.svc.failForeground=true;
        rejected.svc.onStartCommand(null,0,31); check(rejected.controller.editForegroundCalls==1 && rejected.controller.failures==1 && "vpn_foreground".equals(rejected.controller.failure),"unhandled retained failure falls back to ordinary failure");
        Fixture normal=new Fixture(); normal.svc.failForeground=true; normal.svc.onStartCommand(null,0,41);
        check(normal.controller.editForegroundCalls==0 && normal.controller.failures==1 && "vpn_foreground".equals(normal.controller.failure),"ordinary failure must not be misrouted to retained edit");
    }
    static void finishRace() throws Exception {
        Fixture f=new Fixture(); f.deliver(LwVpnService.ACTION_CONNECT,11); PendingIntent p=f.action(); f.svc.stopResult=false; f.svc.finish();
        check(f.svc.lastStop==11 && f.svc.removeCalls==0 && !p.cancelled,"newer registered start retains foreground and action");
        f.svc.stopResult=true; f.svc.finish(); check(f.svc.removeCalls==1 && p.cancelled,"latest completed start removes foreground and action");
    }
    static void revokeBeforeDestroy() throws Exception {
        Fixture f=new Fixture(); f.controller.edit=true; f.controller.owned=false;
        f.svc.onStartCommand(null,0,1); f.svc.onRevoke(); f.svc.onDestroy();
        check(f.controller.events.size() >= 2 && f.controller.events.get(0).equals("revoke") && f.controller.events.get(1).equals("discard"),"destroy must apply captured revoke before discarding retained start");
        check(f.controller.retainedRevocations==1,"captured retained edit must be revoked on destroy");
        android.os.Handler.drain(); check(f.controller.retainedRevocations==1,"late revoke callback after destroy must not repeat revocation"); check("platformRevoked".equals(f.controller.events.get(f.controller.events.size()-1)),"late revoke callback must reach the controller as an unmatched platform revoke");
    }
    static void revokeBeforeFirstBind() throws Exception {
        Fixture retained=new Fixture(); retained.controller.edit=true; retained.controller.owned=false;
        retained.svc.onRevoke(); retained.svc.onStartCommand(null,0,1);
        check(retained.controller.retainedRevokeCalls==1 && retained.controller.retainedRevocations==1,"early revoke must be applied to the retained edit at first bind");
        check(!retained.svc.isRecoveryAllowed(),"early revoke must keep recovery disabled");
        check(retained.manager.calls==0 && retained.svc.lastForeground.actions.isEmpty(),"revoked retained edit must not publish a disconnect action");
        Fixture ordinary=new Fixture(); ordinary.svc.onRevoke(); ordinary.svc.onStartCommand(null,0,1);
        check(ordinary.controller.retainedRevocations==0,"early revoke must not treat ordinary start as retained edit");
        check(!ordinary.svc.isRecoveryAllowed(),"ordinary early revoke must keep recovery disabled");
    }
    static void editAndTun() throws Exception {
        Fixture f=new Fixture(); f.controller.edit=true; f.controller.owned=false; f.svc.onStartCommand(null,0,1);
        check(f.controller.starts==1 && f.svc.lastForeground.actions.isEmpty(),"retained edit start is provisional without disconnect");
        check(f.manager.calls==0,"unowned retained lease must not publish action");
        Looper.worker=true; VpnService.failEstablish=true; VpnService.prepareCalls=0;
        try { check(f.svc.openTun(new TunPlan())==null,"platform denial of establish must return null"); check(VpnService.prepareCalls==0,"background establish must not request or take over VPN permission"); }
        finally { Looper.worker=false; VpnService.failEstablish=false; }
    }
    public static void main(String[] args) throws Exception { generations(); pendingIntentFailures(); pendingAndPromotionFailure(); editForegroundFailure(); finishRace(); revokeBeforeDestroy(); revokeBeforeFirstBind(); editAndTun(); System.out.println("ServiceLifecycleCheck: all synthetic JVM checks passed"); }
}
