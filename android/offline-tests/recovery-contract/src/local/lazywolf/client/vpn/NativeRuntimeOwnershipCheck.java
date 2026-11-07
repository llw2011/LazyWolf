package local.lazywolf.client.vpn;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
/** Actual ownership gate; service scheduling and native operations are fakes. */
public final class NativeRuntimeOwnershipCheck {
 static int n; static void ok(boolean v,String why) { n++; if(!v) throw new AssertionError(why); }
 static void transferBeforeOldCleanup() {
  var g=new NativeRuntimeOwnership<Object>(); Object a=new Object(),b=new Object(); int[] stops={0};
  ok(g.acquire(a,x->false),"a"); ok(g.acquire(b,x->{ok(x==a,"previous");stops[0]++;return true;}),"transfer");
  ok(stops[0]==1,"no cleanup"); ok(g.retire(a,()->{stops[0]++;return true;}),"old retire");
  ok(stops[0]==1,"old stopped new"); ok(!g.poisonIfOwner(a),"old watchdog");
  ok(g.acquire(b,x->false),"new owner"); ok(g.retire(b,()->{stops[0]++;return true;}),"new retire"); ok(stops[0]==2,"new cleanup");
 }
 static void oldCleanupBeforeTransfer() {
  var g=new NativeRuntimeOwnership<Object>(); Object a=new Object(),b=new Object(); int[] stops={0};
  ok(g.acquire(a,x->false),"a"); ok(g.retire(a,()->{stops[0]++;return true;}),"retire");
  ok(g.acquire(b,x->{stops[0]++;return false;}),"new after retire"); ok(stops[0]==1,"duplicate cleanup");
 }
 static void failed() {
  var g=new NativeRuntimeOwnership<Object>(); Object a=new Object(),b=new Object();
  ok(g.acquire(a,x->false),"a"); ok(!g.acquire(b,x->false),"failure accepted");
  ok(!g.acquire(b,x->true),"failure reopened"); ok(g.poisonIfOwner(a),"watchdog denied");
 }
 static void timeout() throws Exception {
  var g=new NativeRuntimeOwnership<Object>(); Object a=new Object(),b=new Object();
  ok(g.acquire(a,x->false),"a"); var entered=new CountDownLatch(1); var release=new CountDownLatch(1); var result=new AtomicBoolean(true);
  Thread t=new Thread(()->result.set(g.acquire(b,x->{entered.countDown();try{release.await();}catch(InterruptedException e){throw new RuntimeException(e);}return true;})));
  t.start();entered.await();ok(g.poisonIfOwner(a),"timeout poison");release.countDown();t.join();
  ok(!result.get(),"late cleanup handed off");ok(!g.acquire(b,x->true),"poison reopened");
 }
 public static void main(String[] args) throws Exception { transferBeforeOldCleanup();oldCleanupBeforeTransfer();failed();timeout();System.out.println("PASS NativeRuntimeOwnershipCheck: "+n+" assertions"); }
}
