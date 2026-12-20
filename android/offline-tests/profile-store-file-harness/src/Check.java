import android.content.Context;
import java.io.*;
import java.nio.file.*;
import local.lazywolf.client.storage.ProfileStore;
import local.lazywolf.client.storage.StoreException;
public class Check {
 static void check(boolean x,String m){if(!x)throw new AssertionError(m);}
 static void io(Runnable r){try{r.run();throw new AssertionError("expected store IO");}catch(Throwable e){check(e instanceof StoreException && ((StoreException)e).getCode()==StoreException.Code.IO,"wrong code");}}
 public static void main(String[] args)throws Exception{
  Path d=Files.createTempDirectory("lw-marker-file-test-"); Context c=new Context(d.toFile());
  ProfileStore s=new ProfileStore(c,"case1"); s.beginClaim();
  Path p=d.resolve("lazywolf/case1.claim-pending");
  check(Files.readString(p).equals("lazywolf.claim.pending.v1\n"),"fixed content");
  ProfileStore again=new ProfileStore(c,"case1"); check(again.hasPendingClaim(),"marker survives new instance");
  io(again::beginClaim); check(again.acknowledgePendingClaim(),"ack"); check(!s.hasPendingClaim(),"ack cleaned");
  Path np=Path.of(p+".new"); Files.writeString(np,"partial"); check(again.hasPendingClaim(),"partial visible"); io(again::beginClaim); again.clearPendingClaim(); check(!Files.exists(np),"partial cleaned");
  Path bp=Path.of(p+".bak"); Files.writeString(bp,"partial"); check(again.hasPendingClaim(),"backup visible"); again.clearPendingClaim(); check(!Files.exists(bp),"backup cleaned");
  s.beginClaim(); Files.delete(p); Files.createDirectory(p); Path held=Files.writeString(p.resolve("held"),"synthetic"); io(s::clearPendingClaim); check(s.hasPendingClaim(),"failed delete retained"); Files.delete(held);Files.delete(p);
  s.beginClaim(); Path record=d.resolve("lazywolf/case1.bin.new"); Files.writeString(record,"partial"); check(!s.acknowledgePendingClaim(),"ack preserves marker when partial record appears"); check(s.hasPendingClaim(),"marker retained"); Files.delete(record); s.clearPendingClaim();
  Files.delete(d.resolve("lazywolf")); Files.delete(d); System.out.println("Actual ProfileStore + SDK36 AtomicFile: marker file checks passed");
 }
}
