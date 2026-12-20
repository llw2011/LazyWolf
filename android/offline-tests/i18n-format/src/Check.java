import local.lazywolf.client.ConnectionFormat;
import java.time.*;
import java.util.*;
public class Check {
 static int n; static void ok(boolean x,String s){ n++; if(!x) throw new AssertionError(s); }
 public static void main(String[] a) {
  var f=ConnectionFormat.INSTANCE;
  ok(f.bytes(-1,Locale.US).equals("0\u00a0B"),"negative");
  ok(f.bytes(1023,Locale.US).equals("1023\u00a0B"),"bytes");
  ok(f.bytes(1024,Locale.US).equals("1.0\u00a0KB"),"boundary");
  ok(f.bytes(1536,Locale.US).equals("1.5\u00a0KB"),"US decimal");
  ok(f.bytes(1536,Locale.GERMANY).equals("1,5\u00a0KB"),"German decimal");
  ok(f.bytes(1024L*1024-1,Locale.US).equals("1.0\u00a0MB"),"rounding");
  ok(f.bytes(Long.MAX_VALUE,Locale.US).equals("8.0\u00a0EB"),"large");
  long t=Instant.parse("2026-10-26T10:25:30Z").toEpochMilli();
  String utc=f.handshake(t,ZoneOffset.UTC,Locale.CHINA,null,true);
  String sh=f.handshake(t,ZoneId.of("Asia/Shanghai"),Locale.CHINA,null,true);
  String la=f.handshake(t,ZoneId.of("America/Los_Angeles"),Locale.CHINA,null,true);
  ok(utc.contains("10:25:30"),"UTC"); ok(sh.contains("18:25:30"),"Shanghai");
  ok(la.contains("3:25:30"),"Los Angeles"); ok(!utc.equals(f.handshake(t,ZoneOffset.UTC,Locale.US,null,true)),"locale date");
  ok(f.handshake(null,ZoneOffset.UTC,Locale.US,null,true)==null,"null");
  ok(f.handshake(0L,ZoneOffset.UTC,Locale.US,null,true)==null,"zero");
  ok(f.handshake(-1L,ZoneOffset.UTC,Locale.US,null,true)==null,"negative date");
  ok(f.handshake(Long.MAX_VALUE,ZoneOffset.UTC,Locale.US,null,true)==null,"huge");
  ok(f.handshake(Long.MIN_VALUE,ZoneOffset.UTC,Locale.US,null,true)==null,"min");
  long evening=Instant.parse("2026-10-26T18:25:30Z").toEpochMilli();
  ok(f.handshake(evening,ZoneOffset.UTC,Locale.US,"HH:mm:ss",true).contains("18:25:30"),"24h");
  String twelve=f.handshake(evening,ZoneOffset.UTC,Locale.US,"h:mm:ss a",false);
  ok(twelve.contains("6:25:30") && twelve.contains("PM"),"12h");
  ok(f.handshake(evening,ZoneOffset.UTC,Locale.CHINA,"ah:mm:ss",false).contains("6:25:30"),"zh 12h");
  ok(f.handshake(evening,ZoneOffset.UTC,Locale.US,"invalid'",false).contains("PM"),"invalid pattern fallback");
  System.out.println("PASS i18n actual formatter: "+n+" assertions");
 }
}
