package local.lazywolf.client.scan;
import java.nio.ByteBuffer;
import java.util.Arrays;
/** Pure Y-plane packing checks; does not launch Camera2 or decode a QR code. */
public final class Check {
 static int n;
 static void ok(boolean b,String why) { n++; if(!b) throw new AssertionError(why); }
 static byte[] copy(ByteBuffer in,int w,int h,int row,int pixel) { return QrLuminance.INSTANCE.copy(in,w,h,row,pixel); }
 public static void main(String[] args) {
  var contiguous=ByteBuffer.wrap(new byte[]{1,2,3,4,5,6});
  ok(Arrays.equals(copy(contiguous,3,2,3,1),new byte[]{1,2,3,4,5,6}),"contiguous");
  ok(contiguous.position()==0,"input position changed");
  var padded=ByteBuffer.wrap(new byte[]{99,1,2,3,9,9,4,5,6,8,8}); padded.position(1);
  ok(Arrays.equals(copy(padded,3,2,5,1),new byte[]{1,2,3,4,5,6}),"row padding and offset");
  ok(padded.position()==1,"offset changed");
  var stride=ByteBuffer.wrap(new byte[]{1,90,2,90,3,90,90,90,4,90,5,90,6});
  ok(Arrays.equals(copy(stride,3,2,8,2),new byte[]{1,2,3,4,5,6}),"pixel stride");
  var shortBuf=ByteBuffer.wrap(new byte[]{1,2,3,4,5});
  ok(copy(shortBuf,3,2,3,1)==null,"truncated buffer");
  ok(copy(contiguous,3,2,2,1)==null,"row stride too short");
  ok(copy(contiguous,3,2,3,0)==null,"zero pixel stride");
  ok(copy(contiguous,0,2,3,1)==null,"zero width");
  ok(copy(contiguous,100000,100000,Integer.MAX_VALUE,Integer.MAX_VALUE)==null,"overflow/oversized");
  var limited=ByteBuffer.wrap(new byte[]{1,2,3,4,5,6}); limited.limit(5);
  ok(copy(limited,3,2,3,1)==null,"limit respected");
  var direct=ByteBuffer.allocateDirect(6); direct.put(new byte[]{1,2,3,4,5,6});direct.flip();
  ok(Arrays.equals(copy(direct,3,2,3,1),new byte[]{1,2,3,4,5,6}),"direct byte buffer");
  System.out.println("PASS QR luminance: "+n+" assertions");
 }
}
