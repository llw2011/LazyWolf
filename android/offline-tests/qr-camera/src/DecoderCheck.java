package local.lazywolf.client.scan;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import java.nio.ByteBuffer;
import java.util.Arrays;
/** Synthetic QR only; no credential or network use. */
public final class DecoderCheck {
 static int n; static void ok(boolean b,String why) { n++; if(!b) throw new AssertionError(why); }
 public static void main(String[] args) throws Exception {
  String payload="lazywolf://claim?synthetic=not-a-real-token";
  int w=256,h=256; BitMatrix qr=new QRCodeWriter().encode(payload,BarcodeFormat.QR_CODE,w,h);
  byte[] frame=new byte[w*h];
  for(int y=0;y<h;y++) for(int x=0;x<w;x++) frame[y*w+x]=(byte)(qr.get(x,y)?0:255);
  ok(payload.equals(QrDecoder.INSTANCE.decode(frame,w,h)),"generated QR");
  byte[] rotated=new byte[w*h];
  for(int y=0;y<h;y++) for(int x=0;x<w;x++) rotated[x*w+(w-1-y)]=frame[y*w+x];
  ok(payload.equals(QrDecoder.INSTANCE.decode(rotated,w,h)),"rotated QR");
  int stride=w*2+7; ByteBuffer padded=ByteBuffer.allocateDirect(5+stride*h);padded.position(5);
  for(int y=0;y<h;y++) for(int x=0;x<w;x++) padded.put(5+y*stride+x*2,frame[y*w+x]);
  byte[] copied=QrLuminance.INSTANCE.copy(padded,w,h,stride,2);
  ok(Arrays.equals(frame,copied),"Y-plane strides preserve QR");
  ok(payload.equals(QrDecoder.INSTANCE.decode(copied,w,h)),"strided QR");
  byte[] blank=new byte[w*h];Arrays.fill(blank,(byte)255);
  ok(QrDecoder.INSTANCE.decode(blank,w,h)==null,"non QR");
  ok(QrDecoder.INSTANCE.decode(frame,w-1,h)==null,"invalid shape");
  ok(QrDecoder.INSTANCE.decode(frame,0,h)==null,"zero width");
  System.out.println("PASS synthetic QR ZXing roundtrip: "+n+" assertions");
 }
}
