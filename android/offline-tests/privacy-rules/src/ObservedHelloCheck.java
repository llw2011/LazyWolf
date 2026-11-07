package local.lazywolf.client;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;

public final class ObservedHelloCheck {
    private static final String HOST = "updates.example.org";
    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    private static String fragmented(byte[] bytes, int split) {
        ObservedClientHello parser = new ObservedClientHello();
        String first = parser.accept(Arrays.copyOfRange(bytes, 0, split), split);
        String second = parser.accept(Arrays.copyOfRange(bytes, split, bytes.length), bytes.length - split);
        return first != null ? first : second;
    }
    public static void main(String[] args) throws Exception {
        SSLEngine engine = SSLContext.getDefault().createSSLEngine(HOST, 443);
        engine.setUseClientMode(true);
        engine.beginHandshake();
        ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        check(engine.wrap(ByteBuffer.allocate(0), out).getStatus() == SSLEngineResult.Status.OK);
        byte[] hello = Arrays.copyOf(out.array(), out.position());
        for (int i = 0; i <= hello.length; i++) check(HOST.equals(fragmented(hello, i)));
        int offset = new String(hello, StandardCharsets.ISO_8859_1).indexOf(HOST);
        check(offset >= 0);
        byte[] malformed = hello.clone();
        malformed[offset] = '/';
        check(fragmented(malformed, 7) == null);
        malformed = hello.clone();
        malformed[offset - 1]--;
        check(fragmented(malformed, 7) == null);
        for (int i = 0; i < hello.length; i++) check(fragmented(Arrays.copyOf(hello, i), i) == null);
        for (byte[] bytes : new byte[][] { "GET /private HTTP/1.1".getBytes(StandardCharsets.US_ASCII),
                {22,3,3,(byte)255,(byte)255}, {22,3,3,0,1,1}, {23,3,3,0,2,0,0} })
            check(fragmented(bytes, bytes.length) == null);
        System.out.println("Observed TLS SNI checks passed (real ClientHello, all stream splits, truncations and invalid input).");
    }
}
