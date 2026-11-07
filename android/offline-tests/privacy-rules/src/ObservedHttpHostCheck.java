package local.lazywolf.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class ObservedHttpHostCheck {
    private static final String HOST = "updates.example.org";
    private static void check(String input, int port, String expected) {
        byte[] bytes = input.getBytes(StandardCharsets.ISO_8859_1);
        for (int split = 0; split <= bytes.length; split++) {
            ObservedHttpHost parser = new ObservedHttpHost(port);
            String first = parser.accept(Arrays.copyOf(bytes, split), split);
            String second = parser.accept(Arrays.copyOfRange(bytes, split, bytes.length), bytes.length - split);
            if (!java.util.Objects.equals(expected, first != null ? first : second)) throw new AssertionError("split=" + split);
        }
    }
    public static void main(String[] args) {
        String line = "POST /x?handle=private HTTP/1.1\r\n";
        String field = "Host: "+HOST;
        String end = "\r\n\r\n";
        check(line+"Cookie: private\r\nhOsT:\tUpdates.Example.Org:80 \t\r\nX-Safe-Vary: anything"+end+"Host: other.example",80,HOST);
        check("OPTIONS * HTTP/1.0\r\n"+field+":8080"+end,8080,HOST);
        check("GET /a%20b?x=%3A HTTP/1.1\r\n"+field+end,80,HOST);
        check(line+field+end,80,HOST);
        check(line+field+end,443,null);
        check(line+field+":8080"+end,80,null);
        check(line+field+"\r\n"+field+end,80,null);
        check(line+field+"\r\n invalid continuation"+end,80,null);
        check(line+field+"\n\n",80,null);
        check(line+field+"\r\n",80,null);
        check(line+"Cookie: "+HOST+end+field+end,80,null);
        for (String host : new String[] {"192.0.2.123","*.example.org","bad.example/path","user@host.example","local host.example",
                "bad.example:65536","foo.example:80:80", "bad.example?auth","-bad.example","[2001:db8::1]"})
            check(line+"Host: "+host+end,80,null);
        for (String first : new String[]{"GET xyz HTTP/1.1","ABC / HTTP/1.1","GET / HTTP/3","HTTP/1.1 200 OK",
                "\u0000packet GET / HTTP/1.1","GET /abc#frag HTTP/1.1","GET * HTTP/1.1","GET /bad%ZZ HTTP/1.1",
                "GET /bad% HTTP/1.1","GET /<bad> HTTP/1.1","GET / HTTP/1.1\nHeader: nope"})
            check(first+"\r\n"+field+end,80,null);
        System.out.println("Observed HTTP Host checks passed (all stream splits, exact authority/port and rejection cases).");
    }
}
