package local.lazywolf.client;

import java.util.Locale;
import local.lazywolf.client.filter.PrivacyDomains;

/** First plaintext HTTP/1 origin request only. The request target and other header values are never buffered. */
final class ObservedHttpHost {
    private enum State { METHOD, TARGET, VERSION, REQUEST_LF, FIELD, NAME, VALUE, LINE_LF, FINAL_LF, DONE }
    private static final String[] METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"};
    private final int port;
    private final StringBuilder authority = new StringBuilder();
    private State state = State.METHOD;
    private int candidates = (1 << METHODS.length) - 1;
    private int position, total, fields, escaped;
    private boolean star, options, possibleHost, hostField, hostSeen, startedValue, endedValue;

    ObservedHttpHost(int port) { this.port = port; }

    String accept(byte[] bytes, int length) {
        for (int i = 0; i < length && state != State.DONE; i++) {
            int c = bytes[i] & 255;
            if (++total > 16384) { stop(); break; }
            switch (state) {
                case METHOD:
                    if (c == ' ') {
                        boolean match = false;
                        for (int m = 0; m < METHODS.length; m++) {
                            if ((candidates & (1 << m)) != 0 && METHODS[m].length() == position) {
                                match = true; options = METHODS[m].equals("OPTIONS"); break;
                            }
                        }
                        if (!match) { stop(); break; }
                        state = State.TARGET; position = 0;
                    } else {
                        for (int m = 0; m < METHODS.length; m++) {
                            if (position >= METHODS[m].length() || METHODS[m].charAt(position) != c)
                                candidates &= ~(1 << m);
                        }
                        position++;
                        if (candidates == 0) stop();
                    }
                    break;
                case TARGET:
                    if (c == ' ' && position > 0 && escaped == 0) { state = State.VERSION; position = 0; break; }
                    if ((position == 0 && c != '/' && !(options && c == '*')) || star) {
                        stop(); break;
                    }
                    if (escaped > 0) {
                        if (!(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f')) { stop(); break; }
                        escaped--;
                    } else if (c == '%') escaped = 2;
                    else if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
                            "-._~!$&'()*+,;=:@/?".indexOf(c) >= 0)) { stop(); break; }
                    if (position++ == 0) star = c == '*';
                    break;
                case VERSION:
                    if (position < 7) {
                        if ("HTTP/1.".charAt(position++) != c) stop();
                    } else if (position == 7 && (c == '0' || c == '1')) {
                        position++;
                    } else if (position == 8 && c == '\r') state = State.REQUEST_LF;
                    else stop();
                    break;
                case REQUEST_LF:
                case LINE_LF:
                    if (c != '\n') stop(); else state = State.FIELD;
                    break;
                case FIELD:
                    if (c == '\r') { state = State.FINAL_LF; break; }
                    if (++fields > 100 || !token(c)) { stop(); break; }
                    possibleHost = equalAscii(c,'h'); position = 1; state = State.NAME;
                    break;
                case NAME:
                    if (c == ':') {
                        hostField = possibleHost && position == 4;
                        if (hostField && hostSeen) { stop(); break; }
                        if (hostField) hostSeen = true;
                        startedValue = endedValue = false; state = State.VALUE;
                    } else if (!token(c) || position >= 127) stop();
                    else {
                        possibleHost = possibleHost && position < 4 && equalAscii(c,"host".charAt(position));
                        position++;
                    }
                    break;
                case VALUE:
                    if (c == '\r') { state = State.LINE_LF; break; }
                    if ((c < 32 && c != '\t') || c == 127) { stop(); break; }
                    if (!hostField) break;
                    if (c == ' ' || c == '\t') { if (startedValue) endedValue = true; break; }
                    if (endedValue || authority.length() >= 259 || !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
                            c >= '0' && c <= '9' || c == '-' || c == '.' || c == ':')) { stop(); break; }
                    startedValue = true; authority.append((char)c);
                    break;
                case FINAL_LF:
                    String host = c == '\n' && hostSeen ? domain() : null;
                    stop(); return host;
                default: break;
            }
        }
        return null;
    }
    private static boolean token(int c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
                "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
    }
    private static boolean equalAscii(int c, char lower) { return c == lower || c == lower - 32; }
    private String domain() {
        String value = authority.toString().toLowerCase(Locale.ROOT);
        int suffix = value.indexOf(':');
        if (suffix >= 0) {
            // A different port in Host describes a different authority. Omit it.
            if (!value.substring(suffix + 1).equals(Integer.toString(port))) return null;
            value = value.substring(0, suffix);
        } else if (port != 80) return null;
        try { return PrivacyDomains.canonical(value); }
        catch (IllegalArgumentException ignored) { return null; }
    }
    private void stop() {
        state = State.DONE; authority.setLength(0);
    }
}
