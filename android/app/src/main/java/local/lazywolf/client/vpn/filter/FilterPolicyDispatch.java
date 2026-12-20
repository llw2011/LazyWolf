package local.lazywolf.client.vpn.filter;

import android.system.ErrnoException;
import java.io.IOException;

/** Serializes a nonblocking packet handoff with publication of a new policy. */
final class FilterPolicyDispatch {
    private volatile long generation;

    long generation() { return generation; }

    synchronized void change(Runnable publish) {
        publish.run();
        generation++;
    }

    interface Write { boolean send() throws IOException, ErrnoException; }

    synchronized boolean write(long admitted, Write write) throws IOException, ErrnoException {
        return admitted == generation && write.send();
    }
}
