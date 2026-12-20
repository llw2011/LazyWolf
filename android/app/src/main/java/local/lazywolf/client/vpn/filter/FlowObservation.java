package local.lazywolf.client.vpn.filter;

/** Optional in-process instrumentation. The production service supplies no observer. */
public interface FlowObservation {
    void denied(int uid, int protocol, int address, int port);
    void datagram(int uid, int address, int port, int bytes, boolean received);
    Stream connected(int uid, int address, int port);

    interface Stream {
        /** The buffer is borrowed only for this call, after a successful upstream write. */
        void uploaded(byte[] buffer, int count);
        void downloaded(int count);
    }
}
