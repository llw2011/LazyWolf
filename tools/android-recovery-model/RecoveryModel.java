/** Pure JVM specification model. This is not an Android Service implementation. */
final class RecoveryModel {
    enum Cancellation { DISCONNECT, DELETE, REVOKE, USER_STOP }
    enum Delivery { STALE, DUPLICATE, CANCELED, USER_STOPPED, START_REJECTED, RECOVERY_STARTED }
    enum Completion { CONNECTED, STALE, OTHER_VPN_OR_REVOKED, FAILED }

    /* Abstract durable lease and system-owned restart record. Android does not supply
       this combined object; production needs a separately reviewed implementation. */
    private long generation;
    private boolean desired;
    private boolean systemAnchor;
    private boolean processAlive;
    private boolean pending;
    private boolean connected;
    private long pendingGeneration;
    private int startRequests;
    private int establishRequests;

    synchronized long userConnectAndArm() {
        generation++;
        desired = true;
        systemAnchor = true;
        processAlive = true;
        pending = false;
        connected = true;
        return generation;
    }

    synchronized void unexpectedProcessDeath() {
        processAlive = false;
        pending = false;
        connected = false;
    }

    synchronized void cancel(long lease, Cancellation reason) {
        if (lease != generation || !desired) return;
        desired = false;
        systemAnchor = false;
        pending = false;
        connected = false;
        generation++;
    }

    /* 'lease' is model bookkeeping, not data carried by a null sticky Intent. */
    synchronized Delivery systemRestartDelivery(long lease, boolean appUserStopped,
                                                 boolean foregroundStartAllowed) {
        if (lease != generation) return Delivery.STALE;
        if (!desired || !systemAnchor) return Delivery.CANCELED;
        if (appUserStopped) {
            cancel(lease, Cancellation.USER_STOP);
            return Delivery.USER_STOPPED;
        }
        if (pending || connected) return Delivery.DUPLICATE;
        processAlive = true;
        if (!foregroundStartAllowed) {
            cancel(lease, Cancellation.REVOKE);
            return Delivery.START_REJECTED;
        }
        pending = true;
        pendingGeneration = lease;
        startRequests++;
        return Delivery.RECOVERY_STARTED;
    }

    /* The owner predicate models the final establish gate, not VpnService.prepare().
       Both outcome and gate must be fenced in a production implementation. */
    synchronized Completion finishRecovery(long lease, boolean stillCurrentVpnOwner,
                                            boolean establishSucceeds) {
        if (lease != generation || !desired || !pending || lease != pendingGeneration)
            return Completion.STALE;
        establishRequests++;
        if (!stillCurrentVpnOwner) {
            cancel(lease, Cancellation.REVOKE);
            return Completion.OTHER_VPN_OR_REVOKED;
        }
        if (!establishSucceeds) {
            cancel(lease, Cancellation.REVOKE);
            return Completion.FAILED;
        }
        pending = false;
        connected = true;
        return Completion.CONNECTED;
    }

    synchronized boolean isConnected() { return connected; }
    synchronized boolean isPending() { return pending; }
    synchronized boolean isProcessAlive() { return processAlive; }
    synchronized int starts() { return startRequests; }
    synchronized int establishes() { return establishRequests; }
}
