package local.lazywolf.client.storage;

/** In-memory test data only; never accesses Android storage or a device. */
public final class ProfileStore {
    public boolean present = true;
    public int deletes;
    public boolean marker, failBegin, failClear, failSave, failLoad;
    public StoredProfile load() {
        if (failLoad) throw new IllegalStateException("synthetic load failure");
        return present ? new StoredProfile("{}", "test", "test", "test", "example.invalid:1", "10.0.0.2", 0) : null;
    }
    public void preflight() { if (present) throw new IllegalStateException("profile exists"); }
    public void beginClaim() {
        if (present || marker) throw new IllegalStateException("not empty");
        marker = true;
        if (failBegin) throw new IllegalStateException("synthetic partial marker failure");
    }
    public boolean hasPendingClaim() { return marker; }
    public void clearPendingClaim() {
        if (failClear) throw new IllegalStateException("synthetic clear failure");
        marker = false;
    }
    public boolean clearPendingClaimIfSaved() {
        if (!present) return false;
        if (failLoad) throw new IllegalStateException("synthetic authentication failure");
        clearPendingClaim(); return true;
    }
    public boolean acknowledgePendingClaim() {
        if (present || failLoad) return false;
        clearPendingClaim(); return true;
    }
    public StoredProfile save(String profile, byte[] privateKey, byte[] psk) {
        if (failSave) throw new IllegalStateException("synthetic save failure");
        present = true;
        return load();
    }
    public void delete() {
        if (present && marker) clearPendingClaim();
        deletes++; present = false;
    }
}
