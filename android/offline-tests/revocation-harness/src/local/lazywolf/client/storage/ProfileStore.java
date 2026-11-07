package local.lazywolf.client.storage;

/** Synthetic profile and disposable test bytes; never accesses Android storage. */
public final class ProfileStore {
    public boolean enabled;
    public SecretMaterial lastMaterial;
    public int secretOpens;

    public StoredProfile load() {
        if (!enabled) throw new AssertionError("unexpected profile access");
        return new StoredProfile("{}", "synthetic", "synthetic", "synthetic", "example.invalid:1", "10.0.0.2", 0);
    }

    public SecretMaterial openSecrets() {
        if (!enabled) throw new AssertionError("unexpected key access");
        secretOpens++;
        lastMaterial = new SecretMaterial(new byte[] {1, 2}, new byte[] {3, 4});
        return lastMaterial;
    }
}
