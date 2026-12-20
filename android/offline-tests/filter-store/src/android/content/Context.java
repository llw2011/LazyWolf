package android.content;

import java.io.File;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;

/** File-only fixture. Inventory, permissions and assets are not simulated. */
public final class Context {
    private final File directory;
    public Context(File directory) { this.directory = directory; }
    public Context getApplicationContext() { return this; }
    public File getNoBackupFilesDir() { return directory; }
    public PackageManager getPackageManager() { throw new UnsupportedOperationException("Inventory is outside this test"); }
    public AssetManager getAssets() { throw new UnsupportedOperationException("Assets are outside this test"); }
}
