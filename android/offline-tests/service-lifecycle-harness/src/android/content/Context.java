package android.content;

import java.io.File;

public class Context {
    public Context getApplicationContext() { return this; }
    public File getNoBackupFilesDir() {
        String path = System.getProperty("lazywolf.test.noBackupDir");
        if (path == null || !new File(path).isDirectory()) {
            throw new AssertionError("Service fixture requires its own no-backup directory");
        }
        return new File(path);
    }
    public String getPackageName() { return "local.lazywolf.client"; }
    public String getString(int id) { return "LazyWolf"; }
    public <T> T getSystemService(Class<T> type) { return null; }
}
