package android.util;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/** Desktop-only adapter: Windows File.renameTo does not replace its target. */
public final class WindowsAtomicRename {
    public static String failTargetOnce;
    public static int skipMatchingRenames;
    public static boolean rename(File source, File target) {
        if (target.getName().equals(failTargetOnce)) {
            if (skipMatchingRenames > 0) {
                skipMatchingRenames--;
            } else {
                failTargetOnce = null;
                return false;
            }
        }
        try {
            Files.move(source.toPath(), target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (IOException error) {
            return false;
        }
    }
}
