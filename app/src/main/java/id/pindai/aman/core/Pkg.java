package id.pindai.aman.core;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

/** Small package-manager helpers shared by the checks. */
public final class Pkg {

    private Pkg() {
    }

    public static boolean isSystem(PackageManager pm, String packageName) {
        try {
            ApplicationInfo info = pm.getApplicationInfo(packageName, 0);
            return (info.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        } catch (Throwable t) {
            // Stale component or unreadable package: treat as system to avoid noise.
            return true;
        }
    }

    public static String label(PackageManager pm, String packageName) {
        try {
            ApplicationInfo info = pm.getApplicationInfo(packageName, 0);
            CharSequence label = info.loadLabel(pm);
            if (label != null && label.length() > 0) return label.toString();
        } catch (Throwable ignored) {
        }
        return packageName;
    }
}
