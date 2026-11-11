package id.pindai.aman.core;

import java.util.HashMap;
import java.util.Map;

/** Values computed during a scan that the JSON export reuses instead of recomputing. */
public final class ScanCache {

    private static final Map<String, String> APK_HASHES = new HashMap<String, String>();
    private static final Map<String, String> CERT_HASHES = new HashMap<String, String>();

    private ScanCache() {
    }

    public static void clear() {
        synchronized (APK_HASHES) {
            APK_HASHES.clear();
        }
        synchronized (CERT_HASHES) {
            CERT_HASHES.clear();
        }
    }

    public static void putApk(String pkg, String sha256) {
        if (pkg == null || sha256 == null) return;
        synchronized (APK_HASHES) {
            APK_HASHES.put(pkg, sha256);
        }
    }

    public static String apk(String pkg) {
        synchronized (APK_HASHES) {
            return APK_HASHES.get(pkg);
        }
    }

    public static void putCert(String pkg, String sha256) {
        if (pkg == null || sha256 == null) return;
        synchronized (CERT_HASHES) {
            CERT_HASHES.put(pkg, sha256);
        }
    }

    public static String cert(String pkg) {
        synchronized (CERT_HASHES) {
            return CERT_HASHES.get(pkg);
        }
    }

    public static int apkCount() {
        synchronized (APK_HASHES) {
            return APK_HASHES.size();
        }
    }
}
