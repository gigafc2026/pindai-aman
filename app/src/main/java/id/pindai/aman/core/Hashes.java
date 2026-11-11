package id.pindai.aman.core;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;

/** SHA-1/SHA-256 helpers for APK files and signing certificates. */
public final class Hashes {

    private Hashes() {
    }

    /**
     * Hashes a file, refusing anything larger than {@code maxBytes} so a multi-gigabyte
     * game cannot stall the scan. Returns null when the file is too large or unreadable.
     */
    public static String sha256(File file, long maxBytes) {
        if (file == null || !file.isFile() || file.length() <= 0 || file.length() > maxBytes) {
            return null;
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(file);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
            return hex(digest.digest());
        } catch (Throwable t) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    public static String sha256(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Throwable t) {
            return null;
        }
    }

    public static String sha1(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-1").digest(data));
        } catch (Throwable t) {
            return null;
        }
    }

    public static String hex(byte[] bytes) {
        if (bytes == null) return null;
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            int value = b & 0xFF;
            if (value < 16) sb.append('0');
            sb.append(Integer.toHexString(value));
        }
        return sb.toString();
    }
}
