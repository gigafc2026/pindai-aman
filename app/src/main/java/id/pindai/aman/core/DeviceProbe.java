package id.pindai.aman.core;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.InputStreamReader;

/** Thin wrappers around the few system probes an unprivileged app can perform. */
public final class DeviceProbe {

    private DeviceProbe() {
    }

    /** Reads a system property through the getprop binary (available to apps). */
    public static String getprop(String key) {
        String out = run(new String[]{"getprop", key}, 1500);
        return out == null ? null : out.trim();
    }

    public static String run(String[] cmd, int timeoutMs) {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(cmd);
            final Process running = process;
            Thread watchdog = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Thread.sleep(2000);
                    } catch (InterruptedException ignored) {
                    }
                    try {
                        running.destroy();
                    } catch (Throwable ignored) {
                    }
                }
            });
            watchdog.setDaemon(true);
            watchdog.start();

            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
                if (sb.length() > 8192) break;
            }
            reader.close();
            watchdog.interrupt();
            return sb.toString();
        } catch (Throwable t) {
            return null;
        } finally {
            if (process != null) {
                try {
                    process.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    public static boolean fileExists(String path) {
        try {
            return new File(path).exists();
        } catch (Throwable t) {
            return false;
        }
    }

    public static String readFirstLine(String path) {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(path));
            String line = reader.readLine();
            return line == null ? null : line.trim();
        } catch (Throwable t) {
            return null;
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                }
            }
        }
    }
}
