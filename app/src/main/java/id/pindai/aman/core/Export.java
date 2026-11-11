package id.pindai.aman.core;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Builds a machine-readable export of everything the scan observed. Analysts can
 * compare it with an AndroidQF acquisition instead of asking the user to retype
 * package lists. Contains only data visible to any app on the device.
 */
public final class Export {

    private Export() {
    }

    public static String buildJson(Context context, ScanReport report, IocStore iocs) {
        StringBuilder sb = new StringBuilder(8192);
        sb.append("{\n");
        sb.append("  \"app\": \"Pindai Aman\",\n");
        sb.append("  \"version\": \"1.1\",\n");
        sb.append("  \"generatedAt\": \"").append(iso(new Date())).append("\",\n");

        sb.append("  \"device\": {\n");
        sb.append("    \"manufacturer\": ").append(q(Build.MANUFACTURER)).append(",\n");
        sb.append("    \"model\": ").append(q(Build.MODEL)).append(",\n");
        sb.append("    \"android\": ").append(q(Build.VERSION.RELEASE)).append(",\n");
        sb.append("    \"sdk\": ").append(Build.VERSION.SDK_INT).append(",\n");
        sb.append("    \"securityPatch\": ").append(q(Build.VERSION.SECURITY_PATCH)).append("\n");
        sb.append("  },\n");

        sb.append("  \"iocs\": {\"domains\": ").append(iocs.domainCount())
                .append(", \"packages\": ").append(iocs.packageCount())
                .append(", \"apkHashes\": ").append(iocs.apkHashCount())
                .append(", \"certificates\": ").append(iocs.certCount())
                .append("},\n");

        Severity verdict = report == null ? null : report.verdict();
        sb.append("  \"verdict\": ").append(q(verdict == null ? "none" : verdict.name())).append(",\n");

        sb.append("  \"checks\": [\n");
        if (report != null) {
            for (int i = 0; i < report.results.size(); i++) {
                CheckResult result = report.results.get(i);
                sb.append("    {\"name\": ").append(q(result.name))
                        .append(", \"status\": ").append(q(result.status.name()))
                        .append(", \"note\": ").append(q(result.note))
                        .append(", \"findings\": ").append(result.findings.size()).append("}");
                sb.append(i + 1 < report.results.size() ? ",\n" : "\n");
            }
        }
        sb.append("  ],\n");

        sb.append("  \"findings\": [\n");
        if (report != null) {
            List<Finding> problems = report.problems();
            for (int i = 0; i < problems.size(); i++) {
                Finding f = problems.get(i);
                sb.append("    {\"severity\": ").append(q(f.severity.name()))
                        .append(", \"title\": ").append(q(f.title))
                        .append(", \"evidence\": ").append(q(f.evidence))
                        .append(", \"advice\": ").append(q(f.advice)).append("}");
                sb.append(i + 1 < problems.size() ? ",\n" : "\n");
            }
        }
        sb.append("  ],\n");

        sb.append("  \"packages\": [\n");
        PackageManager pm = context.getPackageManager();
        int count = 0;
        try {
            for (PackageInfo pi : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
                if (pi == null || pi.applicationInfo == null) continue;
                ApplicationInfo ai = pi.applicationInfo;
                boolean system = (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
                if (system) continue;
                if (count >= 400) break;
                count++;

                String pkg = pi.packageName;
                String label;
                try {
                    CharSequence cs = ai.loadLabel(pm);
                    label = cs == null ? pkg : cs.toString();
                } catch (Throwable t) {
                    label = pkg;
                }

                sb.append("    {\"package\": ").append(q(pkg))
                        .append(", \"label\": ").append(q(label))
                        .append(", \"versionName\": ").append(q(pi.versionName))
                        .append(", \"firstInstall\": ").append(pi.firstInstallTime)
                        .append(", \"lastUpdate\": ").append(pi.lastUpdateTime)
                        .append(", \"installer\": ").append(q(installer(pm, pkg)))
                        .append(", \"sourceDir\": ").append(q(ai.sourceDir))
                        .append(", \"apkSha256\": ").append(q(ScanCache.apk(pkg)))
                        .append(", \"certSha256\": ").append(q(ScanCache.cert(pkg)))
                        .append(", \"granted\": ").append(array(Perms.granted(context, pkg, Perms.SURVEILLANCE)))
                        .append("}");
                sb.append(",\n");
            }
        } catch (Throwable ignored) {
        }
        if (count > 0) sb.setLength(sb.length() - 2);
        sb.append("\n  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String installer(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                InstallSourceInfo info = pm.getInstallSourceInfo(pkg);
                return info == null ? null : info.getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String array(List<String> values) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(q(values.get(i)));
        }
        return sb.append(']').toString();
    }

    private static String iso(Date date) {
        return new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US).format(date);
    }

    /** Minimal JSON string escaper. */
    private static String q(String value) {
        if (value == null) return "null";
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (ch < 0x20) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
            }
        }
        return sb.append('"').toString();
    }
}
