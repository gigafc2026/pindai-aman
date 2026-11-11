package id.pindai.aman.core.checks;

import android.content.Context;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import android.accessibilityservice.AccessibilityServiceInfo;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Pkg;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * Accessibility services are the single most abused Android capability by spyware
 * and stalkerware: they can read the whole screen and act on the user's behalf.
 *
 * Beyond listing enabled services, this reports each service's capabilities and, on
 * Android 12+, whether it declares itself an accessibility tool. A service that does
 * NOT declare that flag while holding window-content access is a strong warning sign.
 */
public final class AccessibilityCheck implements Check {

    @Override
    public String name() {
        return "Layanan aksesibilitas";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        PackageManager pm = context.getPackageManager();
        Map<String, String> details = new LinkedHashMap<String, String>();
        List<String> iocHits = new ArrayList<String>();
        List<String> undeclared = new ArrayList<String>();
        int thirdParty = 0;

        AccessibilityManager manager = null;
        try {
            manager = (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
        } catch (Throwable ignored) {
        }

        if (manager != null) {
            try {
                List<AccessibilityServiceInfo> enabled =
                        manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                if (enabled != null) {
                    for (AccessibilityServiceInfo info : enabled) {
                        if (info == null) continue;
                        ResolveInfo resolve = info.getResolveInfo();
                        if (resolve == null || resolve.serviceInfo == null) continue;
                        String pkg = resolve.serviceInfo.packageName;
                        if (pkg == null || pkg.equals(context.getPackageName())) continue;
                        if (Pkg.isSystem(pm, pkg)) continue;

                        thirdParty++;
                        String label = Pkg.label(pm, pkg);
                        StringBuilder line = new StringBuilder(label).append(" (").append(pkg).append(")");

                        boolean windowContent = (info.getCapabilities()
                                & AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0;
                        if (windowContent) line.append("\n  • dapat membaca isi layar");

                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            boolean tool;
                            try {
                                tool = info.isAccessibilityTool();
                            } catch (Throwable t) {
                                tool = true;
                            }
                            line.append("\n  • isAccessibilityTool: ").append(tool ? "ya" : "TIDAK");
                            if (!tool) {
                                undeclared.add(label + " (" + pkg + ")");
                            }
                        }

                        details.put(pkg, line.toString());

                        IocStore.PkgIoc hit = iocs.packageHit(pkg);
                        if (hit != null) {
                            iocHits.add(label + " (" + pkg + ") — " + hit.campaign);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // Fallback / supplement: the raw setting also lists services the manager may hide.
        if (thirdParty == 0) {
            try {
                String enabled = Settings.Secure.getString(context.getContentResolver(),
                        "enabled_accessibility_services");
                if (enabled != null) {
                    for (String entry : enabled.split(":")) {
                        if (entry == null || entry.trim().isEmpty()) continue;
                        int slash = entry.indexOf('/');
                        String pkg = (slash > 0 ? entry.substring(0, slash) : entry).trim();
                        if (pkg.isEmpty() || Pkg.isSystem(pm, pkg)) continue;
                        if (pkg.equals(context.getPackageName())) continue;
                        thirdParty++;
                        details.put(pkg, Pkg.label(pm, pkg) + " (" + pkg + ")");
                        IocStore.PkgIoc hit = iocs.packageHit(pkg);
                        if (hit != null) iocHits.add(Pkg.label(pm, pkg) + " (" + pkg + ") — " + hit.campaign);
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        List<Finding> findings = new ArrayList<Finding>();

        if (!iocHits.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Layanan aksesibilitas cocok dengan IOC spyware",
                    "Package ini aktif sebagai layanan aksesibilitas dan namanya tercantum dalam indikator "
                            + "publik yang dipublikasikan.",
                    Texts.bullets(iocHits, 8),
                    "Matikan layanan ini sekarang di Pengaturan › Aksesibilitas, lalu ganti kata sandi akun "
                            + "penting dari perangkat lain yang Anda anggap bersih."));
        }

        if (!undeclared.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Layanan aksesibilitas tidak mengaku sebagai alat aksesibilitas",
                    "Sejak Android 12, aplikasi yang sah wajib menyatakan dirinya sebagai alat aksesibilitas. "
                            + "Layanan di bawah ini tidak melakukannya, padahal bisa membaca layar — pola khas "
                            + "aplikasi yang menyalahgunakan izin ini.",
                    Texts.bullets(undeclared, 10),
                    "Matikan layanan tersebut kecuali Anda yakin itu benar-benar alat bantu aksesibilitas."));
        }

        if (thirdParty > 0) {
            findings.add(new Finding(Severity.HIGH,
                    "Layanan aksesibilitas pihak ketiga aktif",
                    "Layanan jenis ini dapat membaca seluruh isi layar, mencatat ketukan, dan menekan tombol "
                            + "atas nama Anda. Ini jalur favorit spyware maupun stalkerware di Android, dan juga "
                            + "cara paling umum membaca percakapan WhatsApp tanpa menyentuh WhatsApp-nya.",
                    Texts.bullets(new ArrayList<String>(details.values()), 10),
                    "Periksa satu per satu. Matikan yang tidak Anda aktifkan sendiri. Jika Anda merasa tidak "
                            + "pernah mengaktifkannya, itu tanda kuat penyalahgunaan."));
        }

        String note = thirdParty + " layanan pihak ketiga aktif dari "
                + details.size() + " yang terbaca.";
        return CheckResult.run(name(), note, findings);
    }
}
