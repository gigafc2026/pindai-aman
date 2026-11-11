package id.pindai.aman.core.checks;

import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageManager;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.List;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Pkg;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * Accessibility services are the single most abused Android capability by both
 * spyware and stalkerware: they can read the whole screen and act on the user's
 * behalf. Any third-party service here is worth explaining to the user.
 */
public final class AccessibilityCheck implements Check {

    @Override
    public String name() {
        return "Layanan aksesibilitas";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        ContentResolver cr = context.getContentResolver();
        String enabled;
        try {
            enabled = Settings.Secure.getString(cr, "enabled_accessibility_services");
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }

        if (enabled == null || enabled.trim().isEmpty()) {
            return CheckResult.run(name(), "Tidak ada layanan aksesibilitas yang aktif.", null);
        }

        PackageManager pm = context.getPackageManager();
        List<Finding> findings = new ArrayList<Finding>();
        List<String> thirdParty = new ArrayList<String>();
        int active = 0;
        int thirdPartyCount = 0;

        for (String entry : enabled.split(":")) {
            if (entry == null || entry.trim().isEmpty()) continue;
            active++;
            int slash = entry.indexOf('/');
            String pkg = (slash > 0 ? entry.substring(0, slash) : entry).trim();
            if (pkg.isEmpty()) continue;
            if (Pkg.isSystem(pm, pkg)) continue;

            thirdPartyCount++;
            String label = Pkg.label(pm, pkg);
            thirdParty.add(label + " (" + pkg + ")");

            IocStore.PkgIoc hit = iocs.packageHit(pkg);
            if (hit != null) {
                findings.add(new Finding(Severity.HIGH,
                        "Layanan aksesibilitas cocok dengan IOC spyware",
                        "Package " + pkg + " aktif sebagai layanan aksesibilitas dan namanya tercantum "
                                + "dalam indikator publik (" + hit.campaign + ").",
                        label + " (" + pkg + ")",
                        "Matikan layanan ini sekarang di Pengaturan › Aksesibilitas, lalu ganti kata sandi "
                                + "akun penting dari perangkat lain yang Anda anggap bersih."));
            }
        }

        if (thirdPartyCount > 0) {
            findings.add(new Finding(Severity.HIGH,
                    "Layanan aksesibilitas pihak ketiga aktif",
                    "Layanan jenis ini dapat membaca seluruh isi layar, mencatat ketukan, dan menekan tombol "
                            + "atas nama Anda. Ini jalur favorit spyware maupun stalkerware di Android.",
                    Texts.bullets(thirdParty, 10),
                    "Periksa satu per satu. Matikan yang tidak Anda aktifkan sendiri. Jika Anda merasa tidak "
                            + "pernah mengaktifkannya, itu tanda kuat penyalahgunaan."));
        }

        String note = active + " layanan aktif, " + thirdPartyCount + " di antaranya pihak ketiga.";
        return CheckResult.run(name(), note, findings);
    }
}
