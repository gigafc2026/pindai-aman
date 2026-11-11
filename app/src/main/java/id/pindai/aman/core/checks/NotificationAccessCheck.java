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

/** Notification listeners can read every notification, including OTP messages. */
public final class NotificationAccessCheck implements Check {

    @Override
    public String name() {
        return "Akses notifikasi";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        ContentResolver cr = context.getContentResolver();
        String enabled;
        try {
            enabled = Settings.Secure.getString(cr, "enabled_notification_listeners");
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }

        if (enabled == null || enabled.trim().isEmpty()) {
            return CheckResult.run(name(), "Tidak ada aplikasi dengan akses notifikasi.", null);
        }

        PackageManager pm = context.getPackageManager();
        List<Finding> findings = new ArrayList<Finding>();
        List<String> thirdParty = new ArrayList<String>();
        int total = 0;

        for (String entry : enabled.split(":")) {
            if (entry == null || entry.trim().isEmpty()) continue;
            total++;
            int slash = entry.indexOf('/');
            String pkg = (slash > 0 ? entry.substring(0, slash) : entry).trim();
            if (pkg.isEmpty() || Pkg.isSystem(pm, pkg)) continue;

            String label = Pkg.label(pm, pkg);
            IocStore.PkgIoc hit = iocs.packageHit(pkg);
            if (hit != null) {
                findings.add(new Finding(Severity.HIGH,
                        "Akses notifikasi cocok dengan IOC spyware",
                        "Package " + pkg + " dapat membaca semua notifikasi dan tercantum dalam indikator "
                                + "publik (" + hit.campaign + ").",
                        label + " (" + pkg + ")",
                        "Cabut aksesnya di Pengaturan › Notifikasi › Akses notifikasi, lalu ganti kata sandi "
                                + "akun penting dari perangkat lain."));
            }
            thirdParty.add(label + " (" + pkg + ")");
        }

        if (!thirdParty.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Aplikasi pihak ketiga dapat membaca semua notifikasi",
                    "Akses notifikasi menampilkan kode OTP, isi pesan, dan notifikasi bank ke aplikasi tersebut.",
                    Texts.bullets(thirdParty, 10),
                    "Pertahankan hanya untuk aplikasi yang benar-benar membutuhkannya (misalnya smartwatch). "
                            + "Cabut sisanya."));
        }

        return CheckResult.run(name(), total + " aplikasi terdaftar, " + thirdParty.size() + " pihak ketiga.", findings);
    }
}
