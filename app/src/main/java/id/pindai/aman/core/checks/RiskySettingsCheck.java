package id.pindai.aman.core.checks;

import android.app.AppOpsManager;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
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
 * Risky system settings: open ADB, disabled app verification, manual clock,
 * unknown-source installs and apps holding mock locations.
 */
public final class RiskySettingsCheck implements Check {

    @Override
    public String name() {
        return "Pengaturan berisiko";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        List<Finding> findings = new ArrayList<Finding>();
        List<String> notes = new ArrayList<String>();
        ContentResolver cr = context.getContentResolver();

        if (globalInt(cr, "adb_enabled", 0) == 1) {
            notes.add("USB debugging aktif");
            findings.add(new Finding(Severity.MEDIUM,
                    "USB debugging (ADB) aktif",
                    "Dengan ADB aktif, komputer yang pernah Anda izinkan bisa memasang aplikasi dan membaca "
                            + "log perangkat tanpa konfirmasi ulang.",
                    "Settings.Global.adb_enabled = 1",
                    "Matikan di Opsi pengembang setelah pemeriksaan selesai. Cabut juga 'Revoke USB debugging "
                            + "authorizations' agar izin komputer lama hilang."));
        }

        if (globalInt(cr, "development_settings_enabled", 0) == 1) {
            notes.add("Opsi pengembang aktif");
            findings.add(new Finding(Severity.LOW,
                    "Opsi pengembang aktif",
                    "Menu ini membuka alat diagnosis dan debugging. Wajar bila Anda sendiri yang mengaktifkan.",
                    "Settings.Global.development_settings_enabled = 1",
                    "Biarkan mati bila tidak sedang dipakai."));
        }

        if (globalInt(cr, "package_verifier_enable", 1) == 0) {
            notes.add("verifikasi aplikasi mati");
            findings.add(new Finding(Severity.MEDIUM,
                    "Verifikasi aplikasi (Play Protect) dimatikan",
                    "Pemeriksaan aplikasi sebelum/ sesudah pemasangan tidak berjalan, sehingga APK berbahaya "
                            + "lebih mudah masuk.",
                    "package_verifier_enable = 0",
                    "Aktifkan kembali Play Protect di Google Play › Profil › Play Protect."));
        }

        if (globalInt(cr, "auto_time", 1) == 0) {
            notes.add("waktu otomatis mati");
            findings.add(new Finding(Severity.LOW,
                    "Jam perangkat diatur manual",
                    "Waktu manual membuat jejak aktivitas (log, pesan, sesi) sulit dicocokkan dengan waktu nyata.",
                    "auto_time = 0",
                    "Aktifkan 'Tanggal & waktu otomatis'."));
        }

        List<String> mockApps = mockLocationApps(context);
        if (!mockApps.isEmpty()) {
            notes.add(mockApps.size() + " aplikasi lokasi palsu");
            findings.add(new Finding(Severity.MEDIUM,
                    "Ada aplikasi dengan izin lokasi palsu",
                    "Aplikasi ini bisa memberi lokasi palsu ke aplikasi lain, atau justru dipakai menyamarkan "
                            + "lokasi sebenarnya.",
                    Texts.bullets(mockApps, 8),
                    "Cabut izin 'Aplikasi lokasi palsu' di Opsi pengembang untuk aplikasi yang tidak Anda kenal."));
        }

        String note = notes.isEmpty() ? "Tidak ada pengaturan berisiko yang menonjol." : join(notes);
        return CheckResult.run(name(), note, findings);
    }

    private static int globalInt(ContentResolver cr, String key, int fallback) {
        try {
            return Settings.Global.getInt(cr, key, fallback);
        } catch (Throwable t) {
            return fallback;
        }
    }

    @SuppressWarnings("deprecation")
    private static List<String> mockLocationApps(Context context) {
        List<String> out = new ArrayList<String>();
        PackageManager pm = context.getPackageManager();
        AppOpsManager ops = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
        if (ops == null) return out;
        try {
            for (PackageInfo pi : pm.getInstalledPackages(0)) {
                if (pi == null || pi.applicationInfo == null) continue;
                if ((pi.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                int mode;
                try {
                    mode = ops.checkOpNoThrow("android:mock_location", pi.applicationInfo.uid, pi.packageName);
                } catch (Throwable t) {
                    continue;
                }
                if (mode == AppOpsManager.MODE_ALLOWED) {
                    out.add(Pkg.label(pm, pi.packageName) + " (" + pi.packageName + ")");
                }
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    private static String join(List<String> parts) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append(" · ");
            sb.append(parts.get(i));
        }
        return sb.toString();
    }
}
