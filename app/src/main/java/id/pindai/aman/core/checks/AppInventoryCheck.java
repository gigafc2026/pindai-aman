package id.pindai.aman.core.checks;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * Inventories installed packages and looks for spyware-shaped apps:
 * known campaign/stalkerware package names, icon-less apps holding sensitive
 * permissions, sideloaded apps with surveillance permissions, and dangerous
 * permission combinations.
 */
public final class AppInventoryCheck implements Check {

    private static final Set<String> SMS = new HashSet<String>(Arrays.asList(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"));

    private static final Set<String> CALL = new HashSet<String>(Arrays.asList(
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.PROCESS_OUTGOING_CALLS"));

    private static final Set<String> AUDIO = new HashSet<String>(Arrays.asList(
            "android.permission.RECORD_AUDIO"));

    private static final Set<String> CAMERA = new HashSet<String>(Arrays.asList(
            "android.permission.CAMERA"));

    private static final Set<String> LOCATION = new HashSet<String>(Arrays.asList(
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION"));

    private static final Set<String> CONTACTS = new HashSet<String>(Arrays.asList(
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS"));

    @Override
    public String name() {
        return "Aplikasi terpasang";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        PackageManager pm = context.getPackageManager();
        List<PackageInfo> packages;
        try {
            packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }

        List<String> campaignHits = new ArrayList<String>();
        List<String> stalkerwareHits = new ArrayList<String>();
        List<String> hiddenApps = new ArrayList<String>();
        List<String> sideloadedApps = new ArrayList<String>();
        List<String> combos = new ArrayList<String>();
        List<String> smsReaders = new ArrayList<String>();

        int inspected = 0;
        int thirdParty = 0;

        for (PackageInfo pi : packages) {
            if (pi == null || pi.applicationInfo == null) continue;
            inspected++;

            final String pkg = pi.packageName;
            final ApplicationInfo ai = pi.applicationInfo;
            final boolean system = (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (!system) thirdParty++;

            String label = safeLabel(pm, ai);
            String display = label + " (" + pkg + ")";

            IocStore.PkgIoc hit = iocs.packageHit(pkg);
            if (hit != null) {
                if (hit.campaignGrade) campaignHits.add(display + " — " + hit.campaign);
                else stalkerwareHits.add(display + " — " + hit.campaign);
            }

            if (system) continue;

            Set<String> perms = new HashSet<String>();
            if (pi.requestedPermissions != null) {
                for (String p : pi.requestedPermissions) {
                    if (p != null) perms.add(p);
                }
            }

            boolean sms = intersects(perms, SMS);
            boolean call = intersects(perms, CALL);
            boolean audio = intersects(perms, AUDIO);
            boolean camera = intersects(perms, CAMERA);
            boolean location = intersects(perms, LOCATION);
            boolean contacts = intersects(perms, CONTACTS);

            int groups = 0;
            if (sms) groups++;
            if (call) groups++;
            if (audio) groups++;
            if (camera) groups++;
            if (location) groups++;
            if (contacts) groups++;

            String permSummary = summarize(sms, call, audio, camera, location, contacts);

            if (!hasLauncher(pm, pkg) && groups >= 2) {
                hiddenApps.add(display + " — " + permSummary);
            }

            boolean sideloaded = installerOf(pm, pkg) == null;
            if (sideloaded && groups >= 3) {
                sideloadedApps.add(display + " — " + permSummary);
            }

            if (sms && (audio || camera || location)) {
                combos.add(display + " — " + permSummary);
            } else if (call && (audio || camera)) {
                combos.add(display + " — " + permSummary);
            } else if (audio && camera && location && contacts) {
                combos.add(display + " — " + permSummary);
            } else if (sms) {
                smsReaders.add(display);
            }
        }

        List<Finding> findings = new ArrayList<Finding>();

        if (!campaignHits.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Package cocok dengan indikator kampanye spyware",
                    "Nama package berikut identik dengan package yang dipublikasikan Amnesty International "
                            + "sebagai bagian dari kampanye spyware terhadap Android. Kecocokan nama package "
                            + "adalah indikator kuat, tetapi belum menjadi bukti mutlak saat berdiri sendiri.",
                    Texts.bullets(campaignHits, 12),
                    "Jangan langsung hapus: bukti bisa hilang. Ambil tangkapan layar, catat nama package, "
                            + "lalu verifikasi dengan MVT/AndroidQF (tab Panduan) sebelum melakukan reset."));
        }

        if (!stalkerwareHits.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Package cocok dengan daftar stalkerware komersial",
                    "Nama package berikut tercatat dalam kumpulan sampel stalkerware yang dipublikasikan. "
                            + "Beberapa vendor memakai nama package generik, jadi pastikan dulu aplikasi apa itu.",
                    Texts.bullets(stalkerwareHits, 12),
                    "Buka Pengaturan › Aplikasi, periksa aplikasi tersebut. Jika tidak Anda kenal, "
                            + "nonaktifkan, cabut izinnya, lalu verifikasi sisa jejaknya dengan MVT."));
        }

        if (!hiddenApps.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Aplikasi tanpa ikon dengan izin sensitif",
                    "Aplikasi berikut tidak punya ikon di launcher tetapi meminta kombinasi izin sensitif. "
                            + "Pola ini lazim pada aplikasi pemantau yang sengaja disembunyikan.",
                    Texts.bullets(hiddenApps, 12),
                    "Periksa di Pengaturan › Aplikasi › Lihat semua aplikasi (aktifkan tampilkan aplikasi sistem). "
                            + "Nonaktifkan yang tidak dikenali dan simpan bukti sebelum menghapus."));
        }

        if (!combos.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Kombinasi izin berpola pengawasan",
                    "Aplikasi berikut meminta SMS bersama mikrofon, kamera, atau lokasi — kombinasi yang "
                            + "hampir tidak dibutuhkan aplikasi biasa.",
                    Texts.bullets(combos, 12),
                    "Cabut izin yang tidak esensial sekarang, lalu verifikasi aplikasinya dengan MVT."));
        }

        if (!sideloadedApps.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Aplikasi sideload dengan banyak izin sensitif",
                    "Aplikasi ini tidak dipasang dari toko aplikasi resmi dan meminta banyak izin sensitif "
                            + "(pemasangan lewat file APK atau ADB).",
                    Texts.bullets(sideloadedApps, 12),
                    "Pastikan Anda sendiri yang memasangnya. Jika tidak, ini jalur masuk yang paling umum "
                            + "untuk spyware maupun stalkerware."));
        }

        if (!smsReaders.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Aplikasi meminta izin membaca SMS",
                    "Hampir tidak ada aplikasi sah di Android modern yang perlu membaca seluruh isi SMS "
                            + "(kode OTP bisa dicuri lewat izin ini).",
                    Texts.bullets(smsReaders, 12),
                    "Cabut izin SMS aplikasi tersebut kecuali Anda yakin betul kegunaannya."));
        }

        String note = inspected + " package diperiksa, " + thirdParty + " di antaranya aplikasi pihak ketiga.";
        return CheckResult.run(name(), note, findings);
    }

    private static String safeLabel(PackageManager pm, ApplicationInfo ai) {
        try {
            CharSequence label = ai.loadLabel(pm);
            if (label != null && label.length() > 0) return label.toString();
        } catch (Throwable ignored) {
        }
        return ai.packageName;
    }

    private static boolean intersects(Set<String> perms, Set<String> wanted) {
        for (String w : wanted) {
            if (perms.contains(w)) return true;
        }
        return false;
    }

    private static boolean hasLauncher(PackageManager pm, String pkg) {
        try {
            Intent intent = new Intent(Intent.ACTION_MAIN);
            intent.addCategory(Intent.CATEGORY_LAUNCHER);
            intent.setPackage(pkg);
            return !pm.queryIntentActivities(intent, 0).isEmpty();
        } catch (Throwable t) {
            return true;
        }
    }

    @SuppressWarnings("deprecation")
    private static String installerOf(PackageManager pm, String pkg) {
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

    private static String summarize(boolean sms, boolean call, boolean audio, boolean camera,
                                    boolean location, boolean contacts) {
        StringBuilder sb = new StringBuilder("izin: ");
        List<String> parts = new ArrayList<String>();
        if (sms) parts.add("SMS");
        if (call) parts.add("log panggilan");
        if (audio) parts.add("mikrofon");
        if (camera) parts.add("kamera");
        if (location) parts.add("lokasi");
        if (contacts) parts.add("kontak");
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(parts.get(i));
        }
        return sb.toString();
    }
}
