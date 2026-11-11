package id.pindai.aman.core.checks;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Perms;
import id.pindai.aman.core.Pkg;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * WhatsApp was the documented delivery channel for Pegasus on Android: NSO exploited
 * CVE-2019-3568 (VOIP buffer overflow) with a WhatsApp call the target never had to
 * answer, and Amnesty's 2026 review states WhatsApp zero-click was the only covert
 * Android vector in 2018-2020.
 *
 * This module cannot read WhatsApp's database (that needs root, or an unencrypted
 * backup). It reports what an unprivileged app can establish: the installed version
 * versus the patched baseline, whether the build is an unofficial clone, and which
 * other apps can observe WhatsApp messages.
 */
public final class WhatsAppCheck implements Check {

    private static final String OFFICIAL = "com.whatsapp";
    private static final String BUSINESS = "com.whatsapp.w4b";
    private static final String PATCHED_PERSONAL = "2.19.134";
    private static final String PATCHED_BUSINESS = "2.19.44";

    @Override
    public String name() {
        return "WhatsApp & jalur masuk";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        PackageManager pm = context.getPackageManager();
        List<Finding> findings = new ArrayList<Finding>();
        List<String> notes = new ArrayList<String>();

        PackageInfo official = info(pm, OFFICIAL);
        PackageInfo business = info(pm, BUSINESS);

        if (official == null && business == null) {
            return CheckResult.run(name(), "WhatsApp tidak terpasang di perangkat ini.", null);
        }

        if (official != null) {
            String version = official.versionName == null ? "?" : official.versionName;
            notes.add("WhatsApp " + version);
            if (compareVersions(version, PATCHED_PERSONAL) < 0) {
                findings.add(new Finding(Severity.HIGH,
                        "WhatsApp lebih lama dari versi yang menambal CVE-2019-3568",
                        "Versi terpasang (" + version + ") lebih lama dari 2.19.134, versi yang menambal "
                                + "zero-click WhatsApp yang dipakai NSO untuk menanam Pegasus. Panggilan WhatsApp "
                                + "bisa memicu eksploitasi tanpa Anda menjawabnya.",
                        "com.whatsapp versi " + version + "\nBatas aman: 2.19.134",
                        "Perbarui WhatsApp dari Play Store. Jika Play Store tidak bisa memperbarui, itu sendiri "
                                + "tanda ada yang menahan pembaruan."));
            }
            if (installerOf(pm, OFFICIAL) == null) {
                findings.add(new Finding(Severity.MEDIUM,
                        "WhatsApp tidak dipasang dari toko aplikasi resmi",
                        "APK WhatsApp di perangkat ini tidak memiliki sumber pemasangan resmi. APK WhatsApp "
                                + "palsu adalah cara klasik menyisipkan spyware sambil meniru aplikasi asli.",
                        "com.whatsapp, installer: tidak diketahui",
                        "Pasang ulang WhatsApp dari Play Store resmi, lalu periksa izin dan sesi perangkat tertaut."));
            }
        }

        if (business != null) {
            String version = business.versionName == null ? "?" : business.versionName;
            notes.add("WhatsApp Business " + version);
            if (compareVersions(version, PATCHED_BUSINESS) < 0) {
                findings.add(new Finding(Severity.HIGH,
                        "WhatsApp Business lebih lama dari versi yang menambal CVE-2019-3568",
                        "Versi terpasang (" + version + ") lebih lama dari 2.19.44, batas aman untuk WhatsApp Business.",
                        "com.whatsapp.w4b versi " + version + "\nBatas aman: 2.19.44",
                        "Perbarui dari Play Store."));
            }
        }

        // --- unofficial clones ----------------------------------------------
        List<String> clones = new ArrayList<String>();
        try {
            for (PackageInfo pi : pm.getInstalledPackages(0)) {
                if (pi == null || pi.applicationInfo == null) continue;
                String pkg = pi.packageName;
                if (OFFICIAL.equals(pkg) || BUSINESS.equals(pkg)) continue;
                CharSequence label = null;
                try {
                    label = pi.applicationInfo.loadLabel(pm);
                } catch (Throwable ignored) {
                }
                if (label == null) continue;
                String lower = label.toString().toLowerCase(Locale.US);
                if (!lower.contains("whatsapp")) continue;
                clones.add(label + " (" + pkg + ")");
            }
        } catch (Throwable ignored) {
        }

        if (!clones.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Ada aplikasi yang mengaku WhatsApp tetapi bukan WhatsApp resmi",
                    "Klon dan mod WhatsApp (GBWhatsApp, YoWhatsApp, dan sejenisnya) memakai nama resmi tetapi "
                            + "dibangun pihak ketiga. Mereka membaca seluruh isi percakapan dan sering membawa kode "
                            + "tambahan yang tidak diaudit.",
                    Texts.bullets(clones, 10),
                    "Hapus mod tersebut dan gunakan WhatsApp resmi. Jika Anda tidak pernah memasangnya, ini "
                            + "temuan serius."));
        }

        // --- who can read WhatsApp? -----------------------------------------
        List<String> readers = new ArrayList<String>();
        try {
            String accessibility = Settings.Secure.getString(context.getContentResolver(),
                    "enabled_accessibility_services");
            if (accessibility != null) {
                for (String entry : accessibility.split(":")) {
                    if (entry == null || entry.trim().isEmpty()) continue;
                    String pkg = entry.contains("/") ? entry.substring(0, entry.indexOf('/')) : entry;
                    if (OFFICIAL.equals(pkg) || BUSINESS.equals(pkg)) continue;
                    if (Pkg.isSystem(pm, pkg)) continue;
                    readers.add("Aksesibilitas: " + Pkg.label(pm, pkg) + " (" + pkg + ")");
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            String listeners = Settings.Secure.getString(context.getContentResolver(),
                    "enabled_notification_listeners");
            if (listeners != null) {
                for (String entry : listeners.split(":")) {
                    if (entry == null || entry.trim().isEmpty()) continue;
                    String pkg = entry.contains("/") ? entry.substring(0, entry.indexOf('/')) : entry;
                    if (OFFICIAL.equals(pkg) || BUSINESS.equals(pkg)) continue;
                    if (Pkg.isSystem(pm, pkg)) continue;
                    String label = Pkg.label(pm, pkg);
                    String line = "Notifikasi: " + label + " (" + pkg + ")";
                    if (!readers.contains(line)) readers.add(line);
                }
            }
        } catch (Throwable ignored) {
        }

        if (!readers.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Aplikasi lain bisa membaca isi WhatsApp",
                    "Semua yang tampil di layar WhatsApp dan semua notifikasinya dapat dibaca aplikasi di bawah "
                            + "ini. Ini cara paling umum membaca percakapan tanpa membobol WhatsApp itu sendiri, "
                            + "dan tidak meninggalkan jejak di aplikasi WhatsApp.",
                    Texts.bullets(readers, 12),
                    "Matikan aksesibilitas/akses notifikasi untuk aplikasi yang tidak Anda percaya, lalu ganti "
                            + "kata sandi dan periksa perangkat tertaut WhatsApp."));
        }

        // --- permission picture on WhatsApp itself ---------------------------
        if (official != null) {
            List<String> unusual = Perms.granted(context, OFFICIAL,
                    Perms.READ_SMS, Perms.RECEIVE_SMS, Perms.READ_CALL_LOG);
            if (!unusual.isEmpty()) {
                findings.add(new Finding(Severity.MEDIUM,
                        "WhatsApp memegang izin yang tidak lazim",
                        "WhatsApp resmi tidak memerlukan izin baca SMS atau log panggilan untuk bekerja. Izin "
                                + "yang diberikan pada aplikasi ini mungkin berasal dari versi lama atau modifikasi.",
                        "com.whatsapp\nIzin diberikan: " + join(unusual),
                        "Cabut izin tersebut; WhatsApp tetap berfungsi tanpa itu."));
            }
        }

        String note = notes.isEmpty() ? "WhatsApp tidak terpasang." : join(notes);
        return CheckResult.run(name(), note, findings);
    }

    private static PackageInfo info(PackageManager pm, String pkg) {
        try {
            return pm.getPackageInfo(pkg, 0);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String installerOf(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                android.content.pm.InstallSourceInfo source = pm.getInstallSourceInfo(pkg);
                return source == null ? null : source.getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Throwable t) {
            return null;
        }
    }

    /** Numeric dotted-version comparison; non-numeric suffixes are ignored. */
    static int compareVersions(String left, String right) {
        int[] a = numbers(left);
        int[] b = numbers(right);
        int length = Math.max(a.length, b.length);
        for (int i = 0; i < length; i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static int[] numbers(String version) {
        if (version == null) return new int[0];
        String cleaned = version.replaceAll("[^0-9.].*$", "");
        String[] parts = cleaned.split("\\.");
        int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].isEmpty()) continue;
            try {
                out[i] = Integer.parseInt(parts[i]);
            } catch (Throwable ignored) {
                out[i] = 0;
            }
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
