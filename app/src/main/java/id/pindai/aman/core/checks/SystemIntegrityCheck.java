package id.pindai.aman.core.checks;

import android.content.Context;
import android.os.Build;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.DeviceProbe;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * Device integrity: root artifacts, unlocked/unsigned boot state, permissive
 * SELinux, debuggable builds, known malicious system properties and emulators.
 * Root or a tampered boot image lets spyware hide itself from the package list.
 */
public final class SystemIntegrityCheck implements Check {

    private static final String[] ROOT_PATHS = {
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/system/app/Superuser.apk",
            "/system/app/SuperSU.apk",
            "/system/bin/magisk",
            "/system/xbin/magisk",
            "/data/adb/magisk",
            "/data/adb/modules",
            "/system/xbin/daemonsu",
            "/system/etc/init.d/99SuperSUDaemon"
    };

    @Override
    public String name() {
        return "Integritas sistem";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        List<Finding> findings = new ArrayList<Finding>();
        List<String> rootEvidence = new ArrayList<String>();

        for (String path : ROOT_PATHS) {
            if (DeviceProbe.fileExists(path)) rootEvidence.add(path);
        }

        String which = DeviceProbe.run(new String[]{"which", "-a", "su"}, 1500);
        if (which != null) {
            String lower = which.toLowerCase(Locale.US);
            if (lower.contains("/su")) {
                rootEvidence.add("Perintah 'which su' menemukan: " + which.trim().replace("\n", " "));
            }
        }

        if (!rootEvidence.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Jejak akses root / Magisk terdeteksi",
                    "Perangkat tampak sudah di-root. Root membuat aplikasi dapat menyembunyikan diri dari "
                            + "daftar aplikasi dan membaca data aplikasi lain, sehingga pemeriksaan tanpa root "
                            + "menjadi jauh kurang andal.",
                    Texts.bullets(rootEvidence, 8),
                    "Jika Anda tidak melakukan rooting sendiri, ini temuan serius: lakukan verifikasi "
                            + "MVT/AndroidQF dan pertimbangkan reset pabrik serta pemasangan ulang firmware resmi."));
        }

        String verifiedBoot = DeviceProbe.getprop("ro.boot.verifiedbootstate");
        if (verifiedBoot != null) {
            String state = verifiedBoot.toLowerCase(Locale.US);
            if (state.contains("orange") || state.contains("yellow") || state.contains("red")) {
                findings.add(new Finding(Severity.MEDIUM,
                        "Verifikasi boot tidak dalam keadaan aman",
                        "Status verified boot: " + verifiedBoot + ". Artinya bootloader tidak terkunci penuh "
                                + "atau image sistem tidak lolos verifikasi.",
                        "ro.boot.verifiedbootstate = " + verifiedBoot,
                        "Pada HP pribadi yang tidak dimodifikasi, nilai ini seharusnya 'green'."));
            }
        }

        if (Build.TAGS != null && Build.TAGS.contains("test-keys")) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Build sistem memakai test-keys",
                    "Build ditandatangani dengan kunci uji, bukan kunci rilis resmi pabrikan.",
                    "ro.build.tags = " + Build.TAGS,
                    "Ciri ROM kustom. Pastikan Anda yang memasangnya."));
        }

        if (Build.TYPE != null && !"user".equals(Build.TYPE)) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Build sistem bukan rilis produksi",
                    "Tipe build '" + Build.TYPE + "' biasanya dipakai untuk pengembangan (userdebug/eng) dan "
                            + "memberi akses lebih luas ke sistem.",
                    "ro.build.type = " + Build.TYPE,
                    "Kembalikan ke firmware resmi pabrikan bila ini bukan perangkat uji."));
        }

        String debuggable = DeviceProbe.getprop("ro.debuggable");
        if ("1".equals(debuggable)) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Sistem ditandai debuggable",
                    "ro.debuggable=1 memungkinkan proses debug dengan hak istimewa lebih tinggi.",
                    "ro.debuggable = 1",
                    "Hanya wajar pada perangkat pengembangan."));
        }

        String selinux = DeviceProbe.getprop("ro.boot.selinux");
        if (selinux == null) selinux = DeviceProbe.readFirstLine("/sys/fs/selinux/enforce");
        if (selinux != null) {
            String value = selinux.trim();
            if ("0".equals(value) || "permissive".equalsIgnoreCase(value)) {
                findings.add(new Finding(Severity.HIGH,
                        "SELinux dalam mode permissive",
                        "SELinux dimatikan (permissive), sehingga pembatasan keamanan inti Android tidak "
                                + "ditegakkan. Pada perangkat konsumen ini tidak normal.",
                        "SELinux = " + value,
                        "Kembalikan ke mode enforcing lewat firmware resmi; mode ini sering diubah untuk "
                                + "melumpuhkan proteksi."));
            }
        }

        Map<String, String> knownProps = iocs.propsSnapshot();
        List<String> propHits = new ArrayList<String>();
        for (Map.Entry<String, String> entry : knownProps.entrySet()) {
            String name = entry.getKey();
            String value = DeviceProbe.getprop(name);
            if (value != null && !value.trim().isEmpty()) {
                propHits.add(name + " = " + value + " (" + entry.getValue() + ")");
            }
        }
        if (!propHits.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Properti sistem cocok dengan indikator kampanye",
                    "Properti sistem berikut dipakai oleh kampanye spyware Android yang dipublikasikan dan "
                            + "ada di perangkat ini.",
                    Texts.bullets(propHits, 8),
                    "Jangan hapus apa pun. Simpan bukti lalu verifikasi dengan MVT/AndroidQF dan laporkan "
                            + "ke peneliti keamanan."));
        }

        if (isEmulator()) {
            findings.add(new Finding(Severity.INFO,
                    "Perangkat tampak emulator",
                    "Pemeriksaan ini biasanya dijalankan pada emulator, bukan HP fisik.",
                    Build.FINGERPRINT,
                    "Jika Anda memang memakai emulator, hasil pemeriksaan perangkat fisik tidak berlaku di sini."));
        }

        String note = "Root: " + (rootEvidence.isEmpty() ? "tidak ditemukan" : "terdeteksi")
                + " · SELinux: " + (selinux == null ? "tidak terbaca" : selinux)
                + " · verified boot: " + (verifiedBoot == null ? "tidak terbaca" : verifiedBoot);
        return CheckResult.run(name(), note, findings);
    }

    private static boolean isEmulator() {
        String fingerprint = Build.FINGERPRINT == null ? "" : Build.FINGERPRINT.toLowerCase(Locale.US);
        String model = Build.MODEL == null ? "" : Build.MODEL.toLowerCase(Locale.US);
        String product = Build.PRODUCT == null ? "" : Build.PRODUCT.toLowerCase(Locale.US);
        return fingerprint.contains("generic") || fingerprint.contains("emulator")
                || model.contains("sdk") || model.contains("emulator")
                || product.contains("sdk") || product.contains("vbox");
    }
}
