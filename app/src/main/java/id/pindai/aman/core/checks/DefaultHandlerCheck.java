package id.pindai.aman.core.checks;

import android.app.AppOpsManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import android.provider.Telephony;
import android.telecom.TelecomManager;

import java.util.ArrayList;
import java.util.List;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Perms;
import id.pindai.aman.core.Pkg;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * Who owns the interception points: the default SMS app can read every OTP, the
 * keyboard sees everything typed (including WhatsApp messages), overlay apps can
 * draw over banking apps, and usage access reveals your whole app history.
 */
public final class DefaultHandlerCheck implements Check {

    @Override
    public String name() {
        return "Handler default & keyboard";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        List<Finding> findings = new ArrayList<Finding>();
        List<String> notes = new ArrayList<String>();
        PackageManager pm = context.getPackageManager();

        // --- default SMS app -------------------------------------------------
        String smsApp = null;
        try {
            smsApp = Telephony.Sms.getDefaultSmsPackage(context);
        } catch (Throwable ignored) {
        }
        if (smsApp != null) {
            notes.add("SMS default: " + smsApp);
            if (!Pkg.isSystem(pm, smsApp)) {
                List<String> perms = Perms.granted(context, smsApp, Perms.SURVEILLANCE);
                findings.add(new Finding(Severity.HIGH,
                        "Aplikasi pihak ketiga menjadi penangan SMS default",
                        "Aplikasi ini membaca, menyimpan, dan bisa memblokir seluruh SMS — termasuk kode OTP "
                                + "bank dan akun. Hanya aplikasi pesan yang Anda pasang sendiri yang wajar ada di sini.",
                        Pkg.label(pm, smsApp) + " (" + smsApp + ")"
                                + (perms.isEmpty() ? "" : "\nIzin diberikan: " + join(perms)),
                        "Ganti penangan SMS default ke aplikasi pesan bawaan di Pengaturan › Aplikasi › "
                                + "Aplikasi default › SMS."));
            }
        }

        // --- default dialer --------------------------------------------------
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                TelecomManager telecom = (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
                String dialer = telecom == null ? null : telecom.getDefaultDialerPackage();
                if (dialer != null) {
                    notes.add("Telepon default: " + dialer);
                    if (!Pkg.isSystem(pm, dialer)) {
                        findings.add(new Finding(Severity.MEDIUM,
                                "Aplikasi pihak ketiga menjadi aplikasi telepon default",
                                "Aplikasi telepon default menangani semua panggilan masuk/keluar dan punya akses "
                                        + "ke log panggilan.",
                                Pkg.label(pm, dialer) + " (" + dialer + ")",
                                "Kembalikan ke aplikasi telepon bawaan bila Anda tidak memasang pengganti dengan sengaja."));
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // --- keyboard --------------------------------------------------------
        try {
            String ime = Settings.Secure.getString(context.getContentResolver(), "default_input_method");
            if (ime != null && !ime.trim().isEmpty()) {
                String pkg = ime.contains("/") ? ime.substring(0, ime.indexOf('/')) : ime;
                notes.add("Keyboard: " + pkg);
                if (!Pkg.isSystem(pm, pkg)) {
                    int sensitive = Perms.grantedCount(context, pkg,
                            Perms.READ_SMS, Perms.RECORD_AUDIO, Perms.READ_CONTACTS, Perms.READ_CALL_LOG);
                    findings.add(new Finding(sensitive > 0 ? Severity.HIGH : Severity.MEDIUM,
                            "Keyboard pihak ketiga aktif",
                            "Keyboard bisa membaca semua yang Anda ketik: kata sandi, pesan WhatsApp, dan nomor "
                                    + "kartu. Keyboard pihak ketiga tidak selalu jahat, tetapi ini permukaan serangan "
                                    + "yang besar bila bukan Anda yang memasangnya.",
                            Pkg.label(pm, pkg) + " (" + pkg + ")"
                                    + (sensitive > 0 ? "\nKeyboard ini juga memegang izin sensitif." : ""),
                            "Pastikan Anda mengenal keyboard ini. Ganti ke keyboard bawaan bila ragu."));
                }
            }
        } catch (Throwable ignored) {
        }

        // --- overlays and usage access ---------------------------------------
        List<String> overlays = new ArrayList<String>();
        List<String> usage = new ArrayList<String>();
        AppOpsManager ops = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
        if (ops != null) {
            try {
                for (PackageInfo pi : pm.getInstalledPackages(0)) {
                    if (pi == null || pi.applicationInfo == null) continue;
                    if ((pi.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                    String pkg = pi.packageName;
                    int surveillance = Perms.grantedCount(context, pkg, Perms.SURVEILLANCE);
                    if (checkOp(ops, "android:system_alert_window", pi.applicationInfo.uid, pkg)
                            == AppOpsManager.MODE_ALLOWED) {
                        if (surveillance > 0) {
                            overlays.add(Pkg.label(pm, pkg) + " (" + pkg + ") — " + surveillance + " izin sensitif");
                        }
                    }
                    if (checkOp(ops, "android:get_usage_stats", pi.applicationInfo.uid, pkg)
                            == AppOpsManager.MODE_ALLOWED) {
                        if (surveillance > 0) {
                            usage.add(Pkg.label(pm, pkg) + " (" + pkg + ") — " + surveillance + " izin sensitif");
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        if (!overlays.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Aplikasi bisa menggambar di atas aplikasi lain sekaligus punya izin sensitif",
                    "Overlay dipakai untuk membuat layar login palsu di atas aplikasi bank atau menampilkan "
                            + "tombol palsu. Digabung izin sensitif, kombinasinya sangat berbahaya.",
                    Texts.bullets(overlays, 10),
                    "Cabut izin 'tampil di atas aplikasi lain' untuk aplikasi yang tidak Anda percaya."));
        }

        if (!usage.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Aplikasi memiliki akses riwayat penggunaan",
                    "Akses ini memperlihatkan aplikasi apa saja yang Anda buka dan kapan — pola hidup yang "
                            + "cukup untuk profiling.",
                    Texts.bullets(usage, 10),
                    "Cabut akses penggunaan di Pengaturan › Aplikasi › Akses penggunaan."));
        }

        String note = notes.isEmpty() ? "Tidak ada handler khusus yang terdeteksi." : join(notes);
        return CheckResult.run(name(), note, findings);
    }

    private static int checkOp(AppOpsManager ops, String op, int uid, String pkg) {
        try {
            return ops.checkOpNoThrow(op, uid, pkg);
        } catch (Throwable t) {
            return AppOpsManager.MODE_DEFAULT;
        }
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
