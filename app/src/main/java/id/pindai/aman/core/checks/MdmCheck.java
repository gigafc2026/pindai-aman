package id.pindai.aman.core.checks;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.os.UserHandle;
import android.os.UserManager;

import java.util.ArrayList;
import java.util.List;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Pkg;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/** Managed-device state: device owner, profile owner and work profiles can install apps silently. */
public final class MdmCheck implements Check {

    @Override
    public String name() {
        return "Manajemen perangkat (MDM)";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        List<Finding> findings = new ArrayList<Finding>();
        DevicePolicyManager dpm;
        try {
            dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }
        if (dpm == null) {
            return CheckResult.skipped(name(), "Layanan kebijakan perangkat tidak tersedia.");
        }

        // getDeviceOwnerComponentOnAnyUser() is not part of the public SDK, so walk the
        // active admins and ask which one holds device-owner status.
        String owner = null;
        try {
            List<ComponentName> currentAdmins = dpm.getActiveAdmins();
            if (currentAdmins != null) {
                for (ComponentName admin : currentAdmins) {
                    if (admin == null) continue;
                    if (dpm.isDeviceOwnerApp(admin.getPackageName())) {
                        owner = admin.flattenToString();
                        break;
                    }
                }
            }
            if (owner == null && dpm.isDeviceOwnerApp(context.getPackageName())) {
                owner = context.getPackageName();
            }
        } catch (Throwable ignored) {
        }

        if (owner != null) {
            findings.add(new Finding(Severity.HIGH,
                    "Perangkat memiliki Device Owner",
                    "Ada pengelola (MDM atau aplikasi lain) berstatus Device Owner. Pemegang status ini dapat "
                            + "memasang aplikasi tanpa konfirmasi, membaca kebijakan, dan mengunci perangkat. "
                            + "Pada HP pribadi status ini hampir selalu tidak sah.",
                    owner,
                    "Periksa siapa pemiliknya. Device Owner tidak bisa dicabut dari menu biasa; jika tidak "
                            + "Anda kenali, konsultasikan dengan SAFEnet atau Access Now sebelum reset."));
        }

        List<ComponentName> admins = null;
        try {
            admins = dpm.getActiveAdmins();
        } catch (Throwable ignored) {
        }
        List<String> profileOwners = new ArrayList<String>();
        if (admins != null) {
            for (ComponentName admin : admins) {
                if (admin == null) continue;
                String pkg = admin.getPackageName();
                try {
                    if (dpm.isProfileOwnerApp(pkg)) {
                        profileOwners.add(Pkg.label(context.getPackageManager(), pkg) + " (" + pkg + ")");
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        if (!profileOwners.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Ada Profile Owner pada perangkat",
                    "Profile Owner mengelola profil kerja atau profil terpisah dan dapat memasang aplikasi di "
                            + "dalamnya.",
                    Texts.bullets(profileOwners, 8),
                    "Jika Anda tidak memakai profil kerja untuk kantor, periksa asal profil tersebut."));
        }

        try {
            UserManager um = (UserManager) context.getSystemService(Context.USER_SERVICE);
            if (um != null) {
                List<UserHandle> profiles = um.getUserProfiles();
                if (profiles != null && profiles.size() > 1) {
                    findings.add(new Finding(Severity.INFO,
                            "Perangkat memiliki lebih dari satu profil pengguna",
                            "Ada " + profiles.size() + " profil (misalnya profil kerja atau tamu). Ini normal "
                                    + "pada banyak perangkat, tetapi juga dipakai untuk memisahkan aplikasi pemantau.",
                            "",
                            "Pastikan Anda mengenal setiap profil yang ada di Pengaturan › Pengguna."));
                }
            }
        } catch (Throwable ignored) {
        }

        String note = owner == null ? "Tidak ada Device Owner." : "Device Owner aktif.";
        return CheckResult.run(name(), note, findings);
    }
}
