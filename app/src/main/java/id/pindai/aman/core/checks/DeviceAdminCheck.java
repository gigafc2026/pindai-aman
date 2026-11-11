package id.pindai.aman.core.checks;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.List;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Pkg;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/** Active device administrators can wipe, lock and silently change device policy. */
public final class DeviceAdminCheck implements Check {

    @Override
    public String name() {
        return "Admin perangkat";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        DevicePolicyManager dpm;
        try {
            dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }
        if (dpm == null) {
            return CheckResult.skipped(name(), "Layanan kebijakan perangkat tidak tersedia.");
        }

        List<ComponentName> admins;
        try {
            admins = dpm.getActiveAdmins();
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }

        if (admins == null || admins.isEmpty()) {
            return CheckResult.run(name(), "Tidak ada admin perangkat yang aktif.", null);
        }

        PackageManager pm = context.getPackageManager();
        List<Finding> findings = new ArrayList<Finding>();
        List<String> thirdParty = new ArrayList<String>();
        int total = 0;

        for (ComponentName admin : admins) {
            if (admin == null) continue;
            total++;
            String pkg = admin.getPackageName();
            if (Pkg.isSystem(pm, pkg)) continue;

            String label = Pkg.label(pm, pkg);
            IocStore.PkgIoc hit = iocs.packageHit(pkg);
            if (hit != null) {
                findings.add(new Finding(Severity.HIGH,
                        "Admin perangkat cocok dengan IOC spyware",
                        "Package " + pkg + " adalah admin perangkat aktif dan namanya tercantum dalam "
                                + "indikator publik (" + hit.campaign + ").",
                        label + " (" + pkg + ")",
                        "Cabut status admin di Pengaturan › Keamanan › Admin perangkat, lalu verifikasi "
                                + "dengan MVT sebelum reset."));
            }
            thirdParty.add(label + " (" + pkg + ")");
        }

        if (!thirdParty.isEmpty()) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Admin perangkat pihak ketiga aktif",
                    "Admin perangkat bisa mengunci, menghapus data, dan memaksa kebijakan tanpa konfirmasi "
                            + "lanjutan. Aplikasi biasa hampir tidak pernah membutuhkannya.",
                    Texts.bullets(thirdParty, 10),
                    "Cabut status admin untuk aplikasi yang tidak Anda percaya: Pengaturan › Keamanan › "
                            + "Admin perangkat."));
        }

        return CheckResult.run(name(), total + " admin aktif, " + thirdParty.size() + " pihak ketiga.", findings);
    }
}
