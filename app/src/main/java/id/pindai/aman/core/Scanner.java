package id.pindai.aman.core;

import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import id.pindai.aman.core.checks.AccessibilityCheck;
import id.pindai.aman.core.checks.ApkFingerprintCheck;
import id.pindai.aman.core.checks.AppInventoryCheck;
import id.pindai.aman.core.checks.DefaultHandlerCheck;
import id.pindai.aman.core.checks.DeviceAdminCheck;
import id.pindai.aman.core.checks.MdmCheck;
import id.pindai.aman.core.checks.NetworkCheck;
import id.pindai.aman.core.checks.NotificationAccessCheck;
import id.pindai.aman.core.checks.RiskySettingsCheck;
import id.pindai.aman.core.checks.SmsIocCheck;
import id.pindai.aman.core.checks.SystemIntegrityCheck;
import id.pindai.aman.core.checks.WhatsAppCheck;

/** Runs every check on a background thread and reports back on the main thread. */
public final class Scanner {

    public interface Listener {
        void onProgress(int done, int total, String label);

        void onFinished(ScanReport report);
    }

    private final Context app;
    private final Handler main = new Handler(Looper.getMainLooper());

    public Scanner(Context context) {
        this.app = context.getApplicationContext();
    }

    private List<Check> checks() {
        return Arrays.<Check>asList(
                new AppInventoryCheck(),
                new ApkFingerprintCheck(),
                new AccessibilityCheck(),
                new NotificationAccessCheck(),
                new DeviceAdminCheck(),
                new MdmCheck(),
                new DefaultHandlerCheck(),
                new WhatsAppCheck(),
                new SystemIntegrityCheck(),
                new NetworkCheck(),
                new RiskySettingsCheck(),
                new SmsIocCheck());
    }

    public void start(final Listener listener) {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                execute(listener);
            }
        }, "pindai-scan");
        thread.setDaemon(true);
        thread.start();
    }

    private void execute(final Listener listener) {
        final long started = System.currentTimeMillis();
        final IocStore iocs = IocStore.load(app);
        final List<Check> all = checks();
        final List<CheckResult> results = new ArrayList<CheckResult>();

        for (int i = 0; i < all.size(); i++) {
            final Check check = all.get(i);
            final int index = i;
            main.post(new Runnable() {
                @Override
                public void run() {
                    listener.onProgress(index, all.size(), check.name());
                }
            });

            CheckResult result;
            try {
                result = check.run(app, iocs);
                if (result == null) {
                    result = CheckResult.error(check.name(), new IllegalStateException("hasil kosong"));
                }
            } catch (Throwable t) {
                result = CheckResult.error(check.name(), t);
            }
            results.add(result);
        }

        final String device = Build.MANUFACTURER + " " + Build.MODEL + " · Android " + Build.VERSION.RELEASE;
        final ScanReport report = new ScanReport(
                results, started, System.currentTimeMillis(), device,
                iocs.domainCount(), iocs.packageCount());

        main.post(new Runnable() {
            @Override
            public void run() {
                listener.onProgress(all.size(), all.size(), "Menyusun laporan");
                listener.onFinished(report);
            }
        });
    }
}
