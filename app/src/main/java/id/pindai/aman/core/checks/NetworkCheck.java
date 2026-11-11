package id.pindai.aman.core.checks;

import android.content.ContentResolver;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.List;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Severity;

/** VPN tunnels and system proxies can intercept everything, for good or for bad. */
public final class NetworkCheck implements Check {

    @Override
    public String name() {
        return "Jaringan (VPN/proxy)";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        List<Finding> findings = new ArrayList<Finding>();
        List<String> notes = new ArrayList<String>();

        try {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    notes.add("VPN aktif");
                    findings.add(new Finding(Severity.MEDIUM,
                            "Trafik saat ini melewati VPN",
                            "Ada VPN aktif di perangkat ini. VPN yang sah melindungi privasi, tetapi VPN yang "
                                    + "tidak Anda pasang sendiri berarti seluruh trafik Anda dapat dibaca pihak lain.",
                            "Transport jaringan aktif: VPN",
                            "Pastikan Anda mengenal aplikasi VPN-nya. Jika bukan Anda yang memasang, cabut "
                                    + "izin VPN-nya di Pengaturan › Jaringan › VPN."));
                }
            }
        } catch (Throwable ignored) {
        }

        ContentResolver cr = context.getContentResolver();
        try {
            String alwaysOn = Settings.Secure.getString(cr, "always_on_vpn_app");
            if (alwaysOn != null && !alwaysOn.trim().isEmpty()) {
                notes.add("always-on VPN: " + alwaysOn);
                findings.add(new Finding(Severity.MEDIUM,
                        "VPN selalu-aktif dikonfigurasi",
                        "Ada aplikasi yang dipaksa selalu memakai VPN, bahkan sebelum Anda membuka aplikasi lain.",
                        "always_on_vpn_app = " + alwaysOn,
                        "Periksa di Pengaturan › Jaringan › VPN apakah ini aplikasi yang Anda percaya."));
            }
        } catch (Throwable ignored) {
        }

        try {
            String proxy = Settings.Global.getString(cr, "http_proxy");
            String sysProxy = System.getProperty("http.proxyHost");
            if ((proxy != null && !proxy.trim().isEmpty() && !"null".equals(proxy))
                    || (sysProxy != null && !sysProxy.trim().isEmpty())) {
                notes.add("proxy: " + (proxy == null ? sysProxy : proxy));
                findings.add(new Finding(Severity.MEDIUM,
                        "Proxy global dikonfigurasi",
                        "Lalu lintas HTTP diarahkan lewat proxy. Proxy bisa dipakai untuk menyadap isi koneksi.",
                        "http_proxy = " + (proxy == null ? sysProxy : proxy),
                        "Hapus proxy di pengaturan Wi-Fi/jaringan jika Anda tidak memasangnya sendiri."));
            }
        } catch (Throwable ignored) {
        }

        String note = notes.isEmpty() ? "Tidak ada VPN atau proxy aktif." : join(notes);
        return CheckResult.run(name(), note, findings);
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
