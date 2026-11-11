package id.pindai.aman.ui;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/** Shortcuts into the system screens the on-device scan cannot read by itself. */
public class SettingsShortcutsActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = Ui.column(this);
        root.setBackgroundColor(Ui.BG);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout content = Ui.column(this);
        int pad = Ui.dp(this, 16);
        content.setPadding(pad, Ui.dp(this, 18), pad, Ui.dp(this, 24));
        scroll.addView(content, new LinearLayout.LayoutParams(Ui.MATCH, Ui.WRAP));
        root.addView(scroll, new LinearLayout.LayoutParams(Ui.MATCH, Ui.MATCH, 1f));
        setContentView(root);

        TextView back = Ui.text(this, "← Kembali", 14, Ui.ACCENT, true);
        back.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 12));
        back.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        content.addView(back);

        content.addView(Ui.text(this, "Pemeriksaan manual", 22, Ui.TEXT, true));
        content.addView(Ui.text(this,
                "Beberapa hal tidak bisa dibaca aplikasi tanpa root. Buka layar pengaturan berikut dan periksa "
                        + "sendiri. Nama menu bisa sedikit berbeda antar merek HP.",
                13, Ui.MUTED, false));

        shortcut(content, "Aksesibilitas",
                "Layanan yang bisa membaca seluruh layar. Matikan yang tidak Anda kenal.",
                Settings.ACTION_ACCESSIBILITY_SETTINGS);
        shortcut(content, "Akses notifikasi",
                "Aplikasi yang bisa membaca semua notifikasi, termasuk kode OTP.",
                "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS");
        shortcut(content, "Admin perangkat",
                "Aplikasi dengan hak mengunci atau menghapus data perangkat.",
                "android.settings.DEVICE_ADMIN_SETTINGS");
        shortcut(content, "VPN",
                "VPN aktif atau selalu-aktif yang bisa mengalihkan seluruh trafik.",
                Settings.ACTION_VPN_SETTINGS);
        shortcut(content, "Sertifikat tepercaya",
                "Buka tab 'Pengguna'. Sertifikat yang tidak Anda pasang bisa dipakai menyadap HTTPS.",
                Settings.ACTION_SECURITY_SETTINGS);
        shortcut(content, "Opsi pengembang",
                "Matikan USB debugging setelah selesai dan cabut izin komputer lama.",
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS);
        shortcut(content, "Aplikasi terpasang",
                "Bandingkan dengan aplikasi yang Anda kenal; cek yang tidak punya ikon.",
                Settings.ACTION_APPLICATION_SETTINGS);
    }

    private void shortcut(LinearLayout parent, String title, String subtitle, final String action) {
        Ui.addCard(parent,
                Ui.text(this, title, 15, Ui.TEXT, true),
                Ui.text(this, subtitle, 12, Ui.MUTED, false),
                Ui.button(this, "Buka pengaturan", false, new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        open(action);
                    }
                }));
    }

    private void open(String action) {
        try {
            startActivity(new Intent(action));
        } catch (Throwable t) {
            Toast.makeText(this, "Menu ini tidak tersedia di perangkat Anda", Toast.LENGTH_SHORT).show();
        }
    }
}
