package id.pindai.aman;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.ScanReport;
import id.pindai.aman.core.Scanner;
import id.pindai.aman.core.Severity;
import id.pindai.aman.ui.GuideText;
import id.pindai.aman.ui.SettingsShortcutsActivity;
import id.pindai.aman.ui.Ui;

/** Single-activity UI: dashboard, findings, guide and about. */
public class MainActivity extends Activity {

    private static final int TAB_HOME = 0;
    private static final int TAB_FINDINGS = 1;
    private static final int TAB_GUIDE = 2;
    private static final int TAB_ABOUT = 3;

    private static final int REQ_SMS = 1001;

    private final Handler ui = new Handler(Looper.getMainLooper());

    private LinearLayout content;
    private ScrollView scroll;
    private final TextView[] tabs = new TextView[4];

    private ScanReport report;
    private boolean scanning;
    private int tab = TAB_HOME;

    private ProgressBar scanBar;
    private TextView scanLabel;

    private IocStore iocStore;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        iocStore = IocStore.load(this);
        buildChrome();
        showTab(TAB_HOME);
    }

    // ---------------------------------------------------------------- chrome

    private void buildChrome() {
        LinearLayout root = Ui.column(this);
        root.setBackgroundColor(Ui.BG);
        setContentView(root);

        LinearLayout header = Ui.row(this);
        header.setPadding(dp(20), dp(16), dp(20), dp(8));
        LinearLayout titles = Ui.column(this);
        titles.addView(Ui.text(this, "Pindai Aman", 21, Ui.TEXT, true));
        titles.addView(Ui.text(this, "Pemeriksa indikator spyware · tanpa internet", 11.5f, Ui.MUTED, false));
        header.addView(titles, new LinearLayout.LayoutParams(0, Ui.WRAP, 1f));
        header.addView(Ui.badge(this, "Offline", Ui.ACCENT), new LinearLayout.LayoutParams(Ui.WRAP, Ui.WRAP));
        root.addView(header);

        scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        content = Ui.column(this);
        int pad = dp(16);
        content.setPadding(pad, dp(6), pad, dp(20));
        scroll.addView(content, new LinearLayout.LayoutParams(Ui.MATCH, Ui.WRAP));
        root.addView(scroll, new LinearLayout.LayoutParams(Ui.MATCH, 0, 1f));

        root.addView(buildNav());
    }

    private View buildNav() {
        LinearLayout nav = Ui.row(this);
        nav.setBackgroundColor(Ui.SURFACE);
        nav.setPadding(dp(6), dp(6), dp(6), dp(6));

        String[] labels = {"Beranda", "Temuan", "Panduan", "Tentang"};
        for (int i = 0; i < labels.length; i++) {
            final int index = i;
            TextView item = Ui.text(this, labels[i], 12, Ui.MUTED, false);
            item.setGravity(Gravity.CENTER);
            item.setPadding(0, dp(10), 0, dp(10));
            item.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (scanning) {
                        toast("Pemindaian sedang berjalan");
                        return;
                    }
                    showTab(index);
                }
            });
            nav.addView(item, new LinearLayout.LayoutParams(0, Ui.WRAP, 1f));
            tabs[i] = item;
        }
        return nav;
    }

    private void updateTabs() {
        for (int i = 0; i < tabs.length; i++) {
            if (tabs[i] == null) continue;
            boolean active = i == tab;
            tabs[i].setTextColor(active ? Ui.ACCENT : Ui.MUTED);
            tabs[i].setTypeface(active ? android.graphics.Typeface.DEFAULT_BOLD
                    : android.graphics.Typeface.DEFAULT);
        }
    }

    private void showTab(int index) {
        tab = index;
        updateTabs();
        content.removeAllViews();
        if (index == TAB_HOME) {
            populateHome();
        } else if (index == TAB_FINDINGS) {
            populateFindings();
        } else if (index == TAB_GUIDE) {
            populateGuide();
        } else {
            populateAbout();
        }
        scroll.post(new Runnable() {
            @Override
            public void run() {
                scroll.fullScroll(View.FOCUS_UP);
            }
        });
    }

    // ------------------------------------------------------------------ home

    private void populateHome() {
        Severity verdict = report == null ? null : report.verdict();
        int color;
        String title;
        String subtitle;
        String badge;
        if (report == null) {
            color = Ui.ACCENT;
            badge = "Belum dipindai";
            title = "Mulai dari sini";
            subtitle = "Sembilan pemeriksaan lokal: aplikasi, aksesibilitas, admin perangkat, integritas "
                    + "sistem, jaringan, pengaturan, dan tautan SMS.";
        } else if (verdict == Severity.HIGH) {
            color = Ui.HIGH;
            badge = "Risiko tinggi";
            title = "Ada indikator serius";
            subtitle = report.summaryLine() + " · " + report.timestampLabel();
        } else if (verdict == Severity.MEDIUM) {
            color = Ui.MEDIUM;
            badge = "Perlu diperiksa";
            title = "Ada yang perlu ditinjau";
            subtitle = report.summaryLine() + " · " + report.timestampLabel();
        } else if (verdict == Severity.LOW) {
            color = Ui.LOW;
            badge = "Risiko rendah";
            title = "Hanya temuan ringan";
            subtitle = report.summaryLine() + " · " + report.timestampLabel();
        } else {
            color = Ui.OK;
            badge = "Tidak ada indikator";
            title = "Tidak ada indikator publik";
            subtitle = report.summaryLine() + " · " + report.timestampLabel();
        }

        Ui.addCard(content,
                Ui.badgeRow(this, badge, color),
                Ui.text(this, title, 23, Ui.TEXT, true),
                Ui.text(this, subtitle, 13, Ui.MUTED, false));

        if (report != null && report.incomplete()) {
            Ui.addCard(content,
                    Ui.badgeRow(this, "Belum lengkap", Ui.MEDIUM),
                    Ui.text(this, report.notRunChecks() + " pemeriksaan tidak dapat dijalankan",
                            15, Ui.TEXT, true),
                    Ui.text(this, "Biasanya karena izin belum diberikan. Hasil tanpa pemeriksaan penuh "
                            + "tidak boleh dianggap bersih.", 13, Ui.MUTED, false));
        }

        LinearLayout actions = Ui.column(this);
        actions.addView(Ui.button(this,
                report == null ? "Mulai pemindaian" : "Pindai ulang", true,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startScan();
                    }
                }), new LinearLayout.LayoutParams(Ui.MATCH, Ui.WRAP));
        if (report != null) {
            TextView findings = Ui.button(this, "Lihat " + report.problems().size() + " temuan", false,
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            showTab(TAB_FINDINGS);
                        }
                    });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(Ui.MATCH, Ui.WRAP);
            lp.topMargin = dp(8);
            actions.addView(findings, lp);
        }
        Ui.addCard(content, actions);

        if (!hasSmsPermission()) {
            Ui.addCard(content,
                    Ui.badgeRow(this, "Opsional", Ui.MEDIUM),
                    Ui.text(this, "Pemindaian tautan SMS belum aktif", 15, Ui.TEXT, true),
                    Ui.text(this, "Dengan izin membaca SMS, aplikasi mencocokkan tautan di kotak masuk dengan "
                            + "daftar domain spyware yang dipublikasikan. Isi pesan tidak pernah dikirim keluar.",
                            13, Ui.MUTED, false),
                    Ui.button(this, "Izinkan akses SMS", false, new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            requestSms();
                        }
                    }));
        }

        Ui.addCard(content,
                Ui.text(this, "Pemeriksaan manual", 15, Ui.TEXT, true),
                Ui.text(this, "Beberapa hal (aksesibilitas, sertifikat pengguna, VPN) lebih cepat diperiksa "
                        + "langsung di pengaturan sistem.", 13, Ui.MUTED, false),
                Ui.button(this, "Buka daftar pemeriksaan", false, new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startActivity(new Intent(MainActivity.this, SettingsShortcutsActivity.class));
                    }
                }));

        Ui.addCard(content,
                Ui.badgeRow(this, "Privasi", Ui.ACCENT),
                Ui.text(this, "Tidak ada data yang keluar dari HP ini", 15, Ui.TEXT, true),
                Ui.text(this, "Aplikasi ini tidak meminta izin INTERNET sama sekali. " + iocStore.domainCount()
                        + " domain dan " + iocStore.packageCount() + " nama package indikator dibundel di dalam "
                        + "aplikasi dan dicocokkan secara lokal.", 13, Ui.MUTED, false));

        Ui.addCard(content,
                Ui.text(this, "Baca ini sebelum percaya hasilnya", 15, Ui.TEXT, true),
                Ui.text(this, "Tidak ada temuan bukan berarti bebas spyware. Spyware kelas Pegasus dirancang "
                        + "agar tidak meninggalkan jejak yang bisa dilihat aplikasi tanpa root. Verifikasi "
                        + "menyeluruh ada di tab Panduan (AndroidQF + MVT).", 13, Ui.MUTED, false));
    }

    private void startScan() {
        if (scanning) return;
        scanning = true;
        tab = TAB_HOME;
        updateTabs();
        content.removeAllViews();

        scanLabel = Ui.text(this, "Menyiapkan pemeriksaan…", 16, Ui.TEXT, true);
        scanBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        scanBar.setMax(100);
        scanBar.setProgress(0);

        Ui.addCard(content,
                Ui.badgeRow(this, "Berjalan", Ui.ACCENT),
                scanLabel,
                scanBar);

        content.addView(Ui.text(this,
                "Semua pemeriksaan berjalan lokal dan biasanya selesai di bawah 10 detik.",
                12, Ui.MUTED, false));

        new Scanner(this).start(new Scanner.Listener() {
            @Override
            public void onProgress(int done, int total, String label) {
                if (scanLabel != null) {
                    int current = Math.min(done + 1, total);
                    scanLabel.setText("Memeriksa " + current + "/" + total + " · " + label);
                }
                if (scanBar != null) {
                    scanBar.setProgress(total == 0 ? 0 : Math.round(done * 100f / total));
                }
            }

            @Override
            public void onFinished(final ScanReport result) {
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        report = result;
                        scanning = false;
                        toast("Pemindaian selesai");
                        showTab(TAB_FINDINGS);
                    }
                });
            }
        });
    }

    // -------------------------------------------------------------- findings

    private void populateFindings() {
        if (report == null) {
            Ui.addCard(content,
                    Ui.badgeRow(this, "Kosong", Ui.MUTED),
                    Ui.text(this, "Belum ada hasil", 18, Ui.TEXT, true),
                    Ui.text(this, "Jalankan pemindaian dari tab Beranda.", 13, Ui.MUTED, false));
            return;
        }

        List<Finding> problems = report.problems();
        if (problems.isEmpty()) {
            Ui.addCard(content,
                    Ui.badgeRow(this, "Tidak ada indikator", Ui.OK),
                    Ui.text(this, "Tidak ada indikator publik yang cocok", 18, Ui.TEXT, true),
                    Ui.text(this, report.timestampLabel() + " · " + report.cleanChecks()
                            + " pemeriksaan bersih", 13, Ui.MUTED, false),
                    Ui.text(this, "Ini hasil yang baik, tetapi bukan jaminan. Lihat tab Panduan untuk "
                            + "verifikasi forensik.", 13, Ui.MUTED, false));
        } else {
            Ui.addCard(content,
                    Ui.badgeRow(this, "Ringkasan", Ui.MUTED),
                    Ui.text(this, problems.size() + " temuan", 20, Ui.TEXT, true),
                    Ui.text(this, report.summaryLine(), 13, Ui.MUTED, false));

            for (Finding f : problems) {
                int color = colorFor(f.severity);
                LinearLayout body = Ui.column(this);
                body.addView(Ui.badgeRow(this, f.severity.label, color));
                TextView title = Ui.text(this, f.title, 16, Ui.TEXT, true);
                title.setPadding(0, dp(8), 0, 0);
                body.addView(title);
                if (!f.detail.isEmpty()) {
                    TextView detail = Ui.text(this, f.detail, 13, Ui.MUTED, false);
                    detail.setPadding(0, dp(8), 0, 0);
                    body.addView(detail);
                }
                if (!f.evidence.isEmpty()) {
                    TextView evidence = Ui.mono(this, f.evidence);
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(Ui.MATCH, Ui.WRAP);
                    lp.topMargin = dp(10);
                    body.addView(evidence, lp);
                }
                if (!f.advice.isEmpty()) {
                    TextView advice = Ui.text(this, "Saran: " + f.advice, 13, Ui.ACCENT, false);
                    advice.setPadding(0, dp(10), 0, 0);
                    body.addView(advice);
                }
                Ui.addCard(content, body);
            }
        }

        if (report.cleanChecks() > 0) {
            StringBuilder sb = new StringBuilder();
            for (CheckResult r : report.results) {
                if (r.status != CheckResult.Status.RUN || !r.findings.isEmpty()) continue;
                if (sb.length() > 0) sb.append('\n');
                sb.append("• ").append(r.name);
                if (!r.note.isEmpty()) sb.append(" — ").append(r.note);
            }
            Ui.addCard(content,
                    Ui.badgeRow(this, "Bersih", Ui.OK),
                    Ui.text(this, report.cleanChecks() + " pemeriksaan tanpa indikator", 15, Ui.TEXT, true),
                    Ui.text(this, sb.toString(), 12, Ui.MUTED, false));
        }

        if (report.notRunChecks() > 0) {
            StringBuilder sb = new StringBuilder();
            for (CheckResult r : report.results) {
                if (r.status == CheckResult.Status.RUN) continue;
                if (sb.length() > 0) sb.append('\n');
                sb.append("• ").append(r.name).append(" — ").append(r.note);
            }
            Ui.addCard(content,
                    Ui.badgeRow(this, "Tidak diperiksa", Ui.MEDIUM),
                    Ui.text(this, report.notRunChecks() + " pemeriksaan tidak berjalan", 15, Ui.TEXT, true),
                    Ui.text(this, sb.toString(), 12, Ui.MUTED, false));
        }

        Ui.addCard(content,
                Ui.text(this, "Laporan", 15, Ui.TEXT, true),
                Ui.text(this, "Simpan atau bagikan hasil sebagai teks biasa untuk konsultasi dengan "
                        + "pendamping keamanan. Laporan tidak memuat isi pesan.", 13, Ui.MUTED, false),
                Ui.button(this, "Bagikan laporan", true, new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        shareReport();
                    }
                }),
                Ui.button(this, "Simpan ke berkas", false, new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        saveReport();
                    }
                }));
    }

    private int colorFor(Severity severity) {
        if (severity == Severity.HIGH) return Ui.HIGH;
        if (severity == Severity.MEDIUM) return Ui.MEDIUM;
        if (severity == Severity.LOW) return Ui.LOW;
        return Ui.INFO;
    }

    // ----------------------------------------------------------------- guide

    private void populateGuide() {
        Ui.addCard(content,
                Ui.text(this, "Rencana bertahap", 20, Ui.TEXT, true),
                Ui.text(this, "Urutannya penting: amankan akun, simpan bukti, baru bersihkan perangkat. "
                        + "Melakukan reset lebih dulu bisa menghapus bukti yang Anda butuhkan.",
                        13, Ui.MUTED, false));

        content.addView(Ui.section(this, "Lakukan sekarang"));
        for (String[] item : GuideText.SEKARANG) {
            Ui.addCard(content, Ui.text(this, item[0], 15, Ui.TEXT, true), body(item[1]));
        }

        content.addView(Ui.section(this, "Verifikasi mendalam (MVT + AndroidQF)"));
        for (String[] item : GuideText.MVT) {
            String body = item[1];
            if (item.length > 2 && item[2].startsWith("$ ")) {
                Ui.addCard(content, Ui.text(this, item[0], 15, Ui.TEXT, true), body(body),
                        Ui.mono(this, item[2]));
            } else {
                Ui.addCard(content, Ui.text(this, item[0], 15, Ui.TEXT, true), body(body));
            }
        }

        content.addView(Ui.section(this, "Dapatkan bantuan"));
        for (String[] item : GuideText.BANTUAN) {
            Ui.addCard(content, Ui.text(this, item[0], 15, Ui.TEXT, true), body(item[1]));
        }

        content.addView(Ui.section(this, "Yang sebaiknya dihindari"));
        for (String[] item : GuideText.HINDARI) {
            Ui.addCard(content, Ui.text(this, item[0], 15, Ui.TEXT, true), body(item[1]));
        }

        Ui.addCard(content,
                Ui.button(this, "Buka pemeriksaan manual", false, new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startActivity(new Intent(MainActivity.this, SettingsShortcutsActivity.class));
                    }
                }));
    }

    private TextView body(String value) {
        if (value.startsWith("$ ")) return Ui.mono(this, value);
        return Ui.text(this, value, 13, Ui.MUTED, false);
    }

    // ----------------------------------------------------------------- about

    private void populateAbout() {
        Ui.addCard(content,
                Ui.text(this, "Pindai Aman 1.0", 20, Ui.TEXT, true),
                Ui.text(this, "Pemeriksa indikator spyware untuk Android. Dibuat untuk pemeriksaan diri "
                        + "pada perangkat sendiri.", 13, Ui.MUTED, false));

        Ui.addCard(content,
                Ui.text(this, "Yang diperiksa", 15, Ui.TEXT, true),
                Ui.text(this,
                        "• Nama package yang cocok dengan indikator kampanye dan stalkerware\n"
                                + "• Aplikasi tanpa ikon dan aplikasi sideload dengan izin sensitif\n"
                                + "• Kombinasi izin berpola pengawasan (SMS, mikrofon, kamera, lokasi)\n"
                                + "• Layanan aksesibilitas dan akses notifikasi pihak ketiga\n"
                                + "• Admin perangkat, Device Owner, profil kerja\n"
                                + "• Root, status verified boot, SELinux, build non-rilis, properti sistem\n"
                                + "• VPN, proxy, ADB, verifikasi aplikasi, lokasi palsu\n"
                                + "• Tautan di SMS terhadap " + iocStore.domainCount() + " domain indikator",
                        13, Ui.MUTED, false));

        Ui.addCard(content,
                Ui.text(this, "Batasan yang harus Anda tahu", 15, Ui.TEXT, true),
                Ui.text(this, "• Tidak punya akses root, jadi tidak bisa membaca /data, memori, atau proses\n"
                                + "• Tidak mendeteksi serangan zero-click terbaru yang belum punya indikator publik\n"
                                + "• Tidak bisa memastikan perangkat bersih — hanya melaporkan kecocokan\n"
                                + "• Bisa salah tuduh: aplikasi sah kadang memakai nama package generik\n"
                                + "• Aplikasi yang bisa menyembunyikan diri dari daftar package tidak akan terlihat",
                        13, Ui.MUTED, false));

        Ui.addCard(content,
                Ui.text(this, "Privasi", 15, Ui.TEXT, true),
                Ui.text(this, "Tanpa izin INTERNET, tanpa telemetri, tanpa iklan, tanpa akun. Semua data "
                        + "indikator dibundel di dalam APK dan dibaca dari penyimpanan aplikasi.", 13, Ui.MUTED, false));

        Ui.addCard(content,
                Ui.text(this, "Sumber indikator", 15, Ui.TEXT, true),
                Ui.mono(this,
                        "Amnesty International Security Lab\n"
                                + "• 2021-07-18 NSO Pegasus\n"
                                + "• 2021-12-16 Cytrox Predator\n"
                                + "• 2023-03-29 Android campaign\n"
                                + "• 2024-12-16 Serbia NoviSpy\n"
                                + "MVT / AndroidQF (mvt-project)\n"
                                + "stalkerware-indicators (AssoEchap)"),
                Ui.text(this, "Indikator publik selalu tertinggal dari kampanye terbaru. Perbarui berkala "
                        + "dengan menjalankan tools/build_iocs.sh lalu membangun ulang aplikasi.", 12, Ui.MUTED, false));
    }

    // ------------------------------------------------------------- utilities

    private boolean hasSmsPermission() {
        return checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED;
    }

    private void requestSms() {
        try {
            requestPermissions(new String[]{Manifest.permission.READ_SMS}, REQ_SMS);
        } catch (Throwable t) {
            toast("Permintaan izin gagal");
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_SMS) {
            boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            toast(granted ? "Izin SMS diberikan. Jalankan pemindaian." : "Izin SMS ditolak. Pemindaian SMS dilewati.");
            showTab(TAB_HOME);
        }
    }

    private void shareReport() {
        if (report == null) return;
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/plain");
            intent.putExtra(Intent.EXTRA_SUBJECT, "Laporan Pindai Aman");
            intent.putExtra(Intent.EXTRA_TEXT, report.toText());
            startActivity(Intent.createChooser(intent, "Bagikan laporan"));
        } catch (Throwable t) {
            toast("Tidak ada aplikasi untuk berbagi laporan");
        }
    }

    private void saveReport() {
        if (report == null) return;
        FileWriter writer = null;
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            String name = "laporan-pindai-"
                    + new SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(new Date()) + ".txt";
            File file = new File(dir, name);
            writer = new FileWriter(file);
            writer.write(report.toText());
            toast("Tersimpan: " + file.getAbsolutePath());
        } catch (Throwable t) {
            toast("Gagal menyimpan: " + t.getClass().getSimpleName());
        } finally {
            if (writer != null) {
                try {
                    writer.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    private int dp(int value) {
        return Ui.dp(this, value);
    }

    @Override
    public void onBackPressed() {
        if (tab != TAB_HOME && !scanning) {
            showTab(TAB_HOME);
        } else {
            super.onBackPressed();
        }
    }
}
