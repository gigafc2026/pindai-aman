package id.pindai.aman.ui;

/** Indonesian guidance shown in the Panduan tab. Bodies starting with "$ " render as commands. */
public final class GuideText {

    private GuideText() {
    }

    public static final String[][] SEKARANG = {
            {
                    "1. Amankan akun, bukan hanya HP",
                    "Lakukan ini dari perangkat LAIN yang Anda anggap bersih (atau pinjam), karena HP yang "
                            + "dicurigai bisa membaca apa pun yang Anda ketik.\n\n"
                            + "• Ganti kata sandi email utama lebih dulu, lalu WhatsApp, lalu perbankan.\n"
                            + "• Aktifkan verifikasi dua langkah memakai aplikasi authenticator, bukan SMS."
            },
            {
                    "2. Putus semua sesi yang menempel",
                    "• Google: myaccount.google.com › Keamanan › Perangkat Anda — keluarkan yang tidak dikenal.\n"
                            + "• WhatsApp: Pengaturan › Perangkat tertaut — keluarkan semua yang tidak aktif dipakai.\n"
                            + "• Telegram: Pengaturan › Perangkat — akhiri sesi lain.\n"
                            + "• Email lain, Instagram, Facebook: cek sesi aktif dan kunci perangkat yang tidak dikenal."
            },
            {
                    "3. Simpan bukti sebelum membereskan",
                    "Jika ada temuan, jangan langsung hapus aplikasi atau pesan. Ambil tangkapan layar, catat "
                            + "nama package, dan simpan SMS mencurigakan. Bukti inilah yang dipakai peneliti untuk "
                            + "memastikan apakah benar ada infeksi."
            },
            {
                    "4. Backup yang aman",
                    "Salin foto, dokumen, dan kontak ke penyimpanan terpisah. JANGAN memulihkan backup aplikasi "
                            + "atau data sistem setelah reset: di situlah spyware ikut kembali."
            },
            {
                    "5. Reset pabrik bila indikator kuat",
                    "Reset pabrik menghapus hampir semua spyware tingkat aplikasi, tetapi tidak selalu "
                            + "menghapus implant tingkat sistem. Setelah reset, pasang hanya aplikasi dari Play "
                            + "Store dan jangan langsung login ke semua akun."
            }
    };

    public static final String[][] MVT = {
            {
                    "Kenapa perlu langkah ini",
                    "Aplikasi ini hanya melihat apa yang terlihat tanpa root. Verifikasi sebenarnya dilakukan "
                            + "dengan AndroidQF (pengambil data forensik) dan MVT (Mobile Verification Toolkit) "
                            + "buatan Amnesty International — alat yang sama yang dipakai jurnalis dan peneliti."
            },
            {
                    "1. Siapkan komputer dan kabel",
                    "Butuh komputer Windows/macOS/Linux dan kabel USB yang bagus. Pengambilan data bisa memakan "
                            + "waktu 10–30 menit dan menghasilkan salinan data sensitif: simpan foldernya di "
                            + "komputer yang Anda percaya."
            },
            {
                    "2. Aktifkan USB debugging di HP",
                    "Pengaturan › Tentang ponsel › ketuk 'Nomor bentukan' 7 kali, lalu Opsi pengembang › "
                            + "USB debugging. Setelah selesai, matikan kembali."
            },
            {
                    "3. Ambil data dengan AndroidQF",
                    "Unduh dari github.com/mvt-project/androidqf/releases (pilih sesuai sistem operasi), lalu "
                            + "jalankan di terminal. Saat HP bertanya 'Izinkan USB debugging?', centang selalu "
                            + "izinkan dan setujui.",
                    "$ androidqf"
            },
            {
                    "4. Pasang MVT",
                    "Cara paling mudah memakai pipx. Alternatif: python3 -m venv .venv lalu pip install mvt.",
                    "$ pipx install mvt"
            },
            {
                    "5. Analisis hasil pengambilan data",
                    "Arahkan MVT ke folder yang dibuat AndroidQF. Hasil JSON dan ringkasan akan muncul di "
                            + "folder hasil. Tambahkan --iocs berkas.stix2 untuk mencocokkan indikator kampanye "
                            + "tertentu, dan --virustotal bila Anda punya kunci API VirusTotal.",
                    "$ mvt-android check-androidqf --output hasil/ androidqf-2026xxxx-xxxxxx"
            },
            {
                    "6. Baca hasilnya dengan jujur",
                    "Tidak menemukan indikator BUKAN bukti perangkat bersih. Indikator publik selalu tertinggal "
                            + "dari spyware terbaru, dan implant kelas Pegasus dirancang agar tidak terlihat. "
                            + "Sebaliknya, satu kecocokan nama domain juga belum tentu infeksi."
            },
            {
                    "7. Kalau ada temuan",
                    "Jangan reset dulu. Simpan folder hasil dan hubungi peneliti atau organisasi digital rights. "
                            + "Bukti yang hilang tidak bisa dipulihkan."
            }
    };

    public static final String[][] BANTUAN = {
            {
                    "SAFEnet (Indonesia)",
                    "Jaringan organisasi masyarakat sipil untuk keamanan digital. Pendampingan untuk jurnalis, "
                            + "aktivis, dan korban pengawasan.\n\nsafenet.or.id"
            },
            {
                    "Access Now Digital Security Helpline",
                    "Bantuan darurat 24/7, gratis, dan rahasia, tersedia dalam banyak bahasa termasuk Indonesia.\n\n"
                            + "accessnow.org/help"
            },
            {
                    "Amnesty Security Lab",
                    "Laboratorium yang memublikasikan indikator Pegasus dan mengembangkan MVT. Menerima laporan "
                            + "dugaan pengawasan.\n\nsecuritylab.amnesty.org"
            }
    };

    public static final String[][] HINDARI = {
            {
                    "Jangan pasang 'anti-spyware' dari iklan",
                    "Aplikasi yang menjanjikan deteksi Pegasus dalam satu ketuk hampir selalu penipuan atau "
                            + "justru mengambil data Anda. Termasuk aplikasi ini: ia hanya memeriksa indikator, "
                            + "bukan membuktikan ada atau tidaknya infeksi."
            },
            {
                    "Jangan root HP untuk 'membersihkan'",
                    "Root justru membuka pintu baru dan membuat aplikasi jahat lebih mudah bersembunyi dari "
                            + "pemeriksaan."
            },
            {
                    "Jangan kirim data sembarangan",
                    "Jangan unggah tangkapan layar berisi nomor, kontak, atau isi pesan ke layanan yang tidak "
                            + "Anda percaya."
            }
    };
}
