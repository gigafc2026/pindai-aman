# Pindai Aman v1.1

Pemeriksa indikator spyware Android. Tetap **tanpa izin `INTERNET`** — semua pencocokan
indikator dilakukan di dalam perangkat.

Versi ini menjawab dua hal: pemeriksaan yang lebih dalam, dan penjelasan jujur tentang apa
yang **tidak** bisa dibuktikan oleh aplikasi mana pun tanpa root.

## Yang baru

**Pencocokan tingkat berkas dan kunci — bukan sekadar nama package**

- **3.232 hash SHA-256 APK** sampel spyware/stalkerware dibandingkan dengan setiap APK pihak
  ketiga di perangkat. Hash tidak bisa dipalsukan tanpa mengubah isi aplikasi.
- **653 hash sertifikat penandatangan** (650 SHA-1 stalkerware + 3 SHA-256 NoviSpy). Vendor
  sering mengganti nama package, tetapi jarang mengganti kunci tanda tangan.
- Hashing dibatasi 60 MB per APK dan ~350 MB per pemindaian, dan diurutkan agar aplikasi
  paling mencurigakan diperiksa lebih dulu.

**Titik intersepsi yang biasanya dipakai spyware**

- Penangan SMS default pihak ketiga (membaca semua OTP), aplikasi telepon default.
- Keyboard pihak ketiga yang aktif (melihat semua yang Anda ketik).
- Aplikasi overlay yang bisa menggambar di atas aplikasi bank, digabung izin sensitif.
- Aplikasi dengan akses riwayat penggunaan.

**Modul WhatsApp**

- Versi terpasang dibandingkan batas aman **CVE-2019-3568** (WhatsApp Android 2.19.134,
  WhatsApp Business 2.19.44).
- Deteksi WhatsApp yang tidak dipasang dari toko resmi dan klon/mod WhatsApp.
- Daftar aplikasi lain yang bisa membaca WhatsApp lewat aksesibilitas atau akses notifikasi.
- Aplikasi **tidak** bisa membaca basis data WhatsApp — itu butuh root atau backup tanpa
  enkripsi, dan aplikasi ini melaporkan batas itu apa adanya.

**Pemeriksaan aksesibilitas yang lebih dalam**

- Kapabilitas per layanan (termasuk kemampuan membaca isi layar).
- Status `isAccessibilityTool` (Android 12+): layanan yang tidak menyatakan dirinya sebagai
  alat aksesibilitas tetapi bisa membaca layar adalah tanda bahaya kuat.

**Izin yang benar-benar diberikan**

Kombinasi izin sekarang memakai izin yang **granted**, bukan yang sekadar diminta di manifest.
Ditambah: deteksi lokasi pemasangan APK yang tidak biasa dan aplikasi berizin sensitif yang
dipasang berdekatan waktunya.

**Ekspor JSON untuk analis**

Tombol "Ekspor JSON" menghasilkan inventaris lengkap (package, versi, installer, waktu pasang,
sourceDir, hash APK, hash sertifikat, izin diberikan) plus seluruh temuan. Berguna untuk
dibandingkan dengan hasil akuisisi AndroidQF/MVT.

## Kenapa aplikasi ini tidak bisa menyatakan perangkat bersih

Pegasus di Android bukan aplikasi biasa. Mei 2019 WhatsApp mengumumkan **CVE-2019-3568**:
buffer overflow di tumpukan panggilan (VOIP) yang memungkinkan penanaman Pegasus lewat
panggilan WhatsApp yang **tidak perlu dijawab**, dan panggilan itu sering dihapus dari riwayat.
Dokumen pengadilan WhatsApp (dilaporkan 2024) menunjukkan NSO juga memakai jalur WhatsApp lain
("Erised") yang baru netral setelah Mei 2020.

Laporan Amnesty International (2026) menyebut bahwa sepanjang 2018–2020, vektor zero-click
untuk Android **hanya** lewat WhatsApp.

Konsekuensinya: implant seperti itu tidak meninggalkan ikon, package, atau berkas yang bisa
dibaca aplikasi tanpa root. Aplikasi ini bisa menemukan bukti yang tertinggal, tetapi tidak
bisa membuktikan tidak adanya infeksi. Untuk itu diperlukan akuisisi AndroidQF + analisis MVT.

## Instalasi

```bash
adb install -r pindai-aman-v1.1.apk
```

- `minSdk 24`, `targetSdk 35`, `versionCode 2`
- Izin: `QUERY_ALL_PACKAGES`, `READ_SMS` (opsional), `ACCESS_NETWORK_STATE`; tanpa `INTERNET`

## Verifikasi

- SHA-256 APK: `{{APK_SHA256}}`
- Sertifikat: `f07d0425982fef031d1e0926d71c849d8a0f02b7e63f7ec0b6e7e9ad21fc89ef` (RSA 4096, v2)

```bash
sha256sum pindai-aman-v1.1.apk
apksigner verify --print-certs pindai-aman-v1.1.apk
```

## Bantuan

[SAFEnet](https://safenet.or.id) · [Access Now Helpline](https://www.accessnow.org/help/) ·
[Amnesty Security Lab](https://securitylab.amnesty.org)
