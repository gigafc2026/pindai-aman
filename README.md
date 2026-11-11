# Pindai Aman — pemeriksa indikator spyware Android

Aplikasi Android untuk memeriksa **perangkat Anda sendiri** terhadap indikator spyware
kelas Pegasus (NSO), Predator (Cytrox), kampanye Android 2023, NoviSpy, dan stalkerware
komersial.

Dibuat untuk situasi "saya merasa HP saya selalu dipantau": alat ini memberi jawaban
bertahap dan jujur — apa yang bisa diperiksa dari dalam HP, apa yang **tidak** bisa, dan
langkah apa yang harus diambil setelahnya.

> **Penting:** hasil tanpa indikator **bukan** bukti perangkat bersih. Indikator publik
> selalu tertinggal dari kampanye terbaru, dan implant kelas Pegasus dirancang untuk tidak
> meninggalkan jejak yang bisa dibaca aplikasi tanpa root.

---

## 1. Apa yang diperiksa (12 modul, semuanya offline)

| Modul | Isi pemeriksaan |
|---|---|
| Aplikasi terpasang | Nama package cocok IOC kampanye & stalkerware, aplikasi tanpa ikon dengan izin sensitif, aplikasi sideload dengan banyak izin, kombinasi izin berpola pengawasan (SMS + mikrofon/kamera/lokasi), aplikasi pembaca SMS |
| Layanan aksesibilitas | Layanan pihak ketiga yang bisa membaca seluruh layar dan menekan tombol |
| Akses notifikasi | Aplikasi pihak ketiga yang bisa membaca semua notifikasi (termasuk OTP) |
| Admin perangkat | Admin aktif pihak ketiga (bisa mengunci/menghapus data) |
| MDM | Device Owner, Profile Owner, profil kerja tambahan |
| Integritas sistem | Jejak root/Magisk, `verifiedbootstate`, `test-keys`, build `userdebug`, `ro.debuggable`, SELinux permissive, properti sistem yang cocok IOC, emulator |
| Jaringan | VPN aktif, always-on VPN, proxy global |
| Pengaturan berisiko | ADB aktif, Play Protect mati, jam manual, aplikasi lokasi palsu |
| SMS & IOC | Mencocokkan host/URL di kotak masuk SMS dengan 4.957 domain indikator (opsional, perlu izin `READ_SMS`) |
| Hash APK & sertifikat | SHA-256 setiap APK pihak ketiga vs 3.232 sampel; hash sertifikat penandatangan vs 653 sertifikat (SHA-1/SHA-256) |
| Handler default & keyboard | Penangan SMS/telepon default, keyboard aktif, overlay + izin sensitif, akses riwayat penggunaan |
| WhatsApp | Versi vs batas CVE-2019-3568, instalasi non-Play, klon/mod WhatsApp, aplikasi lain yang bisa membaca WhatsApp |

Data indikator dibundel di `app/src/main/assets/iocs/`:

* `domains.tsv` — 4.957 host/domain (Pegasus, Predator, kampanye Android 2023, NoviSpy, stalkerware)
* `packages.tsv` — 193 nama package (4 NoviSpy + sampel stalkerware komersial)
* `props.tsv` — 3 nama properti sistem kampanye Android 2023
* `apk_sha256.tsv` — 3.232 hash SHA-256 berkas APK sampel (stalkerware + NoviSpy)
* `certs.tsv` — 653 hash sertifikat penandatangan (650 SHA-1 stalkerware + 3 SHA-256 NoviSpy)

Sumber: Amnesty International Security Lab (`AmnestyTech/investigations`), MVT/AndroidQF
(`mvt-project`), dan `AssoEchap/stalkerware-indicators`. Regenerasi dengan:

```bash
bash tools/build_iocs.sh
```

## 2. Privasi

* **Tidak ada izin `INTERNET`** di manifest — aplikasi secara teknis tidak bisa mengirim data.
* Tanpa telemetri, akun, iklan, atau update otomatis.
* Laporan hanya disimpan bila Anda menekan "Simpan ke berkas" (di folder aplikasi).
* Izin `QUERY_ALL_PACKAGES` dipakai untuk menginventaris aplikasi; `READ_SMS` opsional.

## 3. Bangun APK

Kebutuhan: JDK 17 + Android SDK (platform 35, build-tools 35).

```bash
# dari root proyek
gradle app:assembleDebug     # atau gunakan Gradle wrapper/instalasi Gradle 8.9+
```

Hasil: `app/build/outputs/apk/debug/app-debug.apk`

Pasang ke HP (USB debugging aktif):

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Tidak ada dependensi eksternal: aplikasi hanya memakai framework Android (tanpa
AndroidX/Compose), sehingga build tetap jalan meski repositori Maven bermasalah.

## 4. Langkah bertahap setelah aplikasi ini

Urutannya penting — **amankan akun dulu, simpan bukti, baru bersihkan perangkat**.

1. **Ganti kata sandi** email utama, WhatsApp, perbankan dari perangkat lain yang bersih;
   aktifkan 2FA berbasis aplikasi authenticator.
2. **Putus sesi**: Google › Keamanan › Perangkat Anda; WhatsApp › Perangkat tertaut;
   Telegram › Perangkat; sesi email/media sosial.
3. **Simpan bukti** bila ada temuan (tangkapan layar, nama package) sebelum menghapus apa pun.
4. **Verifikasi forensik** (lihat bawah).
5. **Reset pabrik** hanya setelah bukti disimpan; jangan pulihkan backup aplikasi.

### Verifikasi mendalam: AndroidQF + MVT

Aplikasi ini tidak punya akses root, jadi tidak bisa membaca `/data`, memori, atau proses.
Pemeriksaan sebenarnya memakai alat Amnesty:

```bash
# 1. Unduh AndroidQF: https://github.com/mvt-project/androidqf/releases
# 2. Aktifkan Opsi pengembang > USB debugging di HP
androidqf

# 3. Pasang MVT
pipx install mvt

# 4. Analisis hasil akuisisi (tambahkan --iocs file.stix2 bila perlu)
mvt-android check-androidqf --output hasil/ androidqf-YYYYMMDD-XXXXXX
```

Baca `hasil/` untuk deteksi. Jika ada temuan: **jangan reset**, simpan folder hasil, dan
hubungi pendamping (lihat bawah).

### Bantuan

* **SAFEnet** (Indonesia) — https://safenet.or.id
* **Access Now Digital Security Helpline** — https://www.accessnow.org/help/ (24/7, gratis)
* **Amnesty Security Lab** — https://securitylab.amnesty.org

## 5. Struktur

```
app/src/main/java/id/pindai/aman/
├── MainActivity.java              # 4 tab: Beranda, Temuan, Panduan, Tentang
├── core/
│   ├── Scanner.java               # orkestrasi, progres, threading
│   ├── ScanReport.java            # verdict, ringkasan, ekspor teks
│   ├── IocStore.java              # pemuat IOC + pencocokan host/package/properti
│   ├── DeviceProbe.java           # getprop, which, baca berkas sistem
│   └── checks/                    # 9 modul pemeriksaan
└── ui/                            # Ui (design system), GuideText, SettingsShortcuts
```

## 6. Batasan yang disengaja

* Tidak melakukan eksploitasi, root, atau modifikasi sistem.
* Tidak mengklaim "bersih"; hanya melaporkan kecocokan indikator dan konfigurasi berisiko.
* Bisa salah tuduh pada aplikasi sah dengan nama package generik — karena itu setiap temuan
  menyertakan bukti dan saran verifikasi, bukan kesimpulan otomatis.

## 7. Rilis & penandatanganan

APK rilis ditandatangani dengan kunci **4096-bit RSA** yang disimpan **di luar repo**:

- `%USERPROFILE%\keys\pindai-aman\pindai-release.jks`
- `%USERPROFILE%\keys\pindai-aman\keystore.properties` (kata sandi, izin berkas 600)

`app/build.gradle` membaca lokasi itu secara default, atau lewat
`-Ppindai.signing.file=...` / variabel lingkungan `PINDAI_SIGNING_FILE`.
Bila berkas tidak ditemukan, build rilis jatuh ke kunci debug agar proyek tetap bisa
dibangun di mesin lain (tanda tangan debug tidak layak untuk distribusi).

```bash
gradle app:assembleRelease
# hasil: app/build/outputs/apk/release/app-release.apk
```

Sertifikat saat ini: `SHA-256 f07d0425982fef031d1e0926d71c849d8a0f02b7e63f7ec0b6e7e9ad21fc89ef`
(RSA 4096, v2 signing scheme, berlaku sampai 2056).

**Cadangkan `pindai-release.jks` + `keystore.properties`.** Tanpa kunci ini Anda tidak bisa
merilis pembaruan yang dapat dipasang menimpa versi lama — Android menolak update dengan
tanda tangan berbeda. Jangan pernah commit kunci atau kata sandinya.
