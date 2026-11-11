# Pindai Aman v1.0

Pemeriksa indikator spyware untuk Android. Berjalan **sepenuhnya offline**: aplikasi tidak
meminta izin `INTERNET` sama sekali, sehingga secara teknis tidak bisa mengirim data keluar.

Dibuat untuk pemeriksaan diri pada perangkat sendiri — terutama untuk menjawab kekhawatiran
"apakah HP saya dipantau?" dengan bukti yang bisa diperiksa, bukan rasa panik.

## Yang ada di versi ini

Sembilan pemeriksaan lokal:

- **Aplikasi terpasang** — nama package yang cocok dengan indikator kampanye (Pegasus, Predator,
  kampanye Android 2023, NoviSpy) dan stalkerware komersial; aplikasi tanpa ikon dengan izin
  sensitif; aplikasi sideload dengan banyak izin; kombinasi izin berpola pengawasan.
- **Aksesibilitas** — layanan pihak ketiga yang bisa membaca seluruh layar dan menekan tombol.
- **Akses notifikasi** — aplikasi yang bisa membaca semua notifikasi, termasuk kode OTP.
- **Admin perangkat** — admin aktif pihak ketiga yang bisa mengunci atau menghapus data.
- **MDM** — Device Owner, Profile Owner, dan profil kerja tambahan.
- **Integritas sistem** — jejak root/Magisk, status verified boot, `test-keys`, build userdebug,
  SELinux permissive, dan properti sistem yang dipakai kampanye.
- **Jaringan** — VPN aktif, always-on VPN, dan proxy global.
- **Pengaturan berisiko** — ADB aktif, Play Protect mati, jam manual, aplikasi lokasi palsu.
- **SMS & IOC** — tautan di kotak masuk dicocokkan dengan daftar domain indikator (opsional,
  perlu izin `READ_SMS`).

Data indikator dibundel di dalam APK: **4.957 domain**, **193 nama package**, **3 properti
sistem**. Sumber: Amnesty International Security Lab (Pegasus 2021, Cytrox Predator 2021,
kampanye Android 2023, NoviSpy 2024), MVT/AndroidQF, dan proyek `stalkerware-indicators`.

## Instalasi

```bash
adb install -r pindai-aman-v1.0.apk
```

Atau salin APK ke HP, buka, dan izinkan pemasangan dari sumber tidak dikenal.

- `minSdk 24` (Android 7.0), `targetSdk 35`
- Izin: `QUERY_ALL_PACKAGES`, `READ_SMS` (opsional), `ACCESS_NETWORK_STATE`
- **Tanpa** izin `INTERNET`

## Verifikasi keaslian

- SHA-256 APK: `{{APK_SHA256}}`
- Sertifikat penandatangan (SHA-256): `f07d0425982fef031d1e0926d71c849d8a0f02b7e63f7ec0b6e7e9ad21fc89ef`
- RSA 4096-bit, APK Signature Scheme v2, berlaku sampai 2056

Periksa sendiri sebelum memasang:

```bash
sha256sum pindai-aman-v1.0.apk
apksigner verify --print-certs pindai-aman-v1.0.apk
```

## Batasan — mohon dibaca

Tidak adanya temuan **bukan** bukti bahwa perangkat bersih. Aplikasi ini hanya mencocokkan
indikator publik dan konfigurasi yang terlihat tanpa root. Spyware kelas Pegasus dirancang
agar tidak meninggalkan jejak yang bisa dibaca aplikasi biasa, dan indikator publik selalu
tertinggal dari kampanye terbaru.

Untuk verifikasi forensik yang sebenarnya, gunakan **AndroidQF + MVT** (Amnesty International)
lewat komputer: akuisisi data, lalu `mvt-android check-androidqf`. Langkah lengkapnya ada di
tab **Panduan** di dalam aplikasi dan di `README.md` repo ini.

Jika ada indikator kuat: **jangan reset dulu** — simpan bukti, lalu hubungi
[SAFEnet](https://safenet.or.id) atau [Access Now Digital Security Helpline](https://www.accessnow.org/help/).

## Catatan

Repo ini privat; tautan unduhan hanya bisa dibuka oleh pemilik akun yang login.
