package id.pindai.aman.core.checks;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.Hashes;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Perms;
import id.pindai.aman.core.ScanCache;
import id.pindai.aman.core.Severity;
import id.pindai.aman.core.Texts;

/**
 * The strongest check that works without root: compare each installed APK's exact
 * SHA-256 and its signing certificate against published samples. Package names are
 * trivial to rename; a file hash and a signing key are not.
 *
 * Hashing is budgeted (max 60 MB per APK, ~350 MB per scan) and ordered so the most
 * suspicious apps are hashed first, because games and media apps are large.
 */
public final class ApkFingerprintCheck implements Check {

    private static final long MAX_APK_BYTES = 60L * 1024L * 1024L;
    private static final long TOTAL_BUDGET = 350L * 1024L * 1024L;
    private static final int MAX_FINDINGS = 15;

    @Override
    public String name() {
        return "Hash APK & sertifikat";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        ScanCache.clear();
        PackageManager pm = context.getPackageManager();
        List<PackageInfo> all;
        try {
            all = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS | PackageManager.GET_SIGNATURES);
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        }

        List<Candidate> candidates = new ArrayList<Candidate>();
        List<String> hashHits = new ArrayList<String>();
        List<String> certHits = new ArrayList<String>();
        int certChecked = 0;

        for (PackageInfo pi : all) {
            if (pi == null || pi.applicationInfo == null) continue;
            ApplicationInfo ai = pi.applicationInfo;
            boolean system = (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (system) continue;

            String pkg = pi.packageName;
            String label = safeLabel(pm, ai);

            // Certificates are cheap to hash, so every third-party app is checked.
            String[] fingerprints = certFingerprints(pi);
            if (fingerprints != null) {
                certChecked++;
                ScanCache.putCert(pkg, fingerprints[1]);
                String campaign = iocs.certHit(fingerprints[0], fingerprints[1]);
                if (campaign != null) {
                    certHits.add(label + " (" + pkg + ")\n  Sertifikat SHA-256: " + fingerprints[1]
                            + "\n  Kampanye: " + campaign);
                }
            }

            int score = 0;
            if (installerOf(pm, pkg) == null) score += 2;
            if (!hasLauncher(pm, pkg)) score += 2;
            if (Perms.grantedCount(context, pkg, Perms.SURVEILLANCE) >= 3) score += 3;
            if (Perms.granted(context, pkg, Perms.READ_SMS).size() > 0) score += 3;
            candidates.add(new Candidate(pkg, label, ai.sourceDir, score));
        }

        Collections.sort(candidates, new Comparator<Candidate>() {
            @Override
            public int compare(Candidate a, Candidate b) {
                return b.score - a.score;
            }
        });

        int hashed = 0;
        int skipped = 0;
        long budget = TOTAL_BUDGET;

        for (Candidate candidate : candidates) {
            if (budget <= 0) {
                skipped++;
                continue;
            }
            File apk = new File(candidate.sourceDir);
            long size = apk.length();
            if (size <= 0 || size > MAX_APK_BYTES) {
                skipped++;
                continue;
            }
            String sha256 = Hashes.sha256(apk, MAX_APK_BYTES);
            if (sha256 == null) {
                skipped++;
                continue;
            }
            hashed++;
            budget -= size;
            ScanCache.putApk(candidate.pkg, sha256);

            String campaign = iocs.apkHit(sha256);
            if (campaign != null) {
                hashHits.add(candidate.label + " (" + candidate.pkg + ")\n  APK SHA-256: " + sha256
                        + "\n  Kampanye: " + campaign);
            }
        }

        List<Finding> findings = new ArrayList<Finding>();

        if (!hashHits.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "APK identik dengan sampel spyware yang dipublikasikan",
                    "Hash SHA-256 berkas APK di perangkat sama persis dengan sampel yang telah "
                            + "dipublikasikan. Berbeda dengan nama package, hash berkas tidak bisa dipalsukan "
                            + "tanpa mengubah isi aplikasi — ini indikator paling kuat yang bisa diperiksa tanpa root.",
                    Texts.bullets(hashHits, MAX_FINDINGS),
                    "Jangan hapus dulu. Simpan nama package dan hash di laporan, lalu verifikasi dengan "
                            + "MVT/AndroidQF dan laporkan ke peneliti sebelum melakukan reset."));
        }

        if (!certHits.isEmpty()) {
            findings.add(new Finding(Severity.HIGH,
                    "Sertifikat penandatangan cocok dengan sampel spyware",
                    "Kunci penandatangan aplikasi ini sama dengan kunci yang dipakai sampel spyware yang "
                            + "dipublikasikan. Vendor sering mengganti nama package, tetapi jarang mengganti kunci.",
                    Texts.bullets(certHits, MAX_FINDINGS),
                    "Aplikasi ini hampir pasti bermasalah. Simpan bukti, cabut izinnya, lalu verifikasi "
                            + "dengan MVT sebelum menghapus."));
        }

        String note = hashed + " APK di-hash, " + skipped + " dilewati (ukuran/batas waktu) · "
                + certChecked + " sertifikat diperiksa.";
        return CheckResult.run(name(), note, findings);
    }

    /** Returns {sha1, sha256} of the APK signing certificate, or null. */
    @SuppressWarnings("deprecation")
    private static String[] certFingerprints(PackageInfo pi) {
        try {
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pi.signingInfo != null) {
                signatures = pi.signingInfo.hasMultipleSigners()
                        ? pi.signingInfo.getApkContentsSigners()
                        : pi.signingInfo.getSigningCertificateHistory();
            } else {
                signatures = pi.signatures;
            }
            if (signatures == null || signatures.length == 0) return null;
            byte[] der = signatures[0].toByteArray();
            return new String[]{Hashes.sha1(der), Hashes.sha256(der)};
        } catch (Throwable t) {
            return null;
        }
    }

    private static String safeLabel(PackageManager pm, ApplicationInfo ai) {
        try {
            CharSequence label = ai.loadLabel(pm);
            if (label != null && label.length() > 0) return label.toString();
        } catch (Throwable ignored) {
        }
        return ai.packageName;
    }

    private static boolean hasLauncher(PackageManager pm, String pkg) {
        try {
            Intent intent = new Intent(Intent.ACTION_MAIN);
            intent.addCategory(Intent.CATEGORY_LAUNCHER);
            intent.setPackage(pkg);
            return !pm.queryIntentActivities(intent, 0).isEmpty();
        } catch (Throwable t) {
            return true;
        }
    }

    private static String installerOf(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                android.content.pm.InstallSourceInfo info = pm.getInstallSourceInfo(pkg);
                return info == null ? null : info.getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Throwable t) {
            return null;
        }
    }

    private static final class Candidate {
        final String pkg;
        final String label;
        final String sourceDir;
        final int score;

        Candidate(String pkg, String label, String sourceDir, int score) {
            this.pkg = pkg;
            this.label = label;
            this.sourceDir = sourceDir;
            this.score = score;
        }
    }
}
