package id.pindai.aman.core.checks;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.provider.Telephony;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import id.pindai.aman.core.Check;
import id.pindai.aman.core.CheckResult;
import id.pindai.aman.core.Finding;
import id.pindai.aman.core.IocStore;
import id.pindai.aman.core.Severity;

/**
 * Matches hosts found inside the SMS inbox against the bundled indicator list.
 * This is the classic way spyware delivery links surface on Android, and the
 * same idea MVT applies to SMS databases collected through AndroidQF.
 */
public final class SmsIocCheck implements Check {

    /** Domain or IP shaped tokens; the IOC lookup decides whether it matters. */
    private static final Pattern CANDIDATE = Pattern.compile(
            "[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,62}\\.)+[a-zA-Z0-9-]{1,63}");

    private static final int MAX_MESSAGES = 20000;
    private static final int MAX_FINDINGS = 20;

    @Override
    public String name() {
        return "SMS & indikator tautan";
    }

    @Override
    public CheckResult run(Context context, IocStore iocs) {
        if (context.checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            return CheckResult.skipped(name(),
                    "Izin SMS belum diberikan. Pemindaian tautan SMS tidak dijalankan — "
                            + "bagian lain tetap diperiksa.");
        }

        Uri uri = Telephony.Sms.Inbox.CONTENT_URI;
        String[] projection = {"address", "body", "date"};
        Cursor cursor = null;
        int scanned = 0;
        List<Finding> findings = new ArrayList<Finding>();
        Set<String> seen = new HashSet<String>();

        try {
            try {
                cursor = context.getContentResolver().query(uri, projection, null, null, "date DESC");
            } catch (Throwable ignored) {
            }
            if (cursor == null) {
                cursor = context.getContentResolver().query(uri, projection, null, null, null);
            }
            if (cursor == null) {
                return CheckResult.skipped(name(), "Kotak masuk SMS tidak dapat dibaca di perangkat ini.");
            }

            while (cursor.moveToNext() && scanned < MAX_MESSAGES) {
                scanned++;
                String body = null;
                String address = null;
                long date = 0L;
                try {
                    address = cursor.getString(0);
                    body = cursor.getString(1);
                    date = cursor.getLong(2);
                } catch (Throwable ignored) {
                    continue;
                }
                if (body == null || body.isEmpty()) continue;

                Matcher matcher = CANDIDATE.matcher(body);
                String host = null;
                String campaign = null;
                while (matcher.find()) {
                    String token = matcher.group();
                    String hit = iocs.domainHit(token);
                    if (hit != null) {
                        host = IocStore.normalizeHost(token);
                        campaign = hit;
                        break;
                    }
                }
                if (campaign == null) continue;

                String key = host + "|" + address;
                if (seen.contains(key)) continue;
                seen.add(key);
                if (findings.size() >= MAX_FINDINGS) continue;

                String snippet = body.length() > 90 ? body.substring(0, 90) + "…" : body;
                String when = new SimpleDateFormat("d MMM yyyy", new Locale("id", "ID")).format(new Date(date));
                findings.add(new Finding(Severity.HIGH,
                        "Tautan SMS cocok dengan indikator spyware",
                        "Salah satu pesan di kotak masuk berisi tautan ke domain yang dipublikasikan sebagai "
                                + "infrastruktur kampanye spyware (" + campaign + "). Tautan semacam ini biasanya "
                                + "dikirim untuk memicu eksploitasi saat diketuk.",
                        "Domain : " + host + "\nPengirim: " + (address == null ? "tidak diketahui" : address)
                                + "\nTanggal : " + when + "\nCuplikan: " + snippet,
                        "Jangan ketuk tautannya. Simpan pesan sebagai bukti, lalu verifikasi perangkat dengan "
                                + "MVT/AndroidQF. Jika ini bukan pesan yang Anda harapkan, anggap perangkat "
                                + "berisiko tinggi."));
            }
        } catch (Throwable t) {
            return CheckResult.error(name(), t);
        } finally {
            if (cursor != null) {
                try {
                    cursor.close();
                } catch (Throwable ignored) {
                }
            }
        }

        String note = scanned + " pesan diperiksa, " + seen.size() + " domain mencurigakan ditemukan.";
        return CheckResult.run(name(), note, findings);
    }
}
