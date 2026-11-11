package id.pindai.aman.core;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Full result of one scan, including export formatting. */
public final class ScanReport {

    public final List<CheckResult> results;
    public final long startedAt;
    public final long finishedAt;
    public final String device;
    public final int iocDomains;
    public final int iocPackages;

    public ScanReport(List<CheckResult> results, long startedAt, long finishedAt,
                      String device, int iocDomains, int iocPackages) {
        this.results = new ArrayList<CheckResult>(results);
        this.startedAt = startedAt;
        this.finishedAt = finishedAt;
        this.device = device;
        this.iocDomains = iocDomains;
        this.iocPackages = iocPackages;
    }

    public List<Finding> problems() {
        List<Finding> out = new ArrayList<Finding>();
        for (CheckResult r : results) {
            for (Finding f : r.findings) {
                if (f.severity.isProblem()) out.add(f);
            }
        }
        Collections.sort(out, new Comparator<Finding>() {
            @Override
            public int compare(Finding a, Finding b) {
                return a.severity.ordinal() - b.severity.ordinal();
            }
        });
        return out;
    }

    public int count(Severity severity) {
        int n = 0;
        for (Finding f : problems()) {
            if (f.severity == severity) n++;
        }
        return n;
    }

    public int cleanChecks() {
        int n = 0;
        for (CheckResult r : results) {
            if (r.status == CheckResult.Status.RUN && r.findings.isEmpty()) n++;
        }
        return n;
    }

    public int notRunChecks() {
        int n = 0;
        for (CheckResult r : results) {
            if (r.status != CheckResult.Status.RUN) n++;
        }
        return n;
    }

    public boolean incomplete() {
        return notRunChecks() > 0;
    }

    /** Highest severity found, or null when nothing matched. */
    public Severity verdict() {
        if (count(Severity.HIGH) > 0) return Severity.HIGH;
        if (count(Severity.MEDIUM) > 0) return Severity.MEDIUM;
        if (count(Severity.LOW) > 0) return Severity.LOW;
        return null;
    }

    public String timestampLabel() {
        return new SimpleDateFormat("d MMM yyyy, HH:mm", new Locale("id", "ID")).format(new Date(finishedAt));
    }

    public String summaryLine() {
        return count(Severity.HIGH) + " tinggi · " + count(Severity.MEDIUM) + " sedang · "
                + count(Severity.LOW) + " rendah";
    }

    public String toText() {
        StringBuilder sb = new StringBuilder();
        sb.append("LAPORAN PINDAI AMAN\n");
        sb.append("Perangkat : ").append(device).append('\n');
        sb.append("Waktu     : ").append(timestampLabel())
                .append(" (").append(Math.max(0, (finishedAt - startedAt) / 1000)).append(" detik)\n");
        sb.append("Indikator : ").append(iocDomains).append(" domain, ").append(iocPackages)
                .append(" nama package\n");
        Severity verdict = verdict();
        sb.append("Kesimpulan: ")
                .append(verdict == null ? "tidak ada indikator publik yang cocok" : "indikator risiko " + verdict.label.toUpperCase())
                .append('\n');
        sb.append("Ringkasan : ").append(summaryLine()).append('\n');
        if (incomplete()) {
            sb.append("Catatan   : ").append(notRunChecks()).append(" pemeriksaan tidak dapat dijalankan\n");
        }

        List<Finding> problems = problems();
        if (!problems.isEmpty()) {
            sb.append("\nTEMUAN\n");
            for (Finding f : problems) {
                sb.append("\n[").append(f.severity.label.toUpperCase()).append("] ").append(f.title).append('\n');
                if (!f.detail.isEmpty()) sb.append(f.detail).append('\n');
                if (!f.evidence.isEmpty()) {
                    sb.append("  ");
                    sb.append(f.evidence.replace("\n", "\n  "));
                    sb.append('\n');
                }
                if (!f.advice.isEmpty()) sb.append("Saran: ").append(f.advice).append('\n');
            }
        }

        sb.append("\nPEMERIKSAAN YANG BERJALAN\n");
        for (CheckResult r : results) {
            if (r.status != CheckResult.Status.RUN) continue;
            sb.append("- ").append(r.name).append(": ");
            if (r.findings.isEmpty()) {
                sb.append("tidak ada indikator");
            } else {
                sb.append(r.findings.size()).append(" temuan");
            }
            if (!r.note.isEmpty()) sb.append(" (").append(r.note).append(')');
            sb.append('\n');
        }

        if (incomplete()) {
            sb.append("\nTIDAK DAPAT DIPERIKSA\n");
            for (CheckResult r : results) {
                if (r.status == CheckResult.Status.RUN) continue;
                sb.append("- ").append(r.name).append(": ").append(r.note).append('\n');
            }
        }

        sb.append("\nBATASAN\n");
        sb.append("Aplikasi ini hanya mencocokkan indikator publik dan konfigurasi yang terlihat tanpa root. ");
        sb.append("Tidak adanya temuan BUKAN bukti bahwa perangkat bersih: spyware kelas Pegasus dirancang ");
        sb.append("untuk tidak meninggalkan jejak yang mudah terlihat. Verifikasi menyeluruh memerlukan ");
        sb.append("akuisisi forensik dengan AndroidQF lalu analisis dengan MVT.\n");
        sb.append("\nSumber IOC: Amnesty International Security Lab, MVT, stalkerware-indicators.\n");
        return sb.toString();
    }
}
