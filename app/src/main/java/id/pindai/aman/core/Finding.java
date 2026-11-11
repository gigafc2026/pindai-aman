package id.pindai.aman.core;

/** One concrete observation produced by a check, with evidence and advice. */
public final class Finding {
    public final Severity severity;
    public final String title;
    public final String detail;
    public final String evidence;
    public final String advice;

    public Finding(Severity severity, String title, String detail, String evidence, String advice) {
        this.severity = severity;
        this.title = title;
        this.detail = detail == null ? "" : detail;
        this.evidence = evidence == null ? "" : evidence;
        this.advice = advice == null ? "" : advice;
    }

    public Finding(Severity severity, String title, String detail, String advice) {
        this(severity, title, detail, "", advice);
    }
}
