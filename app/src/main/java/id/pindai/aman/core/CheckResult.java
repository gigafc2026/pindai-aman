package id.pindai.aman.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Outcome of a single scan module. */
public final class CheckResult {
    public enum Status { RUN, SKIPPED, ERROR }

    public final String name;
    public final Status status;
    public final String note;
    public final List<Finding> findings;

    public CheckResult(String name, Status status, String note, List<Finding> findings) {
        this.name = name;
        this.status = status;
        this.note = note == null ? "" : note;
        this.findings = findings == null
                ? Collections.<Finding>emptyList()
                : new ArrayList<Finding>(findings);
    }

    public static CheckResult run(String name, String note, List<Finding> findings) {
        return new CheckResult(name, Status.RUN, note, findings);
    }

    public static CheckResult skipped(String name, String note) {
        return new CheckResult(name, Status.SKIPPED, note, null);
    }

    public static CheckResult error(String name, Throwable t) {
        String message = t == null
                ? "kesalahan tidak diketahui"
                : t.getClass().getSimpleName() + (t.getMessage() == null ? "" : ": " + t.getMessage());
        return new CheckResult(name, Status.ERROR, message, null);
    }

    public boolean hasProblems() {
        for (Finding f : findings) {
            if (f.severity.isProblem()) return true;
        }
        return false;
    }
}
