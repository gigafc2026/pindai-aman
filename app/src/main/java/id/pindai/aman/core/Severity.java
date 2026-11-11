package id.pindai.aman.core;

public enum Severity {
    HIGH("Tinggi"),
    MEDIUM("Sedang"),
    LOW("Rendah"),
    INFO("Info");

    public final String label;

    Severity(String label) {
        this.label = label;
    }

    public boolean isProblem() {
        return this == HIGH || this == MEDIUM || this == LOW;
    }
}
