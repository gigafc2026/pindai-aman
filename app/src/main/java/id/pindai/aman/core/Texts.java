package id.pindai.aman.core;

import java.util.List;

/** Small text helpers shared by the checks. */
public final class Texts {

    private Texts() {
    }

    /** Renders up to {@code max} items as bullets, then a "and N more" line. */
    public static String bullets(List<String> items, int max) {
        StringBuilder sb = new StringBuilder();
        int limit = Math.min(items.size(), max);
        for (int i = 0; i < limit; i++) {
            if (i > 0) sb.append('\n');
            sb.append("• ").append(items.get(i));
        }
        if (items.size() > limit) {
            sb.append("\n• … dan ").append(items.size() - limit).append(" lainnya");
        }
        return sb.toString();
    }
}
