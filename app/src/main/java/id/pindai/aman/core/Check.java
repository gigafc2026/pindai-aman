package id.pindai.aman.core;

import android.content.Context;

/** A single scan module. Implementations must be safe to run off the main thread. */
public interface Check {
    String name();

    CheckResult run(Context context, IocStore iocs);
}
