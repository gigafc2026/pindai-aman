package id.pindai.aman.core;

import android.content.Context;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.List;

/** Permission helpers for inspecting OTHER packages (granted, not merely requested). */
public final class Perms {

    public static final String READ_SMS = "android.permission.READ_SMS";
    public static final String RECEIVE_SMS = "android.permission.RECEIVE_SMS";
    public static final String RECORD_AUDIO = "android.permission.RECORD_AUDIO";
    public static final String CAMERA = "android.permission.CAMERA";
    public static final String FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION";
    public static final String BACKGROUND_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION";
    public static final String READ_CALL_LOG = "android.permission.READ_CALL_LOG";
    public static final String READ_CONTACTS = "android.permission.READ_CONTACTS";
    public static final String READ_PHONE_STATE = "android.permission.READ_PHONE_STATE";

    /** The surveillance-relevant set: any of these grants real visibility into a person. */
    public static final String[] SURVEILLANCE = {
            READ_SMS, RECEIVE_SMS, RECORD_AUDIO, CAMERA, FINE_LOCATION,
            BACKGROUND_LOCATION, READ_CALL_LOG, READ_CONTACTS, READ_PHONE_STATE
    };

    private Perms() {
    }

    /** Returns the subset of {@code perms} actually granted to {@code pkg}, short-labelled. */
    public static List<String> granted(Context context, String pkg, String... perms) {
        List<String> out = new ArrayList<String>();
        PackageManager pm = context.getPackageManager();
        for (String perm : perms) {
            try {
                if (pm.checkPermission(perm, pkg) == PackageManager.PERMISSION_GRANTED) {
                    out.add(shortLabel(perm));
                }
            } catch (Throwable ignored) {
            }
        }
        return out;
    }

    public static int grantedCount(Context context, String pkg, String... perms) {
        return granted(context, pkg, perms).size();
    }

    public static String shortLabel(String perm) {
        if (perm == null) return "?";
        int dot = perm.lastIndexOf('.');
        String name = dot >= 0 ? perm.substring(dot + 1) : perm;
        return name.replace('_', ' ').toLowerCase(java.util.Locale.US);
    }
}
