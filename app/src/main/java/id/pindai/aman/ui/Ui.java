package id.pindai.aman.ui;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.Locale;

/** Tiny programmatic design system so the app needs no external UI libraries. */
public final class Ui {

    public static final int BG = 0xFF0B1014;
    public static final int SURFACE = 0xFF141D24;
    public static final int SURFACE_ALT = 0xFF1B262E;
    public static final int STROKE = 0xFF24333D;
    public static final int TEXT = 0xFFEAF2F6;
    public static final int MUTED = 0xFF93A7B3;
    public static final int ACCENT = 0xFF2FD3A5;
    public static final int ACCENT_INK = 0xFF06231B;
    public static final int HIGH = 0xFFFF6B6B;
    public static final int MEDIUM = 0xFFFFB454;
    public static final int LOW = 0xFF6FA8FF;
    public static final int INFO = 0xFF9AA7B1;
    public static final int OK = 0xFF49D69B;

    public static final int MATCH = LinearLayout.LayoutParams.MATCH_PARENT;
    public static final int WRAP = LinearLayout.LayoutParams.WRAP_CONTENT;

    private Ui() {
    }

    public static int dp(Context context, float value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    public static LinearLayout column(Context context) {
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    public static LinearLayout row(Context context) {
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.HORIZONTAL);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        return layout;
    }

    public static TextView text(Context context, CharSequence value, float sizeSp, int color, boolean bold) {
        TextView view = new TextView(context);
        view.setText(value);
        view.setTextSize(sizeSp);
        view.setTextColor(color);
        view.setLineSpacing(dp(context, 2), 1f);
        if (bold) view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    public static TextView mono(Context context, String value) {
        TextView view = new TextView(context);
        view.setText(value);
        view.setTextSize(11.5f);
        view.setTypeface(Typeface.MONOSPACE);
        view.setTextColor(MUTED);
        view.setLineSpacing(dp(context, 1), 1f);
        view.setPadding(dp(context, 10), dp(context, 8), dp(context, 10), dp(context, 8));
        view.setBackground(round(BG, dp(context, 8), STROKE));
        return view;
    }

    public static TextView badge(Context context, String label, int color) {
        TextView view = new TextView(context);
        view.setText(label.toUpperCase(Locale.US));
        view.setTextSize(10.5f);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setLetterSpacing(0.08f);
        view.setTextColor(color);
        int pad = dp(context, 8);
        view.setPadding(pad, dp(context, 3), pad, dp(context, 3));
        view.setBackground(round(Color.argb(34, Color.red(color), Color.green(color), Color.blue(color)),
                dp(context, 6), 0));
        return view;
    }

    public static LinearLayout badgeRow(Context context, String label, int color) {
        LinearLayout row = row(context);
        row.addView(badge(context, label, color), new LinearLayout.LayoutParams(WRAP, WRAP));
        return row;
    }

    public static TextView button(Context context, String label, boolean primary, View.OnClickListener click) {
        TextView view = new TextView(context);
        view.setText(label);
        view.setTextSize(15f);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(context, 16), dp(context, 13), dp(context, 16), dp(context, 13));
        GradientDrawable shape;
        if (primary) {
            view.setTextColor(ACCENT_INK);
            shape = round(ACCENT, dp(context, 14), 0);
        } else {
            view.setTextColor(TEXT);
            shape = round(SURFACE_ALT, dp(context, 14), STROKE);
        }
        view.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), shape, null));
        view.setClickable(true);
        view.setFocusable(true);
        view.setOnClickListener(click);
        return view;
    }

    public static TextView section(Context context, String title) {
        TextView view = text(context, title.toUpperCase(Locale.US), 11f, ACCENT, true);
        view.setLetterSpacing(0.12f);
        view.setPadding(dp(context, 4), dp(context, 18), dp(context, 4), dp(context, 8));
        return view;
    }

    public static View divider(Context context) {
        View view = new View(context);
        view.setBackgroundColor(STROKE);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(MATCH, Math.max(1, dp(context, 1)));
        lp.topMargin = dp(context, 10);
        view.setLayoutParams(lp);
        return view;
    }

    /** Wraps children into a rounded card and appends it to the parent. */
    public static void addCard(LinearLayout parent, View... children) {
        Context context = parent.getContext();
        LinearLayout card = column(context);
        int pad = dp(context, 16);
        card.setPadding(pad, pad, pad, pad);
        card.setBackground(round(SURFACE, dp(context, 18), STROKE));
        for (int i = 0; i < children.length; i++) {
            View child = children[i];
            if (child == null) continue;
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(MATCH, WRAP);
            if (i > 0) lp.topMargin = dp(context, 10);
            card.addView(child, lp);
        }
        LinearLayout.LayoutParams outer = new LinearLayout.LayoutParams(MATCH, WRAP);
        outer.bottomMargin = dp(context, 12);
        parent.addView(card, outer);
    }

    private static GradientDrawable round(int fill, int radius, int stroke) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(fill);
        drawable.setCornerRadius(radius);
        if (stroke != 0) drawable.setStroke(Math.max(1, radius > 0 ? 1 : 1), stroke);
        return drawable;
    }
}
