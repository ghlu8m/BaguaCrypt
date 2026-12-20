package com.baguacrypt.app;

import android.os.Build;
import android.view.View;
import android.view.WindowInsets;

/** Android 15+ (targetSdk 35/36) ép giao diện tràn viền: chừa chỗ cho thanh trạng thái, thanh điều hướng và bàn phím. */
final class EdgeToEdge {
    static void apply(View v) {
        v.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            public WindowInsets onApplyWindowInsets(View view, WindowInsets in) {
                int l, t, r, b;
                if (Build.VERSION.SDK_INT >= 30) {
                    android.graphics.Insets bars = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                    android.graphics.Insets ime = in.getInsets(WindowInsets.Type.ime());
                    l = bars.left; t = bars.top; r = bars.right; b = Math.max(bars.bottom, ime.bottom);
                    view.setPadding(l, t, r, b);
                    return WindowInsets.CONSUMED;
                }
                l = in.getSystemWindowInsetLeft(); t = in.getSystemWindowInsetTop();
                r = in.getSystemWindowInsetRight(); b = in.getSystemWindowInsetBottom();
                view.setPadding(l, t, r, b);
                return in.consumeSystemWindowInsets();
            }
        });
        v.requestApplyInsets();
    }
    private EdgeToEdge() { }
}
