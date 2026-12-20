package com.baguacrypt.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.database.Cursor;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Locale;

public class MainActivity extends Activity {
    static final int RC_PICK_ENC = 1, RC_PICK_TXT = 2, RC_SAVE_CODE = 3, RC_SAVE_FILE = 4;
    static final int SHOW_LIMIT = 200000;
    static final int PAGES = 3;

    // ======================= Bảng dịch: 0 = Tiếng Việt, 1 = English, 2 = Русский =======================
    static int lang = 0;
    static final HashMap<String, String[]> TR = new HashMap<String, String[]>();
    static void add(String k, String vi, String en, String ru) { TR.put(k, new String[]{vi, en, ru}); }
    String t(String k) { String[] a = TR.get(k); return a == null ? k : a[lang]; }
    String tf(String k, Object... args) { return String.format(Locale.US, t(k), args); }

    static {
        add("app_title", "BaguaCrypt", "BaguaCrypt", "BaguaCrypt");
        add("nav_enc", "Mã hóa", "Encrypt", "Шифровать");
        add("nav_dec", "Giải mã", "Decrypt", "Расшифровать");
        add("nav_set", "Cài đặt", "Settings", "Настройки");
        add("seed_title", "Hạt giống", "Seed", "Ключ-сид");
        add("seed_hint", "chữ bất kỳ, phân biệt hoa/thường", "any text, case-sensitive", "любой текст, с учётом регистра");
        add("chip_random", "🎲 Ngẫu nhiên", "🎲 Random", "🎲 Случайный");
        add("chip_copy", "Sao chép", "Copy", "Копировать");
        add("strength_none", "Độ mạnh: —", "Strength: —", "Надёжность: —");
        add("str_weak", "Yếu — dễ bị dò, hãy dùng chuỗi dài hơn", "Weak — easy to guess, use a longer string", "Слабый — легко подобрать, возьмите длиннее");
        add("str_fair", "Khá", "Fair", "Средний");
        add("str_strong", "Mạnh", "Strong", "Сильный");
        add("strength_fmt", "Độ mạnh: %s (~%d bit)", "Strength: %s (~%d bits)", "Надёжность: %s (~%d бит)");
        add("enc_title", "Mã hóa", "Encrypt", "Шифрование");
        add("enc_sub", "Biến văn bản hoặc tập tin thành một đoạn chữ bí mật.", "Turn text or a file into a secret string of text.", "Превращает текст или файл в секретную строку текста.");
        add("card_content", "Nội dung cần mã hóa", "Content to encrypt", "Что шифровать");
        add("fld_text", "Văn bản", "Text", "Текст");
        add("hint_text", "Nhập chữ cần mã hóa…", "Type the text to encrypt…", "Введите текст для шифрования…");
        add("btn_pick", "Chọn tập tin…", "Choose file…", "Выбрать файл…");
        add("btn_enc_text", "Mã hóa văn bản", "Encrypt text", "Зашифровать текст");
        add("card_result", "Đoạn mã kết quả", "Encrypted result", "Результат шифрования");
        add("fld_code", "Đoạn mã", "Code", "Код");
        add("hint_none", "(chưa có)", "(empty)", "(пусто)");
        add("btn_save_txt", "Lưu .txt", "Save .txt", "Сохранить .txt");
        add("btn_cancel", "Hủy", "Cancel", "Отмена");
        add("dec_title", "Giải mã", "Decrypt", "Расшифровка");
        add("dec_sub", "Nhập đúng hạt giống và dán đoạn mã để khôi phục.", "Enter the exact seed and paste the code to restore.", "Введите тот же ключ-сид и вставьте код для восстановления.");
        add("card_code_in", "Đoạn mã cần giải", "Code to decrypt", "Код для расшифровки");
        add("hint_paste", "Dán đoạn mã vào đây…", "Paste the code here…", "Вставьте код сюда…");
        add("btn_paste", "Dán", "Paste", "Вставить");
        add("btn_open_txt", "Mở .txt…", "Open .txt…", "Открыть .txt…");
        add("btn_decrypt", "Giải mã", "Decrypt", "Расшифровать");
        add("card_out", "Kết quả", "Result", "Результат");
        add("hint_out", "Văn bản giải mã hiện ở đây; tập tin sẽ hỏi nơi lưu", "Decrypted text appears here; files will ask where to save", "Расшифрованный текст появится здесь; файл предложит место сохранения");
        add("btn_save_dec", "Lưu tập tin vừa giải mã", "Save decrypted file", "Сохранить расшифрованный файл");
        add("set_title", "Cài đặt", "Settings", "Настройки");
        add("set_sub", "Ngôn ngữ, chẩn đoán và thông tin ứng dụng.", "Language, diagnostics and app info.", "Язык, диагностика и сведения о приложении.");
        add("card_lang", "Ngôn ngữ / Language / Язык", "Language / Ngôn ngữ / Язык", "Язык / Language / Ngôn ngữ");
        add("card_diag", "Chẩn đoán", "Diagnostics", "Диагностика");
        add("diag_desc", "Chạy thử mã hóa và giải mã ngay trên máy này để biết có lỗi dữ liệu hay không.",
                "Run an encrypt/decrypt test on this device to check for data errors.",
                "Запустить тест шифрования и расшифровки на этом устройстве, чтобы проверить ошибки данных.");
        add("btn_selftest", "Tự kiểm tra", "Self-test", "Самопроверка");
        add("card_about", "Về ứng dụng", "About", "О приложении");
        add("about_txt", "BaguaCrypt %s\nGói: com.baguacrypt.app", "BaguaCrypt %s\nPackage: com.baguacrypt.app", "BaguaCrypt %s\nПакет: com.baguacrypt.app");
        add("toast_nothing", "Chưa có gì để sao chép", "Nothing to copy", "Нечего копировать");
        add("toast_copied", "Đã sao chép %d ký tự", "Copied %d characters", "Скопировано символов: %d");
        add("toast_clip_empty", "Bộ nhớ tạm đang trống", "Clipboard is empty", "Буфер обмена пуст");
        add("toast_big_copy", "Đoạn mã quá lớn để sao chép — hãy lưu ra .txt", "Code is too large to copy — save it as .txt", "Код слишком велик для копирования — сохраните в .txt");
        add("toast_need_seed", "Hãy nhập hạt giống trước", "Enter a seed first", "Сначала введите ключ-сид");
        add("toast_need_text", "Hãy nhập văn bản cần mã hóa", "Enter the text to encrypt", "Введите текст для шифрования");
        add("toast_need_code", "Hãy dán đoạn mã vào ô trên", "Paste the code in the box above", "Вставьте код в поле выше");
        add("toast_no_code", "Chưa có đoạn mã để lưu", "No code to save yet", "Пока нечего сохранять");
        add("toast_no_dec", "Chưa có tập tin giải mã để lưu", "No decrypted file to save yet", "Нет расшифрованного файла для сохранения");
        add("toast_busy", "Đang xử lý, hãy đợi xong rồi đổi ngôn ngữ", "Busy — change the language when it finishes", "Идёт обработка — смените язык после завершения");
        add("st_unlock", "Đang mở khóa hạt giống…", "Unlocking the seed…", "Разблокировка ключа-сида…");
        add("verb_enc", "Đang mã hóa", "Encrypting", "Шифрование");
        add("verb_dec", "Đang giải mã", "Decrypting", "Расшифровка");
        add("verb_save", "Đang lưu", "Saving", "Сохранение");
        add("prog_fmt", "%s… %d%% (%s / %s)", "%s… %d%% (%s / %s)", "%s… %d%% (%s / %s)");
        add("prog_unk", "%s… %s", "%s… %s", "%s… %s");
        add("cancelling", "Đang hủy…", "Cancelling…", "Отмена…");
        add("err_prefix", "Lỗi: %s", "Error: %s", "Ошибка: %s");
        add("oom", "Hết bộ nhớ trên máy.", "The device ran out of memory.", "На устройстве закончилась память.");
        add("nospace_enc", "Lỗi: không đủ bộ nhớ trống (cần khoảng %s để tạo đoạn mã).", "Error: not enough free storage (about %s needed for the code).", "Ошибка: недостаточно свободного места (нужно около %s для кода).");
        add("nospace_dec", "Lỗi: không đủ bộ nhớ trống (cần khoảng %s để giải mã).", "Error: not enough free storage (about %s needed to decrypt).", "Ошибка: недостаточно свободного места (нужно около %s для расшифровки).");
        add("enc_done_small", "Mã hóa xong (%d ký tự).\n%s", "Encryption finished (%d characters).\n%s", "Шифрование завершено (символов: %d).\n%s");
        add("enc_done_big", "Mã hóa xong (%s). Hãy chọn nơi lưu tập tin .txt.\n%s", "Encryption finished (%s). Choose where to save the .txt file.\n%s", "Шифрование завершено (%s). Выберите место для файла .txt.\n%s");
        add("big_ph", "(Đoạn mã dài %s — quá lớn để hiển thị, hãy lưu ra tập tin .txt)", "(The code is %s — too large to display, save it as a .txt file)", "(Размер кода %s — слишком велик для показа, сохраните его в файл .txt)");
        add("sha_orig", "Mã kiểm tra dữ liệu gốc:\n%s", "Checksum of the original data:\n%s", "Контрольная сумма исходных данных:\n%s");
        add("verified", "✓ Đã xác minh: dữ liệu khớp từng byte với bản gốc.\n%s", "✓ Verified: the data matches the original byte for byte.\n%s", "✓ Проверено: данные совпадают с оригиналом байт в байт.\n%s");
        add("unverified", "(Đoạn mã tạo bằng bản cũ nên không có mã kiểm tra để đối chiếu.)\nMã kiểm tra vừa giải ra:\n%s", "(This code was made by an older version, so there is no checksum to compare.)\nChecksum of the decrypted data:\n%s", "(Код создан старой версией, поэтому контрольной суммы для сверки нет.)\nКонтрольная сумма расшифрованных данных:\n%s");
        add("dec_done_text", "Giải mã xong văn bản (%s).\n%s", "Text decrypted (%s).\n%s", "Текст расшифрован (%s).\n%s");
        add("dec_done_file", "Giải mã xong \"%s\" (%s). Hãy chọn nơi lưu.\n%s", "Decrypted \"%s\" (%s). Choose where to save it.\n%s", "Файл «%s» расшифрован (%s). Выберите место сохранения.\n%s");
        add("saved", "Đã lưu tập tin.", "File saved.", "Файл сохранён.");
        add("saved_code", "Đã lưu đoạn mã.", "Code saved.", "Код сохранён.");
        add("dec_from_file", "(Đang giải mã từ tập tin: %s)", "(Decrypting from file: %s)", "(Расшифровка из файла: %s)");
        add("st_selftest", "Đang tự kiểm tra (vài giây)…", "Running self-test (a few seconds)…", "Самопроверка (несколько секунд)…");
        add("st_selftest_done", "Đã chạy xong phần tự kiểm tra.", "Self-test finished.", "Самопроверка завершена.");
        add("open_fail", "Không mở được tập tin.", "Could not open the file.", "Не удалось открыть файл.");
        add("write_fail", "Không ghi được tập tin.", "Could not write the file.", "Не удалось записать файл.");
        add("E_INFL", "Dữ liệu nén bị lỗi.", "Compressed data is corrupted.", "Сжатые данные повреждены.");
        add("E_INFL_BIG", "Dữ liệu giải nén vượt mức cho phép.", "Decompressed data exceeds the allowed size.", "Распакованные данные превышают допустимый размер.");
        add("E_SEED", "Không giải mã được: sai hạt giống (kiểm tra dấu, chữ hoa/thường, khoảng trắng) hoặc đoạn mã đã bị sửa/thiếu.",
                "Cannot decrypt: wrong seed (check accents, upper/lower case, spaces) or the code was altered or is incomplete.",
                "Не удаётся расшифровать: неверный ключ-сид (проверьте диакритику, регистр, пробелы) или код изменён/неполон.");
        add("E_BAD", "Dữ liệu giải mã bị lỗi.", "Decrypted data is invalid.", "Расшифрованные данные недействительны.");
        add("E_CUT", "Đoạn mã bị cắt thiếu hoặc sai hạt giống.", "The code is truncated or the seed is wrong.", "Код обрезан или ключ-сид неверный.");
        add("E_TRUNC", "Đoạn mã không hợp lệ hoặc bị cắt thiếu.", "Invalid or truncated code.", "Код недействителен или обрезан.");
        add("E_B64", "Đoạn mã bị cắt thiếu.", "The code is truncated.", "Код обрезан.");
        add("E_CANCEL", "Đã hủy.", "Cancelled.", "Отменено.");
        add("E_OOM", "Hết bộ nhớ khi xử lý.", "Out of memory while processing.", "Не хватило памяти при обработке.");
        add("E_HASH", "Giải mã xong nhưng dữ liệu KHÔNG khớp bản gốc (mã kiểm tra sai). Đã hủy kết quả để tránh tạo file hỏng. Hãy bấm \"Tự kiểm tra\" trong Cài đặt và gửi báo cáo.", "Decryption finished but the data does NOT match the original (checksum mismatch). The result was discarded to avoid a corrupt file. Run \"Self-test\" in Settings and send the report.", "Расшифровка завершена, но данные НЕ совпадают с оригиналом (контрольная сумма не сходится). Результат отменён, чтобы не создавать повреждённый файл. Запустите «Самопроверку» в настройках и пришлите отчёт.");
    }

    // ======================= Màu Material 3 =======================
    int SURFACE, ON_SURFACE, ON_SURFACE_VAR, SURF_CONT, SURF_HIGH, SURF_HIGHEST, PRIMARY, ON_PRIMARY,
            SEC_CONT, ON_SEC_CONT, OUTLINE, OUTLINE_VAR, ERROR, TERTIARY;

    void initColors(boolean dark) {
        if (dark) {
            SURFACE = 0xFF141218; ON_SURFACE = 0xFFE6E0E9; ON_SURFACE_VAR = 0xFFCAC4D0; SURF_CONT = 0xFF211F26;
            SURF_HIGH = 0xFF2B2930; SURF_HIGHEST = 0xFF36343B; PRIMARY = 0xFFD0BCFF; ON_PRIMARY = 0xFF381E72;
            SEC_CONT = 0xFF4A4458; ON_SEC_CONT = 0xFFE8DEF8; OUTLINE = 0xFF938F99; OUTLINE_VAR = 0xFF49454F;
            ERROR = 0xFFF2B8B5; TERTIARY = 0xFFEFB8C8;
        } else {
            SURFACE = 0xFFFEF7FF; ON_SURFACE = 0xFF1D1B20; ON_SURFACE_VAR = 0xFF49454F; SURF_CONT = 0xFFF3EDF7;
            SURF_HIGH = 0xFFECE6F0; SURF_HIGHEST = 0xFFE6E0E9; PRIMARY = 0xFF6750A4; ON_PRIMARY = 0xFFFFFFFF;
            SEC_CONT = 0xFFE8DEF8; ON_SEC_CONT = 0xFF1D192B; OUTLINE = 0xFF79747E; OUTLINE_VAR = 0xFFCAC4D0;
            ERROR = 0xFFB3261E; TERTIARY = 0xFF7D5260;
        }
    }

    EditText seedBox, encText, encCode, decCode, decText;
    TextView statusEnc, statusDec, strengthText, cancelEnc, cancelDec, btnSaveDec, diagOut;
    ProgressBar barEnc, barDec;
    View strengthFill, strengthRest;
    LinearLayout seedCard, seedSlotEnc, seedSlotDec, content;
    LinearLayout[] pages = new LinearLayout[PAGES];
    LinearLayout[] navItems = new LinearLayout[PAGES];
    FrameLayout[] navInd = new FrameLayout[PAGES];
    TextView[] navLabel = new TextView[PAGES];
    IconView[] navIcon = new IconView[PAGES];
    ScrollView scroll;
    final ArrayList<View> buttons = new ArrayList<View>();
    SharedPreferences prefs;

    String placeholder = "", lastName = "baguacrypt", pendingName = "decrypted-file", decPlaceholder = "", hashNote = "";
    File bigFile, decTemp;
    Uri decUri;
    volatile boolean cancelled = false;
    boolean working = false;

    interface Job { Runnable run() throws Exception; }

    /** Biểu tượng vẽ bằng Canvas: 0 = khóa đóng, 1 = khóa mở, 2 = bánh răng. */
    static class IconView extends View {
        final int kind; int color = Color.BLACK; final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        IconView(Context c, int kind) { super(c); this.kind = kind; }
        void setColor(int c) { color = c; invalidate(); }
        @Override protected void onDraw(Canvas cv) {
            float s = getWidth() / 24f;
            p.setColor(color);
            if (kind == 2) {
                p.setStyle(Paint.Style.STROKE); p.setStrokeWidth(2.2f * s);
                cv.drawCircle(12 * s, 12 * s, 5.4f * s, p);
                p.setStrokeWidth(3f * s);
                for (int i = 0; i < 8; i++) {
                    double a = Math.PI / 4 * i;
                    cv.drawLine((float) (12 + 7.2 * Math.cos(a)) * s, (float) (12 + 7.2 * Math.sin(a)) * s,
                            (float) (12 + 10 * Math.cos(a)) * s, (float) (12 + 10 * Math.sin(a)) * s, p);
                }
                p.setStyle(Paint.Style.FILL);
                cv.drawCircle(12 * s, 12 * s, 1.9f * s, p);
                return;
            }
            p.setStyle(Paint.Style.FILL);
            cv.drawRoundRect(new RectF(5 * s, 11 * s, 19 * s, 21.5f * s), 2 * s, 2 * s, p);
            p.setStyle(Paint.Style.STROKE); p.setStrokeWidth(2 * s); p.setStrokeCap(Paint.Cap.BUTT);
            if (kind == 0) {
                cv.drawArc(new RectF(7.5f * s, 2.5f * s, 16.5f * s, 11.5f * s), 180, 180, false, p);
                cv.drawLine(7.5f * s, 7 * s, 7.5f * s, 11.5f * s, p);
                cv.drawLine(16.5f * s, 7 * s, 16.5f * s, 11.5f * s, p);
            } else {
                cv.drawArc(new RectF(7.5f * s, 0.5f * s, 16.5f * s, 9.5f * s), 180, 180, false, p);
                cv.drawLine(16.5f * s, 5 * s, 16.5f * s, 11.5f * s, p);
            }
        }
    }

    // ======================= Thành phần giao diện =======================
    int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    GradientDrawable shape(int color, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color); g.setCornerRadius(dp(radiusDp));
        return g;
    }
    TextView tv(String text, int sp, int color, boolean medium) {
        TextView v = new TextView(this);
        v.setText(text); v.setTextSize(sp); v.setTextColor(color);
        if (medium) v.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return v;
    }
    LinearLayout card(LinearLayout parent, String title) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(shape(SURF_CONT, 16));
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(12);
        if (parent != null) parent.addView(c, lp);
        if (title != null) {
            TextView x = tv(title, 16, ON_SURFACE, true);
            x.setPadding(0, 0, 0, dp(12));
            c.addView(x);
        }
        return c;
    }

    /** Nút Material 3: 0 = filled, 1 = tonal, 2 = outlined, 3 = text. */
    TextView mbtn(String text, int style, View.OnClickListener l) {
        TextView b = new TextView(this);
        b.setText(text); b.setTextSize(14); b.setGravity(Gravity.CENTER);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setMinHeight(dp(40));
        b.setPadding(dp(style == 3 ? 12 : 22), 0, dp(style == 3 ? 12 : 22), 0);
        GradientDrawable bg = shape(style == 0 ? PRIMARY : style == 1 ? SEC_CONT : Color.TRANSPARENT, 20);
        int tc = style == 0 ? ON_PRIMARY : style == 1 ? ON_SEC_CONT : PRIMARY;
        if (style == 2) bg.setStroke(dp(1), OUTLINE);
        b.setTextColor(tc);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf((tc & 0x00FFFFFF) | 0x33000000), bg, null));
        b.setOnClickListener(l); b.setClickable(true);
        buttons.add(b);
        return b;
    }
    TextView chip(String text, View.OnClickListener l) {
        TextView b = new TextView(this);
        b.setText(text); b.setTextSize(14); b.setTextColor(ON_SURFACE_VAR); b.setGravity(Gravity.CENTER);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setMinHeight(dp(32)); b.setPadding(dp(14), 0, dp(14), 0);
        GradientDrawable bg = shape(Color.TRANSPARENT, 8); bg.setStroke(dp(1), OUTLINE_VAR);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33808080), bg, null));
        b.setOnClickListener(l); b.setClickable(true);
        buttons.add(b);
        return b;
    }
    LinearLayout row(LinearLayout parent, int gravity, View... bs) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL); r.setGravity(gravity);
        for (View b : bs) {
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-2, -2);
            p.leftMargin = dp(4); p.rightMargin = dp(4);
            r.addView(b, p);
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(12);
        parent.addView(r, lp);
        return r;
    }

    /** Ô nhập "filled text field" của Material 3. */
    LinearLayout field(String label, String hint, int minLines, final EditText[] out) {
        final LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        float r = dp(4);
        GradientDrawable g = new GradientDrawable();
        g.setColor(SURF_HIGHEST); g.setCornerRadii(new float[]{r, r, r, r, 0, 0, 0, 0});
        box.setBackground(g);
        box.setPadding(dp(16), dp(8), dp(16), 0);
        final TextView lb = tv(label, 12, ON_SURFACE_VAR, false);
        box.addView(lb);
        EditText e = new EditText(this);
        e.setBackground(null); e.setHint(hint);
        e.setTextColor(ON_SURFACE); e.setHintTextColor(ON_SURFACE_VAR & 0x99FFFFFF | 0x99000000);
        e.setTextSize(16); e.setPadding(0, dp(2), 0, dp(10));
        if (minLines > 1) { e.setMinLines(minLines); e.setMaxLines(9); e.setGravity(Gravity.TOP); e.setHorizontallyScrolling(false); }
        else e.setSingleLine(true);
        box.addView(e);
        final View line = new View(this);
        line.setBackgroundColor(ON_SURFACE_VAR);
        LinearLayout.LayoutParams ll = new LinearLayout.LayoutParams(-1, dp(1));
        ll.leftMargin = -dp(16); ll.rightMargin = -dp(16);
        box.addView(line, ll);
        e.setOnFocusChangeListener(new View.OnFocusChangeListener() {
            public void onFocusChange(View v, boolean f) {
                lb.setTextColor(f ? PRIMARY : ON_SURFACE_VAR);
                line.setBackgroundColor(f ? PRIMARY : ON_SURFACE_VAR);
                LinearLayout.LayoutParams p = (LinearLayout.LayoutParams) line.getLayoutParams();
                p.height = dp(f ? 2 : 1); line.setLayoutParams(p);
            }
        });
        out[0] = e;
        return box;
    }
    void addField(LinearLayout parent, LinearLayout f) { parent.addView(f, new LinearLayout.LayoutParams(-1, -2)); }

    void rawBox(EditText e) {
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        e.setMinLines(5); e.setMaxLines(9); e.setGravity(Gravity.TOP); e.setHorizontallyScrolling(false);
    }

    ProgressBar bar() {
        ProgressBar b = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        b.setIndeterminate(true); b.setVisibility(View.GONE);
        b.setIndeterminateTintList(ColorStateList.valueOf(PRIMARY));
        b.setProgressTintList(ColorStateList.valueOf(PRIMARY));
        b.setProgressBackgroundTintList(ColorStateList.valueOf(OUTLINE_VAR));
        return b;
    }
    LinearLayout header(String title, String sub) {
        LinearLayout p = new LinearLayout(this);
        p.setOrientation(LinearLayout.VERTICAL);
        TextView x = tv(title, 28, ON_SURFACE, false);
        x.setPadding(dp(4), dp(16), 0, 0);
        TextView s = tv(sub, 14, ON_SURFACE_VAR, false);
        s.setPadding(dp(4), dp(2), dp(4), dp(16));
        p.addView(x); p.addView(s);
        return p;
    }

    // ======================= Khởi tạo =======================
    @Override protected void onCreate(Bundle sv) {
        super.onCreate(sv);
        prefs = getSharedPreferences("cfg", MODE_PRIVATE);
        int l = prefs.getInt("lang", -1);
        if (l < 0) { String c = Locale.getDefault().getLanguage(); l = c.equals("ru") ? 2 : c.equals("en") ? 1 : 0; }
        lang = l;
        int startPage = prefs.getInt("page", 0);
        prefs.edit().remove("page").apply();

        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        initColors(dark);
        File[] old = getCacheDir().listFiles();
        if (old != null) for (File f : old) if (f.getName().endsWith(".tmp")) f.delete();
        getWindow().setStatusBarColor(SURFACE);
        getWindow().setNavigationBarColor(SURF_CONT);
        if (!dark) getWindow().getDecorView().setSystemUiVisibility(0x2000 | 0x10);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(SURFACE);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL); top.setGravity(Gravity.CENTER_VERTICAL);
        top.setPadding(dp(20), 0, dp(16), 0);
        android.widget.ImageView logo = new android.widget.ImageView(this);
        int rid = getResources().getIdentifier("logo", "drawable", getPackageName());
        if (rid != 0) logo.setImageResource(rid);
        logo.setScaleType(android.widget.ImageView.ScaleType.CENTER_CROP);
        logo.setClipToOutline(true);
        logo.setOutlineProvider(new android.view.ViewOutlineProvider() {
            public void getOutline(View v, android.graphics.Outline o) { o.setRoundRect(0, 0, v.getWidth(), v.getHeight(), dp(8)); }
        });
        top.addView(logo, new LinearLayout.LayoutParams(dp(36), dp(36)));
        TextView title = tv(t("app_title"), 22, ON_SURFACE, false);
        title.setPadding(dp(16), 0, 0, 0);
        top.addView(title);
        root.addView(top, new LinearLayout.LayoutParams(-1, dp(64)));

        scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), 0, dp(16), dp(24));
        scroll.addView(content, new ViewGroup.LayoutParams(-1, -2));
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1f));

        buildSeedCard();
        pages[0] = buildEnc(); pages[1] = buildDec(); pages[2] = buildSettings();

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setWeightSum(PAGES);
        nav.setBackgroundColor(SURF_CONT);
        String[] lb = {t("nav_enc"), t("nav_dec"), t("nav_set")};
        for (int i = 0; i < PAGES; i++) {
            final int idx = i;
            LinearLayout it = new LinearLayout(this);
            it.setOrientation(LinearLayout.VERTICAL);
            it.setGravity(Gravity.CENTER);
            it.setPadding(0, dp(12), 0, dp(16));
            FrameLayout ind = new FrameLayout(this);
            IconView ic = new IconView(this, i);
            ind.addView(ic, new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER));
            LinearLayout.LayoutParams il = new LinearLayout.LayoutParams(dp(64), dp(32));
            il.gravity = Gravity.CENTER_HORIZONTAL;
            it.addView(ind, il);
            TextView tl = tv(lb[i], 12, ON_SURFACE_VAR, true);
            tl.setGravity(Gravity.CENTER); tl.setSingleLine(true);
            LinearLayout.LayoutParams ll = new LinearLayout.LayoutParams(-1, -2);
            ll.topMargin = dp(4);
            it.addView(tl, ll);
            it.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { showPage(idx); } });
            navItems[i] = it; navInd[i] = ind; navLabel[i] = tl; navIcon[i] = ic;
            nav.addView(it, new LinearLayout.LayoutParams(0, dp(80), 1f));
        }
        root.addView(nav, new LinearLayout.LayoutParams(-1, -2));

        EdgeToEdge.apply(root);
        setContentView(root);
        showPage(startPage);
    }

    void showPage(int i) {
        content.removeAllViews();
        if (seedCard.getParent() != null) ((ViewGroup) seedCard.getParent()).removeView(seedCard);
        if (i == 0) seedSlotEnc.addView(seedCard);
        if (i == 1) seedSlotDec.addView(seedCard);
        content.addView(pages[i]);
        for (int k = 0; k < PAGES; k++) {
            boolean sel = k == i;
            navInd[k].setBackground(sel ? shape(SEC_CONT, 16) : null);
            navIcon[k].setColor(sel ? ON_SEC_CONT : ON_SURFACE_VAR);
            navLabel[k].setTextColor(sel ? ON_SURFACE : ON_SURFACE_VAR);
        }
        scroll.scrollTo(0, 0);
    }

    void buildSeedCard() {
        seedCard = card(null, t("seed_title"));
        EditText[] o = new EditText[1];
        addField(seedCard, field(t("seed_title"), t("seed_hint"), 1, o));
        seedBox = o[0];
        seedBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        seedBox.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence a, int b, int c, int d) { }
            public void onTextChanged(CharSequence a, int b, int c, int d) { }
            public void afterTextChanged(Editable e) { updateStrength(e.toString()); }
        });
        LinearLayout track = new LinearLayout(this);
        track.setOrientation(LinearLayout.HORIZONTAL);
        track.setBackground(shape(OUTLINE_VAR, 2));
        strengthFill = new View(this); strengthRest = new View(this);
        track.addView(strengthFill, new LinearLayout.LayoutParams(0, -1, 0f));
        track.addView(strengthRest, new LinearLayout.LayoutParams(0, -1, 1f));
        LinearLayout.LayoutParams tl = new LinearLayout.LayoutParams(-1, dp(4));
        tl.topMargin = dp(12);
        seedCard.addView(track, tl);
        strengthText = tv(t("strength_none"), 12, ON_SURFACE_VAR, false);
        strengthText.setPadding(dp(4), dp(6), 0, 0);
        seedCard.addView(strengthText);
        row(seedCard, Gravity.START,
            chip(t("chip_random"), new View.OnClickListener() { public void onClick(View v) { seedBox.setText(randomSeed()); } }),
            chip(t("chip_copy"), new View.OnClickListener() { public void onClick(View v) { copy("seed", seedBox.getText().toString()); } }));
    }

    void setStrength(float frac, int color) {
        LinearLayout.LayoutParams a = (LinearLayout.LayoutParams) strengthFill.getLayoutParams();
        LinearLayout.LayoutParams b = (LinearLayout.LayoutParams) strengthRest.getLayoutParams();
        a.weight = frac; b.weight = 1f - frac;
        strengthFill.setLayoutParams(a); strengthRest.setLayoutParams(b);
        strengthFill.setBackground(shape(color, 2));
    }

    void updateStrength(String s) {
        s = s.trim();
        if (s.length() == 0) { strengthText.setText(t("strength_none")); setStrength(0f, PRIMARY); return; }
        boolean lo = false, up = false, dg = false, sy = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isLowerCase(c)) lo = true; else if (Character.isUpperCase(c)) up = true;
            else if (Character.isDigit(c)) dg = true; else sy = true;
        }
        int pool = (lo ? 26 : 0) + (up ? 26 : 0) + (dg ? 10 : 0) + (sy ? 33 : 0);
        double bits = s.length() * Math.log(Math.max(pool, 2)) / Math.log(2);
        String lv; int col;
        if (bits < 45) { lv = t("str_weak"); col = ERROR; }
        else if (bits < 75) { lv = t("str_fair"); col = TERTIARY; }
        else { lv = t("str_strong"); col = PRIMARY; }
        strengthText.setText(tf("strength_fmt", lv, (int) bits));
        setStrength((float) Math.max(0.06, Math.min(1.0, bits / 90.0)), col);
    }

    LinearLayout buildEnc() {
        LinearLayout p = header(t("enc_title"), t("enc_sub"));
        seedSlotEnc = new LinearLayout(this); seedSlotEnc.setOrientation(LinearLayout.VERTICAL);
        p.addView(seedSlotEnc);
        LinearLayout a = card(p, t("card_content"));
        EditText[] o = new EditText[1];
        addField(a, field(t("fld_text"), t("hint_text"), 3, o)); encText = o[0];
        row(a, Gravity.END,
            mbtn(t("btn_pick"), 1, new View.OnClickListener() { public void onClick(View v) { pickFile(RC_PICK_ENC); } }),
            mbtn(t("btn_enc_text"), 0, new View.OnClickListener() { public void onClick(View v) { encryptText(); } }));
        LinearLayout b = card(p, t("card_result"));
        addField(b, field(t("fld_code"), t("hint_none"), 5, o)); encCode = o[0];
        rawBox(encCode); encCode.setTypeface(Typeface.MONOSPACE); encCode.setTextSize(12);
        row(b, Gravity.END,
            mbtn(t("chip_copy"), 3, new View.OnClickListener() { public void onClick(View v) { copyEnc(); } }),
            mbtn(t("btn_save_txt"), 1, new View.OnClickListener() { public void onClick(View v) { saveCode(); } }));
        barEnc = bar();
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-1, dp(4)); bp.topMargin = dp(12);
        b.addView(barEnc, bp);
        statusEnc = tv("", 14, ON_SURFACE_VAR, false); statusEnc.setTextIsSelectable(true); statusEnc.setPadding(dp(4), dp(8), 0, 0); b.addView(statusEnc);
        cancelEnc = cancelBtn(); row(b, Gravity.END, cancelEnc);
        return p;
    }

    LinearLayout buildDec() {
        LinearLayout p = header(t("dec_title"), t("dec_sub"));
        seedSlotDec = new LinearLayout(this); seedSlotDec.setOrientation(LinearLayout.VERTICAL);
        p.addView(seedSlotDec);
        LinearLayout a = card(p, t("card_code_in"));
        EditText[] o = new EditText[1];
        addField(a, field(t("fld_code"), t("hint_paste"), 5, o)); decCode = o[0];
        rawBox(decCode); decCode.setTypeface(Typeface.MONOSPACE); decCode.setTextSize(12);
        row(a, Gravity.END,
            mbtn(t("btn_paste"), 3, new View.OnClickListener() { public void onClick(View v) { paste(); } }),
            mbtn(t("btn_open_txt"), 1, new View.OnClickListener() { public void onClick(View v) { pickFile(RC_PICK_TXT); } }),
            mbtn(t("btn_decrypt"), 0, new View.OnClickListener() { public void onClick(View v) { decryptBox(); } }));
        barDec = bar();
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-1, dp(4)); bp.topMargin = dp(12);
        a.addView(barDec, bp);
        statusDec = tv("", 14, ON_SURFACE_VAR, false); statusDec.setTextIsSelectable(true); statusDec.setPadding(dp(4), dp(8), 0, 0); a.addView(statusDec);
        cancelDec = cancelBtn(); row(a, Gravity.END, cancelDec);
        LinearLayout b = card(p, t("card_out"));
        addField(b, field(t("fld_text"), t("hint_out"), 3, o)); decText = o[0];
        btnSaveDec = mbtn(t("btn_save_dec"), 1, new View.OnClickListener() { public void onClick(View v) { saveDecoded(); } });
        btnSaveDec.setVisibility(View.GONE);
        row(b, Gravity.END,
            mbtn(t("chip_copy"), 3, new View.OnClickListener() { public void onClick(View v) { copy("text", decText.getText().toString()); } }),
            btnSaveDec);
        return p;
    }

    LinearLayout langRow(final int idx, String name) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL); r.setGravity(Gravity.CENTER_VERTICAL);
        r.setPadding(dp(8), dp(12), dp(8), dp(12));
        r.setBackground(new RippleDrawable(ColorStateList.valueOf(0x22808080), null, new GradientDrawable()));
        FrameLayout rb = new FrameLayout(this);
        GradientDrawable ring = new GradientDrawable();
        ring.setShape(GradientDrawable.OVAL); ring.setColor(Color.TRANSPARENT);
        ring.setStroke(dp(2), idx == lang ? PRIMARY : ON_SURFACE_VAR);
        rb.setBackground(ring);
        if (idx == lang) {
            View dot = new View(this);
            GradientDrawable dg = new GradientDrawable(); dg.setShape(GradientDrawable.OVAL); dg.setColor(PRIMARY);
            dot.setBackground(dg);
            rb.addView(dot, new FrameLayout.LayoutParams(dp(10), dp(10), Gravity.CENTER));
        }
        r.addView(rb, new LinearLayout.LayoutParams(dp(20), dp(20)));
        TextView n = tv(name, 16, ON_SURFACE, false);
        n.setPadding(dp(16), 0, 0, 0);
        r.addView(n);
        r.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { setLanguage(idx); } });
        return r;
    }

    void setLanguage(int i) {
        if (i == lang) return;
        if (working) { toast(t("toast_busy")); return; }
        prefs.edit().putInt("lang", i).putInt("page", 2).apply();
        recreate();
    }

    LinearLayout buildSettings() {
        LinearLayout p = header(t("set_title"), t("set_sub"));
        LinearLayout a = card(p, t("card_lang"));
        String[] names = {"Tiếng Việt", "English", "Русский"};
        for (int i = 0; i < 3; i++) a.addView(langRow(i, names[i]));
        LinearLayout dg = card(p, t("card_diag"));
        dg.addView(tv(t("diag_desc"), 13, ON_SURFACE_VAR, false));
        diagOut = tv("", 13, ON_SURFACE, false); diagOut.setTextIsSelectable(true); diagOut.setPadding(0, dp(10), 0, 0);
        dg.addView(diagOut);
        row(dg, Gravity.END, mbtn(t("btn_selftest"), 1, new View.OnClickListener() { public void onClick(View v) { runSelfTest(); } }));
        LinearLayout ab = card(p, t("card_about"));
        String ver = "";
        try { ver = getPackageManager().getPackageInfo(getPackageName(), 0).versionName; } catch (Exception e) { }
        ab.addView(tv(tf("about_txt", ver), 14, ON_SURFACE_VAR, false));
        return p;
    }

    // ======================= Tiện ích =======================
    String randomSeed() {
        String a = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*-_+=?";
        SecureRandom r = new SecureRandom(); StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20; i++) sb.append(a.charAt(r.nextInt(a.length())));
        return sb.toString();
    }
    void copy(String label, String text) {
        if (text.length() == 0) { toast(t("toast_nothing")); return; }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText(label, text));
        toast(tf("toast_copied", text.length()));
    }
    void paste() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm.hasPrimaryClip() && cm.getPrimaryClip().getItemCount() > 0) {
            decCode.setText(cm.getPrimaryClip().getItemAt(0).coerceToText(this));
        } else toast(t("toast_clip_empty"));
    }
    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); }
    boolean isBig() { return bigFile != null && encCode.getText().toString().equals(placeholder); }
    String getEncCode() { return encCode.getText().toString(); }
    void copyEnc() {
        if (isBig()) { toast(t("toast_big_copy")); return; }
        copy("code", getEncCode());
    }
    String getSeed() {
        String s = seedBox.getText().toString().trim();
        if (s.length() == 0) { toast(t("toast_need_seed")); return null; }
        return s;
    }
    void setStatus(String m) { statusEnc.setText(m); statusDec.setText(m); }

    static String fmt(long b) {
        if (b >= (1L << 30)) return String.format(Locale.US, "%.2f GB", b / 1073741824.0);
        if (b >= (1L << 20)) return String.format(Locale.US, "%.1f MB", b / 1048576.0);
        if (b >= 1024) return (b / 1024) + " KB";
        return b + " B";
    }

    String errText(Throwable th) {
        if (th instanceof OutOfMemoryError) return t("oom");
        String m = th.getMessage();
        if (m == null) return th.toString();
        if (m.startsWith("E_") && TR.containsKey(m)) return t(m);
        return m;
    }

    TextView cancelBtn() {
        TextView b = mbtn(t("btn_cancel"), 3, new View.OnClickListener() { public void onClick(View v) { cancelled = true; setStatus(t("cancelling")); } });
        buttons.remove(b);
        b.setVisibility(View.GONE);
        return b;
    }

    void busy(boolean on, String msg) {
        working = on;
        if (on) {
            cancelled = false;
            barEnc.setIndeterminate(true); barDec.setIndeterminate(true);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        barEnc.setVisibility(on ? View.VISIBLE : View.GONE);
        barDec.setVisibility(on ? View.VISIBLE : View.GONE);
        cancelEnc.setVisibility(on ? View.VISIBLE : View.GONE);
        cancelDec.setVisibility(on ? View.VISIBLE : View.GONE);
        for (View b : buttons) { b.setEnabled(!on); b.setAlpha(on ? 0.38f : 1f); }
        if (msg != null) setStatus(msg);
    }

    void runAsync(String msg, final Job job) {
        busy(true, msg);
        new Thread(new Runnable() { public void run() {
            try {
                final Runnable done = job.run();
                runOnUiThread(new Runnable() { public void run() { busy(false, null); if (done != null) done.run(); } });
            } catch (final Throwable th) {
                final String m = errText(th);
                runOnUiThread(new Runnable() { public void run() { busy(false, tf("err_prefix", m)); } });
            }
        } }).start();
    }

    class Prog implements Crypto.Progress {
        final long total; final String verb; int lastPm = -2;
        Prog(long total, String verb) { this.total = total; this.verb = verb; }
        public boolean cancelled() { return cancelled; }
        public void update(final long done) {
            final int pm = total > 0 ? (int) Math.min(1000, done * 1000 / total) : -1;
            if (pm == lastPm) return;
            lastPm = pm;
            runOnUiThread(new Runnable() { public void run() {
                if (!working || cancelled) return;
                if (pm >= 0) {
                    barEnc.setIndeterminate(false); barEnc.setMax(1000); barEnc.setProgress(pm);
                    barDec.setIndeterminate(false); barDec.setMax(1000); barDec.setProgress(pm);
                    setStatus(tf("prog_fmt", verb, pm / 10, fmt(done), fmt(total)));
                } else setStatus(tf("prog_unk", verb, fmt(done)));
            } });
        }
    }

    File newTemp(String p) { return new File(getCacheDir(), p + "-" + System.currentTimeMillis() + ".tmp"); }

    String readText(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream((int) f.length());
            byte[] buf = new byte[65536]; int r;
            while ((r = in.read(buf)) > 0) bo.write(buf, 0, r);
            return new String(bo.toByteArray(), "UTF-8");
        } finally { in.close(); }
    }

    void runSelfTest() {
        diagOut.setText("");
        runAsync(t("st_selftest"), new Job() { public Runnable run() throws Exception {
            final String r = "Android API " + android.os.Build.VERSION.SDK_INT + " • " + android.os.Build.MODEL + "\n" + Crypto.selfTest(lang);
            return new Runnable() { public void run() { diagOut.setText(r); setStatus(t("st_selftest_done")); } };
        } });
    }

    // ======================= Mã hóa =======================
    void encryptText() {
        final String seed = getSeed(); if (seed == null) return;
        final String txt = encText.getText().toString();
        if (txt.length() == 0) { toast(t("toast_need_text")); return; }
        byte[] data = txt.getBytes(java.nio.charset.Charset.forName("UTF-8"));
        startEncrypt(null, data, "", 0, seed, data.length);
    }

    void startEncrypt(final Uri uri, final byte[] data, final String name, final int type, final String seed, final long size) {
        if (bigFile != null) { bigFile.delete(); bigFile = null; }
        if (size > 0 && getCacheDir().getUsableSpace() < size + size / 3 + (64L << 20)) {
            setStatus(tf("nospace_enc", fmt(size + size / 3)));
            return;
        }
        runAsync(t("st_unlock"), new Job() { public Runnable run() throws Exception {
            final File out = newTemp("enc");
            InputStream in = null; OutputStream os = null; boolean ok = false;
            final String sha;
            try {
                in = uri != null ? getContentResolver().openInputStream(uri) : new ByteArrayInputStream(data);
                if (in == null) throw new Exception(t("open_fail"));
                os = new BufferedOutputStream(new FileOutputStream(out), 1 << 16);
                sha = Crypto.encryptStream(in, size, os, seed, type, name, new Prog(size, t("verb_enc")));
                os.close(); os = null; ok = true;
            } finally {
                try { if (os != null) os.close(); } catch (Exception e) { }
                try { if (in != null) in.close(); } catch (Exception e) { }
                if (!ok) out.delete();
            }
            final String base = name.length() > 0 ? name : "baguacrypt";
            return new Runnable() { public void run() { hashNote = tf("sha_orig", sha); showEncResult(out, base); } };
        } });
    }

    void showEncResult(File f, String base) {
        lastName = base;
        try {
            if (f.length() <= SHOW_LIMIT) {
                String code = readText(f); f.delete(); bigFile = null; placeholder = "";
                encCode.setText(code);
                setStatus(tf("enc_done_small", code.length(), hashNote));
                return;
            }
        } catch (Exception e) { setStatus(tf("err_prefix", String.valueOf(e.getMessage()))); return; }
        bigFile = f;
        placeholder = tf("big_ph", fmt(f.length()));
        encCode.setText(placeholder);
        setStatus(tf("enc_done_big", fmt(f.length()), hashNote));
        saveCode();
    }

    // ======================= Giải mã =======================
    void decryptBox() {
        String seed = getSeed(); if (seed == null) return;
        String code = decCode.getText().toString();
        if (decUri != null && code.equals(decPlaceholder)) { startDecrypt(decUri, null, seed); return; }
        if (code.trim().length() == 0) { toast(t("toast_need_code")); return; }
        startDecrypt(null, code.getBytes(java.nio.charset.Charset.forName("UTF-8")), seed);
    }

    void startDecrypt(final Uri uri, final byte[] codeBytes, final String seed) {
        if (decTemp != null) { decTemp.delete(); decTemp = null; btnSaveDec.setVisibility(View.GONE); }
        final long size = uri != null ? querySize(uri) : codeBytes.length;
        if (size > 0 && getCacheDir().getUsableSpace() < size * 3 / 4 + (64L << 20)) {
            setStatus(tf("nospace_dec", fmt(size * 3 / 4)));
            return;
        }
        runAsync(t("st_unlock"), new Job() { public Runnable run() throws Exception {
            final File out = newTemp("dec");
            InputStream in = null; OutputStream os = null; boolean ok = false;
            final Crypto.Meta meta;
            try {
                in = uri != null ? getContentResolver().openInputStream(uri) : new ByteArrayInputStream(codeBytes);
                if (in == null) throw new Exception(t("open_fail"));
                os = new BufferedOutputStream(new FileOutputStream(out), 1 << 16);
                meta = Crypto.decryptStream(in, size, os, seed, new Prog(size, t("verb_dec")));
                os.close(); os = null; ok = true;
            } finally {
                try { if (os != null) os.close(); } catch (Exception e) { }
                try { if (in != null) in.close(); } catch (Exception e) { }
                if (!ok) out.delete();
            }
            return new Runnable() { public void run() { decDone(out, meta); } };
        } });
    }

    String verifyNote(Crypto.Meta m) {
        return m.verified ? tf("verified", m.sha256) : tf("unverified", m.sha256);
    }

    void decDone(File f, Crypto.Meta meta) {
        hashNote = verifyNote(meta);
        if (meta.type == 0 && f.length() <= (4L << 20)) {
            try {
                String x = readText(f); f.delete();
                decText.setText(x);
                setStatus(tf("dec_done_text", fmt(meta.size), hashNote));
            } catch (Exception e) { setStatus(tf("err_prefix", String.valueOf(e.getMessage()))); }
            return;
        }
        decTemp = f;
        pendingName = meta.type == 0 ? "text.txt" : (meta.name.length() > 0 ? meta.name : "decrypted-file");
        btnSaveDec.setVisibility(View.VISIBLE);
        setStatus(tf("dec_done_file", pendingName, fmt(meta.size), hashNote));
        saveDecoded();
    }

    void saveDecoded() {
        if (decTemp == null) { toast(t("toast_no_dec")); return; }
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE); i.setType("application/octet-stream");
        i.putExtra(Intent.EXTRA_TITLE, pendingName);
        startActivityForResult(i, RC_SAVE_FILE);
    }

    // ======================= Chọn / lưu tập tin =======================
    void pickFile(int rc) {
        if (getSeed() == null) return;
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE); i.setType("*/*");
        startActivityForResult(i, rc);
    }

    void saveCode() {
        if (!isBig() && getEncCode().trim().length() == 0) { toast(t("toast_no_code")); return; }
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE); i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TITLE, lastName + ".txt");
        startActivityForResult(i, RC_SAVE_CODE);
    }

    String displayName(Uri u) {
        Cursor c = null;
        try {
            c = getContentResolver().query(u, null, null, null, null);
            if (c != null && c.moveToFirst()) {
                int ix = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (ix >= 0) return c.getString(ix);
            }
        } catch (Exception e) { } finally { if (c != null) c.close(); }
        return "file";
    }

    long querySize(Uri u) {
        Cursor c = null;
        try {
            c = getContentResolver().query(u, null, null, null, null);
            if (c != null && c.moveToFirst()) {
                int ix = c.getColumnIndex(OpenableColumns.SIZE);
                if (ix >= 0 && !c.isNull(ix)) return c.getLong(ix);
            }
        } catch (Exception e) { } finally { if (c != null) c.close(); }
        return -1;
    }

    void saveFile(final File src, final Uri uri, final boolean isDecoded) {
        runAsync(t("verb_save") + "…", new Job() { public Runnable run() throws Exception {
            InputStream in = new FileInputStream(src);
            OutputStream o = getContentResolver().openOutputStream(uri, "wt");
            if (o == null) { in.close(); throw new Exception(t("write_fail")); }
            try {
                Prog pg = new Prog(src.length(), t("verb_save"));
                byte[] buf = new byte[1 << 18]; int r; long done = 0;
                while ((r = in.read(buf)) > 0) { o.write(buf, 0, r); done += r; pg.update(done); }
                o.flush();
            } finally { try { o.close(); } catch (Exception e) { } in.close(); }
            return new Runnable() { public void run() {
                setStatus(t("saved") + (hashNote.length() > 0 ? "\n" + hashNote : ""));
                if (isDecoded) { src.delete(); if (src == decTemp) decTemp = null; btnSaveDec.setVisibility(View.GONE); }
            } };
        } });
    }

    @Override protected void onActivityResult(int rc, int res, Intent data) {
        super.onActivityResult(rc, res, data);
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        final Uri uri = data.getData();
        final String seed = seedBox.getText().toString().trim();
        if (rc == RC_PICK_ENC) {
            startEncrypt(uri, null, displayName(uri), 1, seed, querySize(uri));
        } else if (rc == RC_PICK_TXT) {
            decUri = uri;
            decPlaceholder = tf("dec_from_file", displayName(uri));
            decCode.setText(decPlaceholder);
            startDecrypt(uri, null, seed);
        } else if (rc == RC_SAVE_CODE) {
            if (isBig()) saveFile(bigFile, uri, false);
            else {
                final String code = getEncCode();
                runAsync(t("verb_save") + "…", new Job() { public Runnable run() throws Exception {
                    write(uri, code.getBytes("UTF-8"));
                    return new Runnable() { public void run() { setStatus(t("saved_code")); } };
                } });
            }
        } else if (rc == RC_SAVE_FILE) {
            if (decTemp != null) saveFile(decTemp, uri, true);
        }
    }

    void write(Uri u, byte[] b) throws Exception {
        OutputStream o = getContentResolver().openOutputStream(u, "wt");
        if (o == null) throw new Exception(t("write_fail"));
        try { o.write(b); o.flush(); } finally { o.close(); }
    }
}
