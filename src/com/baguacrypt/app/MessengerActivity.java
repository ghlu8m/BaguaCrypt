package com.baguacrypt.app;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** BaguaChat: nhắn tin nội bộ (cùng Wi-Fi / điểm phát) mã hóa bằng BaguaCrypt, giao diện Material 3. */
public class MessengerActivity extends Activity {
    static final int PORT = 48480;
    static final int S_LOBBY = 0, S_NEGOTIATE = 1, S_VERIFY = 2, S_CHAT = 3;

    // ---- bảng màu Material 3 (giống MainActivity) ----
    int SURFACE, ON_SURFACE, ON_SURFACE_VAR, SURF_CONT, SURF_HIGH, SURF_HIGHEST, PRIMARY, ON_PRIMARY,
            PRIM_CONT, ON_PRIM_CONT, SEC_CONT, ON_SEC_CONT, OUTLINE, OUTLINE_VAR, ERROR;

    void initColors(boolean dark) {
        if (dark) {
            SURFACE = 0xFF141218; ON_SURFACE = 0xFFE6E0E9; ON_SURFACE_VAR = 0xFFCAC4D0; SURF_CONT = 0xFF211F26;
            SURF_HIGH = 0xFF2B2930; SURF_HIGHEST = 0xFF36343B; PRIMARY = 0xFFD0BCFF; ON_PRIMARY = 0xFF381E72;
            PRIM_CONT = 0xFF4F378B; ON_PRIM_CONT = 0xFFEADDFF; SEC_CONT = 0xFF4A4458; ON_SEC_CONT = 0xFFE8DEF8;
            OUTLINE = 0xFF938F99; OUTLINE_VAR = 0xFF49454F; ERROR = 0xFFF2B8B5;
        } else {
            SURFACE = 0xFFFEF7FF; ON_SURFACE = 0xFF1D1B20; ON_SURFACE_VAR = 0xFF49454F; SURF_CONT = 0xFFF3EDF7;
            SURF_HIGH = 0xFFECE6F0; SURF_HIGHEST = 0xFFE6E0E9; PRIMARY = 0xFF6750A4; ON_PRIMARY = 0xFFFFFFFF;
            PRIM_CONT = 0xFFEADDFF; ON_PRIM_CONT = 0xFF21005D; SEC_CONT = 0xFFE8DEF8; ON_SEC_CONT = 0xFF1D192B;
            OUTLINE = 0xFF79747E; OUTLINE_VAR = 0xFFCAC4D0; ERROR = 0xFFB3261E;
        }
    }

    // ---- trạng thái ----
    SharedPreferences prefs;
    FrameLayout stage;
    int screen = S_LOBBY;
    volatile int gen = 0;                 // mỗi lần kết nối mới tăng 1; luồng cũ tự bỏ qua giao diện
    volatile Wire wire;
    volatile ServerSocket server;
    volatile ChatSession session;
    int role;
    final ArrayBlockingQueue<Integer> choiceQ = new ArrayBlockingQueue<Integer>(1);
    final ArrayBlockingQueue<Integer> verifyQ = new ArrayBlockingQueue<Integer>(1);
    final ExecutorService sender = Executors.newSingleThreadExecutor();
    final SimpleDateFormat hm = new SimpleDateFormat("HH:mm", Locale.US);

    // lobby
    TextView lobbyStatus; ProgressBar lobbyBar; TextView hostBtn, joinBtn, cancelBtn; EditText ipBox;
    // đàm phán
    TextView roundLabel, qText, negStatus, proposeBtn, resultText;
    View[] segs = new View[Handshake.ROUNDS];
    LinearLayout[] tiles = new LinearLayout[Handshake.OPTIONS];
    int sel = -1; boolean locked = false;
    // xác minh
    TextView verifyStatus;
    // chat
    LinearLayout msgList; ScrollView msgScroll; EditText input; TextView chatSub;
    String chatCode = "";
    TextView curStatus;

    // ================= tiện ích giao diện =================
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
            x.setPadding(0, 0, 0, dp(8));
            c.addView(x);
        }
        return c;
    }
    /** Nút M3: 0 = filled, 1 = tonal, 2 = outlined, 3 = text. */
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
        return b;
    }
    void enable(View v, boolean on) { v.setEnabled(on); v.setAlpha(on ? 1f : 0.38f); }

    /** Ô nhập "filled text field" của Material 3. */
    LinearLayout field(String label, String hint, final EditText[] out) {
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
        e.setTextColor(ON_SURFACE); e.setHintTextColor((ON_SURFACE_VAR & 0x00FFFFFF) | 0x99000000);
        e.setTextSize(16); e.setPadding(0, dp(2), 0, dp(10)); e.setSingleLine(true);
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

    /** Biểu tượng vẽ bằng Canvas: 0 = khóa, 1 = mũi tên gửi. */
    static class Ic extends View {
        final int kind; int color = Color.BLACK; final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        Ic(Context c, int kind, int color) { super(c); this.kind = kind; this.color = color; }
        @Override protected void onDraw(Canvas cv) {
            float s = getWidth() / 24f;
            p.setColor(color);
            if (kind == 1) {
                Path a = new Path();
                a.moveTo(2.01f * s, 21 * s); a.lineTo(23 * s, 12 * s); a.lineTo(2.01f * s, 3 * s);
                a.lineTo(2 * s, 10 * s); a.lineTo(17 * s, 12 * s); a.lineTo(2 * s, 14 * s); a.close();
                p.setStyle(Paint.Style.FILL);
                cv.drawPath(a, p);
                return;
            }
            p.setStyle(Paint.Style.FILL);
            cv.drawRoundRect(new RectF(5 * s, 11 * s, 19 * s, 21.5f * s), 2 * s, 2 * s, p);
            p.setStyle(Paint.Style.STROKE); p.setStrokeWidth(2 * s);
            cv.drawArc(new RectF(7.5f * s, 2.5f * s, 16.5f * s, 11.5f * s), 180, 180, false, p);
            cv.drawLine(7.5f * s, 7 * s, 7.5f * s, 11.5f * s, p);
            cv.drawLine(16.5f * s, 7 * s, 16.5f * s, 11.5f * s, p);
        }
    }

    // ================= khởi tạo =================
    @Override protected void onCreate(Bundle sv) {
        super.onCreate(sv);
        prefs = getSharedPreferences("cfg", MODE_PRIVATE);
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        initColors(dark);
        getWindow().setStatusBarColor(SURFACE);
        getWindow().setNavigationBarColor(SURF_CONT);
        if (!dark) getWindow().getDecorView().setSystemUiVisibility(0x2000 | 0x10);
        stage = new FrameLayout(this);
        stage.setBackgroundColor(SURFACE);
        EdgeToEdge.apply(stage);
        setContentView(stage);
        showLobby(null);
    }

    void setScreen(View v, int which) {
        screen = which;
        stage.removeAllViews();
        stage.addView(v, new FrameLayout.LayoutParams(-1, -1));
    }

    LinearLayout topBar(String title, String sub) {
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.VERTICAL);
        top.setPadding(dp(20), dp(16), dp(20), dp(8));
        top.addView(tv(title, 28, ON_SURFACE, false));
        if (sub != null) {
            TextView s = tv(sub, 14, ON_SURFACE_VAR, false);
            s.setPadding(0, dp(2), 0, 0);
            top.addView(s);
        }
        return top;
    }

    // ================= 1) Sảnh =================
    void showLobby(String error) {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.addView(topBar("BaguaChat", "Nhắn tin nội bộ qua Wi-Fi, mã hóa bằng BaguaCrypt."));

        ScrollView sc = new ScrollView(this);
        sc.setVerticalScrollBarEnabled(false);
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(8), dp(16), dp(24));
        sc.addView(c, new ViewGroup.LayoutParams(-1, -2));

        LinearLayout h = card(c, "Mở phòng");
        TextView d1 = tv("Máy này chờ, máy kia nhập địa chỉ bên dưới để vào. Hai máy phải cùng Wi-Fi hoặc một máy phát điểm truy cập.", 14, ON_SURFACE_VAR, false);
        h.addView(d1);
        TextView ips = tv(ipText(), 18, ON_SURFACE, true);
        ips.setPadding(0, dp(12), 0, 0);
        ips.setTextIsSelectable(true);
        h.addView(ips);
        hostBtn = mbtn("Mở phòng và chờ", 0, new View.OnClickListener() { public void onClick(View v) { startHost(); } });
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-2, -2);
        bp.topMargin = dp(16);
        h.addView(hostBtn, bp);

        LinearLayout j = card(c, "Vào phòng");
        final EditText[] ref = new EditText[1];
        j.addView(field("Địa chỉ máy chủ", "ví dụ 192.168.1.23", ref), new LinearLayout.LayoutParams(-1, -2));
        ipBox = ref[0];
        ipBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        ipBox.setText(prefs.getString("chat_ip", ""));
        joinBtn = mbtn("Kết nối", 1, new View.OnClickListener() { public void onClick(View v) { startJoin(); } });
        LinearLayout.LayoutParams jp = new LinearLayout.LayoutParams(-2, -2);
        jp.topMargin = dp(16);
        j.addView(joinBtn, jp);

        LinearLayout st = card(c, null);
        lobbyStatus = tv(error == null ? "Sẵn sàng." : error, 14, error == null ? ON_SURFACE_VAR : ERROR, false);
        st.addView(lobbyStatus);
        lobbyBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        lobbyBar.setIndeterminate(true); lobbyBar.setVisibility(View.GONE);
        lobbyBar.setIndeterminateTintList(ColorStateList.valueOf(PRIMARY));
        LinearLayout.LayoutParams bl = new LinearLayout.LayoutParams(-1, -2);
        bl.topMargin = dp(10);
        st.addView(lobbyBar, bl);
        cancelBtn = mbtn("Hủy", 3, new View.OnClickListener() { public void onClick(View v) { disconnect(true); showLobby(null); } });
        cancelBtn.setVisibility(View.GONE);
        st.addView(cancelBtn);
        if (error == null) st.setVisibility(View.GONE);

        TextView note = tv("Khi hai máy kết nối, bạn và đối phương sẽ trả lời 10 câu hỏi ngắn. Mỗi người đề xuất một quẻ, hai bên chốt cùng nhau và từ đó sinh ra hạt giống dùng để mã hóa mọi tin nhắn.", 12, ON_SURFACE_VAR, false);
        note.setPadding(dp(4), dp(4), dp(4), 0);
        c.addView(note);
        page.addView(sc, new LinearLayout.LayoutParams(-1, 0, 1f));
        setScreen(page, S_LOBBY);
        if (error != null) { st.setVisibility(View.VISIBLE); }
        statusCard = st;
    }
    LinearLayout statusCard;

    String ipText() {
        StringBuilder sb = new StringBuilder();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InetAddress a : Collections.list(ni.getInetAddresses()))
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        if (sb.length() > 0) sb.append('\n');
                        sb.append(a.getHostAddress());
                    }
            }
        } catch (Exception ignored) { }
        return sb.length() == 0 ? "Chưa thấy mạng — hãy bật Wi-Fi" : sb.toString();
    }

    void lobbyBusy(String msg) {
        statusCard.setVisibility(View.VISIBLE);
        lobbyStatus.setText(msg); lobbyStatus.setTextColor(ON_SURFACE_VAR);
        lobbyBar.setVisibility(View.VISIBLE); cancelBtn.setVisibility(View.VISIBLE);
        enable(hostBtn, false); enable(joinBtn, false);
    }

    // ================= kết nối =================
    void startHost() {
        final int my = ++gen;
        lobbyBusy("Đang chờ đối phương kết nối vào cổng " + PORT + "…");
        new Thread(new Runnable() { public void run() {
            try {
                ServerSocket ss = new ServerSocket();
                ss.setReuseAddress(true);
                ss.bind(new InetSocketAddress(PORT));
                server = ss;
                if (my != gen) { ss.close(); return; }
                Socket s = ss.accept();
                try { ss.close(); } catch (Exception ignored) { }
                converse(s, Handshake.HOST, my);
            } catch (Exception e) { fail(my, e); }
        } }).start();
    }

    void startJoin() {
        String raw = ipBox.getText().toString().trim();
        if (raw.length() == 0) { lobbyStatusError("Hãy nhập địa chỉ máy chủ."); return; }
        prefs.edit().putString("chat_ip", raw).apply();
        final String host; final int port;
        int c = raw.lastIndexOf(':');
        if (c > 0) { host = raw.substring(0, c); int pp; try { pp = Integer.parseInt(raw.substring(c + 1)); } catch (Exception e) { pp = PORT; } port = pp; }
        else { host = raw; port = PORT; }
        final int my = ++gen;
        lobbyBusy("Đang kết nối tới " + host + "…");
        new Thread(new Runnable() { public void run() {
            try {
                Socket s = new Socket();
                s.connect(new InetSocketAddress(host, port), 8000);
                converse(s, Handshake.JOIN, my);
            } catch (Exception e) { fail(my, e); }
        } }).start();
    }

    void lobbyStatusError(String m) {
        statusCard.setVisibility(View.VISIBLE);
        lobbyStatus.setText(m); lobbyStatus.setTextColor(ERROR);
    }

    /** Chạy trong luồng nền: bắt tay -> vòng nhận tin. */
    void converse(Socket s, int r, final int my) throws Exception {
        if (my != gen) { try { s.close(); } catch (Exception ignored) { } return; }
        role = r;
        wire = new Wire(s);
        choiceQ.clear(); verifyQ.clear();
        post(my, new Runnable() { public void run() { buildNegotiate(); } });
        Handshake.Result res = Handshake.run(wire, r, new NegUi(my));
        wire.setTimeout(0);
        final ChatSession cs = new ChatSession(wire, r, res.master);
        session = cs;
        chatCode = res.code;
        post(my, new Runnable() { public void run() { buildChat(); } });
        while (true) {
            final String m = cs.receive();
            if (m == null) {
                post(my, new Runnable() { public void run() { addSystem("Đối phương đã rời phòng."); lockInput(); } });
                break;
            }
            post(my, new Runnable() { public void run() { addBubble(false, m); } });
        }
    }

    void post(final int my, final Runnable r) {
        runOnUiThread(new Runnable() { public void run() { if (my == gen && !isFinishing()) r.run(); } });
    }

    void fail(final int my, Exception e) {
        if (my != gen) return;
        String m;
        String s = e.getMessage() == null ? e.toString() : e.getMessage();
        if (e instanceof Handshake.Aborted) m = s;
        else if (e instanceof java.net.SocketTimeoutException) m = "Hết thời gian chờ.";
        else if (e instanceof java.net.ConnectException) m = "Không kết nối được. Kiểm tra địa chỉ và Wi-Fi, và máy kia đã bấm \"Mở phòng\" chưa.";
        else if (e instanceof java.io.EOFException || e instanceof java.net.SocketException) m = (screen == S_CHAT) ? "Mất kết nối." : "Kết nối bị ngắt.";
        else if (e instanceof Crypto.CryptoException) m = "Gói tin không giải mã được (" + s + ").";
        else m = "Lỗi: " + s;
        final String msg = m;
        runOnUiThread(new Runnable() { public void run() {
            if (my != gen || isFinishing()) return;
            if (screen == S_CHAT) { addSystem(msg); lockInput(); }
            else { disconnect(false); showLobby(msg); }
        } });
    }

    void disconnect(final boolean sayBye) {
        gen++;
        session = null;
        final Wire w = wire; wire = null;
        final ServerSocket ss = server; server = null;
        new Thread(new Runnable() { public void run() {
            if (w != null) {
                if (sayBye) { try { w.write(Wire.T_BYE, new byte[0]); } catch (Exception ignored) { } }
                w.close();
            }
            if (ss != null) { try { ss.close(); } catch (Exception ignored) { } }
        } }).start();
        choiceQ.clear(); choiceQ.offer(-1);
        verifyQ.clear(); verifyQ.offer(0);
    }

    // ================= 2) Màn 10 lượt đề xuất =================
    class NegUi implements Handshake.Ui {
        final int my;
        NegUi(int my) { this.my = my; }
        public int propose(final int round) throws Exception {
            choiceQ.clear();
            post(my, new Runnable() { public void run() { showRound(round); } });
            int v = choiceQ.take();
            if (v < 0) throw new Handshake.Aborted("Đã hủy.");
            return v;
        }
        public void roundDone(final int round, final int mine, final int theirs, final int d, final boolean coin) throws Exception {
            post(my, new Runnable() { public void run() { showResult(round, mine, theirs, d, coin); } });
            Thread.sleep(1700);
        }
        public boolean verify(final int[] decisions, final String code) throws Exception {
            verifyQ.clear();
            post(my, new Runnable() { public void run() { buildVerify(decisions, code); } });
            return verifyQ.take() == 1;
        }
        public void status(final String s) {
            post(my, new Runnable() { public void run() { if (curStatus != null) curStatus.setText(s); } });
        }
    }

    void buildNegotiate() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(16), dp(16), dp(16), dp(16));

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(new Ic(this, 0, PRIMARY), new LinearLayout.LayoutParams(dp(24), dp(24)));
        TextView t = tv("Chốt hạt giống cùng nhau", 22, ON_SURFACE, false);
        t.setPadding(dp(10), 0, 0, 0);
        head.addView(t);
        page.addView(head);

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        for (int i = 0; i < Handshake.ROUNDS; i++) {
            View sg = new View(this);
            sg.setBackground(shape(OUTLINE_VAR, 2));
            segs[i] = sg;
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(4), 1f);
            lp.leftMargin = dp(2); lp.rightMargin = dp(2);
            bar.addView(sg, lp);
        }
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-1, -2);
        bp.topMargin = dp(16);
        page.addView(bar, bp);

        roundLabel = tv("Câu 1/10", 12, ON_SURFACE_VAR, true);
        roundLabel.setPadding(dp(2), dp(12), 0, 0);
        page.addView(roundLabel);
        qText = tv("…", 20, ON_SURFACE, false);
        qText.setPadding(dp(2), dp(4), 0, dp(12));
        page.addView(qText);

        for (int r = 0; r < 4; r++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int k = 0; k < 2; k++) {
                final int idx = r * 2 + k;
                LinearLayout tile = new LinearLayout(this);
                tile.setOrientation(LinearLayout.VERTICAL);
                tile.setGravity(Gravity.CENTER);
                tile.setClickable(true);
                TextView sym = tv(Bagua.SYM[idx], 28, ON_SURFACE, false);
                sym.setGravity(Gravity.CENTER);
                TextView nm = tv(Bagua.NAME[idx] + " · " + Bagua.NATURE[idx], 13, ON_SURFACE_VAR, true);
                nm.setGravity(Gravity.CENTER);
                tile.addView(sym); tile.addView(nm);
                tile.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { if (!locked) selectTile(idx); } });
                tiles[idx] = tile;
                LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(0, dp(84), 1f);
                tp.leftMargin = dp(4); tp.rightMargin = dp(4); tp.topMargin = dp(4); tp.bottomMargin = dp(4);
                row.addView(tile, tp);
            }
            page.addView(row, new LinearLayout.LayoutParams(-1, -2));
        }

        resultText = tv("", 14, ON_PRIM_CONT, true);
        resultText.setBackground(shape(PRIM_CONT, 16));
        resultText.setPadding(dp(16), dp(12), dp(16), dp(12));
        resultText.setVisibility(View.INVISIBLE);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(-1, -2);
        rp.topMargin = dp(12);
        page.addView(resultText, rp);

        negStatus = tv("", 14, ON_SURFACE_VAR, false);
        negStatus.setPadding(dp(2), dp(10), 0, 0);
        curStatus = negStatus;
        page.addView(negStatus);

        View spacer = new View(this);
        page.addView(spacer, new LinearLayout.LayoutParams(-1, 0, 1f));
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        actions.addView(mbtn("Thoát", 3, new View.OnClickListener() { public void onClick(View v) { disconnect(true); showLobby(null); } }));
        proposeBtn = mbtn("Đề xuất quẻ này", 0, new View.OnClickListener() { public void onClick(View v) { submitChoice(); } });
        LinearLayout.LayoutParams pb = new LinearLayout.LayoutParams(-2, -2);
        pb.leftMargin = dp(8);
        actions.addView(proposeBtn, pb);
        page.addView(actions, new LinearLayout.LayoutParams(-1, -2));
        setScreen(page, S_NEGOTIATE);
    }

    void paintTile(int i, boolean selected, boolean decided) {
        GradientDrawable g = shape(decided ? PRIM_CONT : selected ? SEC_CONT : SURF_HIGH, 16);
        if (selected || decided) g.setStroke(dp(2), PRIMARY);
        tiles[i].setBackground(new RippleDrawable(ColorStateList.valueOf(0x33808080), g, null));
    }

    void showRound(int round) {
        sel = -1; locked = false;
        roundLabel.setText("Câu " + (round + 1) + "/" + Handshake.ROUNDS);
        qText.setText(Bagua.QUESTIONS[round]);
        for (int i = 0; i < Handshake.OPTIONS; i++) { paintTile(i, false, false); tiles[i].setAlpha(1f); }
        for (int i = 0; i < Handshake.ROUNDS; i++) segs[i].setBackground(shape(i < round ? PRIMARY : i == round ? PRIM_CONT : OUTLINE_VAR, 2));
        resultText.setVisibility(View.INVISIBLE);
        negStatus.setText("Chọn một quẻ rồi bấm Đề xuất. Đối phương không thấy lựa chọn của bạn cho tới khi cả hai đã chốt.");
        proposeBtn.setText("Đề xuất quẻ này");
        enable(proposeBtn, false);
    }

    void selectTile(int i) {
        sel = i;
        for (int k = 0; k < Handshake.OPTIONS; k++) paintTile(k, k == i, false);
        enable(proposeBtn, true);
    }

    void submitChoice() {
        if (sel < 0 || locked) return;
        locked = true;
        enable(proposeBtn, false);
        proposeBtn.setText("Đã đề xuất");
        for (int k = 0; k < Handshake.OPTIONS; k++) if (k != sel) tiles[k].setAlpha(0.5f);
        choiceQ.offer(sel);
        negStatus.setText("Đã gửi đề xuất, đang chờ đối phương…");
    }

    void showResult(int round, int mine, int theirs, int d, boolean coin) {
        for (int k = 0; k < Handshake.OPTIONS; k++) { paintTile(k, false, k == d); tiles[k].setAlpha(k == d ? 1f : 0.5f); }
        segs[round].setBackground(shape(PRIMARY, 2));
        String s = "Bạn: " + Bagua.SYM[mine] + " " + Bagua.NAME[mine] + "   Đối phương: " + Bagua.SYM[theirs] + " " + Bagua.NAME[theirs]
                + "\nChốt: " + Bagua.SYM[d] + " " + Bagua.NAME[d] + (coin ? "  (đồng xu chung)" : "  (trùng ý)");
        resultText.setText(s);
        resultText.setVisibility(View.VISIBLE);
        negStatus.setText("");
    }

    // ================= 3) Xác minh =================
    void buildVerify(int[] dec, String code) {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.addView(topBar("Xác minh", "Hạt giống đã chốt. Hai bên phải thấy cùng một mã."));
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(8), dp(16), dp(16));

        LinearLayout k = card(c, "Mã xác minh");
        TextView big = tv(code, 44, PRIMARY, false);
        big.setGravity(Gravity.CENTER);
        big.setLetterSpacing(0.08f);
        big.setPadding(0, dp(8), 0, dp(8));
        k.addView(big, new LinearLayout.LayoutParams(-1, -2));
        TextView hint = tv("Đọc mã này cho đối phương qua điện thoại hoặc nói trực tiếp. Chỉ bấm \"Khớp\" khi hai mã giống hệt nhau. Nếu khác, có người đang chen vào giữa đường truyền.", 13, ON_SURFACE_VAR, false);
        k.addView(hint);

        LinearLayout g = card(c, "Mười quẻ đã chốt");
        StringBuilder a = new StringBuilder(), b = new StringBuilder();
        for (int i = 0; i < dec.length; i++) { StringBuilder t = i < 5 ? a : b; if (t.length() > 0) t.append("  "); t.append(Bagua.SYM[dec[i]]); }
        TextView r1 = tv(a.toString(), 28, ON_SURFACE, false), r2 = tv(b.toString(), 28, ON_SURFACE, false);
        r1.setGravity(Gravity.CENTER); r2.setGravity(Gravity.CENTER);
        g.addView(r1, new LinearLayout.LayoutParams(-1, -2)); g.addView(r2, new LinearLayout.LayoutParams(-1, -2));
        TextView why = tv("Hạt giống thật được trộn từ mười quẻ này với khóa trao đổi riêng của phiên, nên người nghe lén cũng không đoán ra được.", 12, ON_SURFACE_VAR, false);
        why.setPadding(0, dp(8), 0, 0);
        g.addView(why);

        verifyStatus = tv("", 14, ON_SURFACE_VAR, false);
        verifyStatus.setPadding(dp(4), 0, 0, dp(8));
        curStatus = verifyStatus;
        c.addView(verifyStatus);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        final TextView no = mbtn("Không khớp", 2, null);
        final TextView yes = mbtn("Khớp, vào phòng chat", 0, null);
        no.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            enable(no, false); enable(yes, false); verifyQ.offer(0); } });
        yes.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            enable(no, false); enable(yes, false); verifyQ.offer(1); } });
        actions.addView(no);
        LinearLayout.LayoutParams yp = new LinearLayout.LayoutParams(-2, -2);
        yp.leftMargin = dp(8);
        actions.addView(yes, yp);
        c.addView(actions, new LinearLayout.LayoutParams(-1, -2));
        page.addView(c);
        setScreen(page, S_VERIFY);
    }

    // ================= 4) Phòng chat =================
    void buildChat() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(SURF_CONT);
        bar.setPadding(dp(16), 0, dp(8), 0);
        bar.addView(new Ic(this, 0, PRIMARY), new LinearLayout.LayoutParams(dp(24), dp(24)));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(12), 0, 0, 0);
        titles.addView(tv("Phòng mã hóa", 20, ON_SURFACE, false));
        chatSub = tv("100 lớp · mã xác minh " + chatCode, 12, ON_SURFACE_VAR, false);
        titles.addView(chatSub);
        bar.addView(titles, new LinearLayout.LayoutParams(0, -2, 1f));
        bar.addView(mbtn("Thoát", 3, new View.OnClickListener() { public void onClick(View v) { disconnect(true); showLobby(null); } }));
        page.addView(bar, new LinearLayout.LayoutParams(-1, dp(64)));

        msgScroll = new ScrollView(this);
        msgScroll.setVerticalScrollBarEnabled(false);
        msgList = new LinearLayout(this);
        msgList.setOrientation(LinearLayout.VERTICAL);
        msgList.setPadding(dp(12), dp(8), dp(12), dp(8));
        msgScroll.addView(msgList, new ViewGroup.LayoutParams(-1, -2));
        page.addView(msgScroll, new LinearLayout.LayoutParams(-1, 0, 1f));

        LinearLayout inp = new LinearLayout(this);
        inp.setOrientation(LinearLayout.HORIZONTAL);
        inp.setGravity(Gravity.CENTER_VERTICAL);
        inp.setPadding(dp(12), dp(8), dp(12), dp(8));
        inp.setBackgroundColor(SURF_CONT);
        input = new EditText(this);
        input.setHint("Nhắn tin…");
        input.setHintTextColor((ON_SURFACE_VAR & 0x00FFFFFF) | 0x99000000);
        input.setTextColor(ON_SURFACE); input.setTextSize(16);
        input.setBackground(shape(SURF_HIGHEST, 28));
        input.setPadding(dp(20), dp(12), dp(20), dp(12));
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        input.setMaxLines(4);
        inp.addView(input, new LinearLayout.LayoutParams(0, -2, 1f));
        FrameLayout sf = new FrameLayout(this);
        sf.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), shape(PRIMARY, 24), null));
        sf.setClickable(true);
        Ic arrow = new Ic(this, 1, ON_PRIMARY);
        FrameLayout.LayoutParams al = new FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER);
        sf.addView(arrow, al);
        sf.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { sendNow(); } });
        sendFrame = sf;
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(dp(48), dp(48));
        sp.leftMargin = dp(8);
        inp.addView(sf, sp);
        page.addView(inp, new LinearLayout.LayoutParams(-1, -2));
        setScreen(page, S_CHAT);
        addSystem("Đã vào phòng. Mọi tin nhắn được mã hóa trước khi rời máy bạn.");
    }
    FrameLayout sendFrame;

    void lockInput() {
        if (input == null) return;
        input.setEnabled(false); input.setHint("Phòng đã đóng");
        enable(sendFrame, false);
    }

    void sendNow() {
        final String text = input.getText().toString().trim();
        final ChatSession cs = session;
        if (text.length() == 0 || cs == null) return;
        input.setText("");
        final int my = gen;
        sender.execute(new Runnable() { public void run() {
            try {
                cs.send(text);
                post(my, new Runnable() { public void run() { addBubble(true, text); } });
            } catch (final Exception e) {
                post(my, new Runnable() { public void run() { addSystem("Không gửi được: " + e.getMessage()); } });
            }
        } });
    }

    void addBubble(boolean mine, String text) {
        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setGravity(mine ? Gravity.END : Gravity.START);
        TextView b = tv(text, 16, mine ? ON_PRIMARY : ON_SURFACE, false);
        b.setMaxWidth((int) (getResources().getDisplayMetrics().widthPixels * 0.78f));
        b.setPadding(dp(16), dp(10), dp(16), dp(10));
        float r = dp(20), s = dp(4);
        GradientDrawable g = new GradientDrawable();
        g.setColor(mine ? PRIMARY : SURF_HIGH);
        g.setCornerRadii(mine ? new float[]{r, r, r, r, s, s, r, r} : new float[]{r, r, r, r, r, r, s, s});
        b.setBackground(g);
        b.setTextIsSelectable(true);
        wrap.addView(b);
        TextView tm = tv(hm.format(new Date()), 11, ON_SURFACE_VAR, false);
        tm.setPadding(dp(6), dp(2), dp(6), 0);
        wrap.addView(tm);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(6);
        msgList.addView(wrap, lp);
        scrollDown();
    }

    void addSystem(String text) {
        TextView t = tv(text, 12, ON_SEC_CONT, false);
        t.setGravity(Gravity.CENTER);
        t.setBackground(shape(SEC_CONT, 12));
        t.setPadding(dp(12), dp(6), dp(12), dp(6));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.gravity = Gravity.CENTER_HORIZONTAL; lp.topMargin = dp(8); lp.bottomMargin = dp(4);
        msgList.addView(t, lp);
        scrollDown();
    }

    void scrollDown() {
        msgScroll.post(new Runnable() { public void run() { msgScroll.fullScroll(View.FOCUS_DOWN); } });
    }

    @Override public void onBackPressed() {
        if (screen == S_LOBBY) { super.onBackPressed(); return; }
        disconnect(true);
        showLobby(null);
    }

    @Override protected void onDestroy() {
        disconnect(true);
        sender.shutdownNow();
        super.onDestroy();
    }
}
