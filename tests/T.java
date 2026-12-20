package com.baguacrypt.app;

import java.net.*;
import java.util.concurrent.*;

public class T {
    static class AutoUi implements Handshake.Ui {
        final int pick; int[] dec; String code; final String name;
        AutoUi(String n, int p) { name = n; pick = p; }
        public int propose(int r) { return (pick + r) % 8; }
        public void roundDone(int r, int m, int t, int d, boolean c) { }
        public boolean verify(int[] d, String c) { dec = d; code = c; return true; }
        public void status(String s) { }
    }

    static Socket[] pair() throws Exception {
        ServerSocket ss = new ServerSocket(0);
        Socket a = new Socket("127.0.0.1", ss.getLocalPort());
        Socket b = ss.accept(); ss.close();
        return new Socket[]{a, b};
    }

    static Handshake.Result[] hs(Socket host, Socket join, final AutoUi uh, final AutoUi uj) throws Exception {
        final Wire wh = new Wire(host), wj = new Wire(join);
        ExecutorService ex = Executors.newFixedThreadPool(2);
        Future<Handshake.Result> fh = ex.submit(new Callable<Handshake.Result>() { public Handshake.Result call() throws Exception { return Handshake.run(wh, 0, uh); } });
        Future<Handshake.Result> fj = ex.submit(new Callable<Handshake.Result>() { public Handshake.Result call() throws Exception { return Handshake.run(wj, 1, uj); } });
        Handshake.Result[] r = new Handshake.Result[]{fh.get(60, TimeUnit.SECONDS), fj.get(60, TimeUnit.SECONDS)};
        ex.shutdownNow();
        return r;
    }

    public static void main(String[] a) throws Exception {
        long t0 = System.currentTimeMillis();
        Socket[] s = pair();
        AutoUi uh = new AutoUi("host", 0), uj = new AutoUi("join", 3);
        Handshake.Result[] r = hs(s[0], s[1], uh, uj);
        System.out.println("handshake ms=" + (System.currentTimeMillis() - t0));
        System.out.println("code host=" + uh.code + " join=" + uj.code + " equal=" + uh.code.equals(uj.code));
        System.out.println("decisions equal=" + java.util.Arrays.equals(r[0].decisions, r[1].decisions) + " " + java.util.Arrays.toString(r[0].decisions));
        System.out.println("master equal=" + java.util.Arrays.equals(r[0].master, r[1].master));

        // chat 2 chieu
        ChatSession ch = new ChatSession(new Wire(s[0]), 0, r[0].master), cj = new ChatSession(new Wire(s[1]), 1, r[1].master);
        // Wire moi tren cung socket: dung lai wire cu de tranh mat bo dem
        System.out.println("chat: (dung Wire moi tren socket da dung buffer rong - kiem tra)");
        ch.send("Xin chào, đây là tin nhắn 1 🔐");
        System.out.println("join nhan: " + cj.receive());
        cj.send("Chào lại! tin 2");
        cj.send("tin 3 " + new String(new char[3000]).replace('\0', 'x'));
        System.out.println("host nhan: " + ch.receive());
        String m3 = ch.receive();
        System.out.println("host nhan 3 len=" + m3.length());
        ch.bye();
        System.out.println("join nhan bye=" + (cj.receive() == null));

        // phat lai / sai thu tu: gui tin, chen bang goi cu
        Socket[] s2 = pair();
        Wire w1 = new Wire(s2[0]), w2 = new Wire(s2[1]);
        byte[] m = new byte[64]; new java.security.SecureRandom().nextBytes(m);
        ChatSession x = new ChatSession(w1, 0, m), y = new ChatSession(w2, 1, m);
        x.send("one"); x.send("two");
        Wire.Frame f1 = w2.read(); Wire.Frame f2 = w2.read();
        w1.write(Wire.T_MSG, f2.data); // gui tin 2 truoc -> phai bi tu choi
        try { System.out.println("LOI: nhan duoc " + y.receive()); } catch (Crypto.CryptoException e) { System.out.println("dao thu tu bi tu choi: " + e.getMessage()); }
        // sai khoa
        Socket[] s3 = pair();
        Wire a3 = new Wire(s3[0]), b3 = new Wire(s3[1]);
        byte[] m2 = m.clone(); m2[0] ^= 1;
        new ChatSession(a3, 0, m).send("bi mat");
        try { System.out.println("LOI: " + new ChatSession(b3, 1, m2).receive()); } catch (Crypto.CryptoException e) { System.out.println("sai hat giong bi tu choi: " + e.getMessage()); }
        // chong cung chieu: A gui, A doc lai (phan chieu)
        Socket[] s4 = pair();
        Wire a4 = new Wire(s4[0]), b4 = new Wire(s4[1]);
        new ChatSession(a4, 0, m).send("phan chieu");
        Wire.Frame fr = b4.read(); b4.write(Wire.T_MSG, fr.data);
        try { System.out.println("LOI: " + new ChatSession(a4, 0, m).receive()); } catch (Crypto.CryptoException e) { System.out.println("phan chieu bi tu choi: " + e.getMessage()); }

        // MITM: A <-> M(join) | M(host) <-> B
        Socket[] l = pair(), rr = pair();
        final AutoUi ua = new AutoUi("A", 1), ub = new AutoUi("B", 2), um1 = new AutoUi("M1", 5), um2 = new AutoUi("M2", 6);
        final Socket[] fl = l, fr2 = rr;
        ExecutorService ex = Executors.newFixedThreadPool(4);
        final Wire wA = new Wire(fl[0]), wM1 = new Wire(fl[1]), wM2 = new Wire(fr2[0]), wB = new Wire(fr2[1]);
        Future<?> f_a = ex.submit(new Callable<Object>() { public Object call() throws Exception { return Handshake.run(wA, 0, ua); } });
        Future<?> f_m1 = ex.submit(new Callable<Object>() { public Object call() throws Exception { return Handshake.run(wM1, 1, um1); } });
        Future<?> f_m2 = ex.submit(new Callable<Object>() { public Object call() throws Exception { return Handshake.run(wM2, 0, um2); } });
        Future<?> f_b = ex.submit(new Callable<Object>() { public Object call() throws Exception { return Handshake.run(wB, 1, ub); } });
        f_a.get(60, TimeUnit.SECONDS); f_b.get(60, TimeUnit.SECONDS); f_m1.get(60, TimeUnit.SECONDS); f_m2.get(60, TimeUnit.SECONDS);
        System.out.println("MITM: ma A=" + ua.code + " ma B=" + ub.code + " -> phat hien=" + !ua.code.equals(ub.code));

        // gian lan: ben join doi de xuat sau khi commit -> mo phong bang reveal sai
        System.out.println("XONG");
        System.exit(0);
    }
}
