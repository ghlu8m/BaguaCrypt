package com.baguacrypt.app;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Bắt tay hai máy:
 *  1) Trao đổi khóa ECDH P-256 (khóa tạm, mỗi phiên một cặp) -> khóa K0 mà người nghe lén không có.
 *  2) 10 lượt hỏi: mỗi lượt mỗi bên ĐỀ XUẤT một quẻ trong 8 quẻ (cam kết trước, tiết lộ sau nên không ai
 *     chọn theo người kia được). Hai đề xuất trùng -> chốt luôn; khác nhau -> "đồng xu chung" từ hai số
 *     ngẫu nhiên đã cam kết quyết định chọn đề xuất của ai.
 *  3) Hạt giống = HMAC(K0, bản ghi toàn bộ 10 lượt). Hạt giống đưa vào chính Crypto.deriveMaster của BaguaCrypt.
 *  4) Cả hai đối chiếu mã xác minh 6 số (chống kẻ đứng giữa) rồi mới vào phòng chat.
 */
final class Handshake {
    static final int ROUNDS = 10, OPTIONS = 8, HOST = 0, JOIN = 1;
    static final SecureRandom SR = new SecureRandom();

    static class Aborted extends Exception { Aborted(String m) { super(m); } }

    interface Ui {
        /** Chặn đến khi người dùng chọn một quẻ 0..7 (hoặc ném Aborted nếu hủy). */
        int propose(int round) throws Exception;
        void roundDone(int round, int mine, int theirs, int decision, boolean coin) throws Exception;
        /** Chặn đến khi người dùng so mã: true = khớp. */
        boolean verify(int[] decisions, String code) throws Exception;
        void status(String s);
    }

    static class Result { int[] decisions; String code; byte[] master; }

    // ---------- tiện ích ----------
    static byte[] cat(Object... parts) {
        int n = 0;
        for (Object o : parts) n += (o instanceof byte[]) ? ((byte[]) o).length : (o instanceof String) ? utf8((String) o).length : 1;
        byte[] r = new byte[n];
        int p = 0;
        for (Object o : parts) {
            if (o instanceof byte[]) { byte[] b = (byte[]) o; System.arraycopy(b, 0, r, p, b.length); p += b.length; }
            else if (o instanceof String) { byte[] b = utf8((String) o); System.arraycopy(b, 0, r, p, b.length); p += b.length; }
            else r[p++] = (byte) ((Integer) o).intValue();
        }
        return r;
    }
    static byte[] utf8(String s) { try { return s.getBytes("UTF-8"); } catch (java.io.UnsupportedEncodingException e) { throw new RuntimeException(e); } }

    static byte[] seal(byte[] key, byte[] aad, byte[] pt) throws GeneralSecurityException {
        byte[] iv = new byte[12];
        SR.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(aad);
        byte[] ct = c.doFinal(pt);
        byte[] o = new byte[12 + ct.length];
        System.arraycopy(iv, 0, o, 0, 12);
        System.arraycopy(ct, 0, o, 12, ct.length);
        return o;
    }
    static byte[] open(byte[] key, byte[] aad, byte[] in) throws Aborted {
        try {
            if (in.length < 12 + 16) throw new Aborted("Gói tin bắt tay không hợp lệ.");
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, in, 0, 12));
            c.updateAAD(aad);
            return c.doFinal(in, 12, in.length - 12);
        } catch (GeneralSecurityException e) {
            throw new Aborted("Gói tin bắt tay bị hỏng hoặc bị can thiệp.");
        }
    }

    static Wire.Frame expect(Wire w, int type) throws Exception {
        Wire.Frame f = w.read();
        if (f.type == Wire.T_BYE) throw new Aborted("Đối phương đã hủy phiên.");
        if (f.type != type) throw new IOException("E_PROTO");
        return f;
    }

    static String b64u(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < b.length; i += 3) {
            int v = (b[i] & 0xff) << 16 | (i + 1 < b.length ? (b[i + 1] & 0xff) << 8 : 0) | (i + 2 < b.length ? b[i + 2] & 0xff : 0);
            sb.append(Crypto.AL.charAt((v >>> 18) & 63)).append(Crypto.AL.charAt((v >>> 12) & 63));
            if (i + 1 < b.length) sb.append(Crypto.AL.charAt((v >>> 6) & 63));
            if (i + 2 < b.length) sb.append(Crypto.AL.charAt(v & 63));
        }
        return sb.toString();
    }

    static byte[] hmacOf(byte[] key, Object... parts) { return Crypto.hmac(key, cat(parts)); }

    // ---------- giao thức ----------
    static Result run(Wire w, int role, Ui ui) throws Exception {
        int peer = 1 - role;
        w.setTimeout(10 * 60 * 1000);
        ui.status("Đang trao đổi khóa…");

        // 1) ECDH
        KeyPairGenerator kg = KeyPairGenerator.getInstance("EC");
        kg.initialize(new ECGenParameterSpec("secp256r1"), SR);
        KeyPair kp = kg.generateKeyPair();
        byte[] mine = kp.getPublic().getEncoded();
        w.write(Wire.T_HELLO, cat(1, mine));
        byte[] hello = expect(w, Wire.T_HELLO).data;
        if (hello.length < 2 || hello[0] != 1) throw new Aborted("Phiên bản giao thức không khớp.");
        byte[] theirs = Arrays.copyOfRange(hello, 1, hello.length);
        if (Arrays.equals(mine, theirs)) throw new Aborted("Khóa nhận về trùng khóa của chính bạn (có dấu hiệu phản chiếu gói tin).");
        PublicKey pk = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(theirs));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate());
        ka.doPhase(pk, true);
        byte[] z = ka.generateSecret();
        byte[] hostPub = role == HOST ? mine : theirs, joinPub = role == HOST ? theirs : mine;
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(cat("bagua-hello", hostPub.length >> 8, hostPub.length, hostPub, joinPub.length >> 8, joinPub.length, joinPub));
        byte[] t0 = sha.digest();
        byte[] k0 = hmacOf(z, "k0", t0);
        byte[] kHs = hmacOf(k0, "hs");

        // 2) 10 lượt đề xuất
        MessageDigest tr = MessageDigest.getInstance("SHA-256");
        tr.update(t0);
        int[] dec = new int[ROUNDS];
        for (int i = 0; i < ROUNDS; i++) {
            ui.status("");
            int p = ui.propose(i);
            if (p < 0 || p >= OPTIONS) throw new Aborted("Lựa chọn không hợp lệ.");
            byte[] nonce = new byte[16];
            SR.nextBytes(nonce);
            byte[] commit = hmacOf(kHs, "commit", i, role, p, nonce);
            w.write(Wire.T_COMMIT, seal(kHs, cat(Wire.T_COMMIT, i, role), commit));
            ui.status("Đã gửi đề xuất, đang chờ đối phương…");
            byte[] theirCommit = open(kHs, cat(Wire.T_COMMIT, i, peer), expect(w, Wire.T_COMMIT).data);
            w.write(Wire.T_REVEAL, seal(kHs, cat(Wire.T_REVEAL, i, role), cat(p, nonce)));
            byte[] rv = open(kHs, cat(Wire.T_REVEAL, i, peer), expect(w, Wire.T_REVEAL).data);
            if (rv.length != 17 || (rv[0] & 0xff) >= OPTIONS) throw new Aborted("Gói tiết lộ không hợp lệ.");
            int tp = rv[0] & 0xff;
            byte[] tn = Arrays.copyOfRange(rv, 1, 17);
            if (!MessageDigest.isEqual(hmacOf(kHs, "commit", i, peer, tp, tn), theirCommit))
                throw new Aborted("Đề xuất của đối phương không khớp cam kết trước đó — hủy phiên.");
            int pH = role == HOST ? p : tp, pJ = role == HOST ? tp : p;
            byte[] nH = role == HOST ? nonce : tn, nJ = role == HOST ? tn : nonce;
            boolean coin = pH != pJ;
            int d = !coin ? pH : (((nH[0] ^ nJ[0]) & 1) == 0 ? pH : pJ);
            dec[i] = d;
            tr.update(cat(i, pH, pJ, d, nH, nJ));
            ui.roundDone(i, p, tp, d, coin);
        }

        // 3) hạt giống + mã xác minh
        byte[] th = tr.digest();
        byte[] seedBytes = hmacOf(k0, "seed", th);
        byte[] salt = Arrays.copyOf(hmacOf(k0, "salt", th), 16);
        final String seed = b64u(seedBytes);
        final byte[] fsalt = salt;
        FutureTask<byte[]> mk = new FutureTask<byte[]>(new Callable<byte[]>() {
            public byte[] call() throws Exception { return Crypto.deriveMaster(seed, fsalt); }
        });
        Thread kt = new Thread(mk);
        kt.setDaemon(true);
        kt.start();
        byte[] sas = hmacOf(seedBytes, "sas");
        long v = (((sas[0] & 0xffL) << 24) | ((sas[1] & 0xffL) << 16) | ((sas[2] & 0xffL) << 8) | (sas[3] & 0xffL)) % 1000000L;
        String code = String.format(Locale.US, "%03d %03d", v / 1000, v % 1000);

        ui.status("");
        boolean ok = ui.verify(dec, code);
        if (!ok) {
            try { w.write(Wire.T_BYE, new byte[0]); } catch (IOException ignored) { }
            throw new Aborted("Bạn đã hủy: mã xác minh không khớp.");
        }
        ui.status("Đang chờ đối phương xác nhận…");
        w.write(Wire.T_CONFIRM, seal(kHs, cat(Wire.T_CONFIRM, 255, role), hmacOf(seedBytes, "confirm", role)));
        byte[] pc = open(kHs, cat(Wire.T_CONFIRM, 255, peer), expect(w, Wire.T_CONFIRM).data);
        if (!MessageDigest.isEqual(pc, hmacOf(seedBytes, "confirm", peer)))
            throw new Aborted("Hai bên không có cùng hạt giống — hủy phiên.");
        ui.status("Đang dựng khóa 100 lớp (vài giây)…");
        Result r = new Result();
        r.decisions = dec;
        r.code = code;
        r.master = mk.get();
        return r;
    }
}
