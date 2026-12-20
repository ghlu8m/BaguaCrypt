package com.baguacrypt.app;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import java.security.GeneralSecurityException;
import java.text.Normalizer;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.zip.Deflater;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** 49 lớp biến đổi phụ thuộc hạt giống + 1 lớp AES-256-GCM ngoài cùng = 50 lớp. */
public class Crypto {
    public static final int LAYERS = 100;
    static final int CUSTOM = LAYERS - 1;
    static final int ITER = 100000;
    static final int SC_N = 32768, SC_R = 8, SC_P = 2;
    static final int BLOCK = 4096;
    static final String AL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    public static class Meta { public int type; public String name = ""; public long size; public String sha256 = ""; public boolean verified; }

    public interface Progress { void update(long done); boolean cancelled(); }

    public static class CryptoException extends Exception {
        public CryptoException(String m) { super(m); }
    }

    // ---------- tiện ích ----------
    static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(data);
        } catch (GeneralSecurityException e) { throw new RuntimeException(e); }
    }
    static byte[] hmac(byte[] key, String s) {
        try { return hmac(key, s.getBytes("UTF-8")); } catch (java.io.UnsupportedEncodingException e) { throw new RuntimeException(e); }
    }

    static byte[] pbkdf2(byte[] pw, byte[] salt, int iter, int len) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pw, "HmacSHA256"));
            int blocks = (len + 31) / 32;
            byte[] out = new byte[blocks * 32];
            for (int b = 1; b <= blocks; b++) {
                byte[] s = new byte[salt.length + 4];
                System.arraycopy(salt, 0, s, 0, salt.length);
                s[salt.length] = (byte) (b >>> 24); s[salt.length + 1] = (byte) (b >>> 16);
                s[salt.length + 2] = (byte) (b >>> 8); s[salt.length + 3] = (byte) b;
                byte[] u = mac.doFinal(s);
                byte[] t = u.clone();
                for (int i = 1; i < iter; i++) {
                    u = mac.doFinal(u);
                    for (int k = 0; k < 32; k++) t[k] ^= u[k];
                }
                System.arraycopy(t, 0, out, (b - 1) * 32, 32);
            }
            byte[] r = new byte[len];
            System.arraycopy(out, 0, r, 0, len);
            return r;
        } catch (GeneralSecurityException e) { throw new RuntimeException(e); }
    }


    // ---------- scrypt (RFC 7914) ----------
    static int rotl(int x, int n) { return (x << n) | (x >>> (32 - n)); }
    static void salsa8(int[] b) { salsaN(b, 4); }
    static void salsaN(int[] b, int dr) {
        int[] x = b.clone();
        for (int i = 0; i < dr; i++) {
            x[4] ^= rotl(x[0] + x[12], 7);  x[8] ^= rotl(x[4] + x[0], 9);
            x[12] ^= rotl(x[8] + x[4], 13); x[0] ^= rotl(x[12] + x[8], 18);
            x[9] ^= rotl(x[5] + x[1], 7);   x[13] ^= rotl(x[9] + x[5], 9);
            x[1] ^= rotl(x[13] + x[9], 13); x[5] ^= rotl(x[1] + x[13], 18);
            x[14] ^= rotl(x[10] + x[6], 7); x[2] ^= rotl(x[14] + x[10], 9);
            x[6] ^= rotl(x[2] + x[14], 13); x[10] ^= rotl(x[6] + x[2], 18);
            x[3] ^= rotl(x[15] + x[11], 7); x[7] ^= rotl(x[3] + x[15], 9);
            x[11] ^= rotl(x[7] + x[3], 13); x[15] ^= rotl(x[11] + x[7], 18);
            x[1] ^= rotl(x[0] + x[3], 7);   x[2] ^= rotl(x[1] + x[0], 9);
            x[3] ^= rotl(x[2] + x[1], 13);  x[0] ^= rotl(x[3] + x[2], 18);
            x[6] ^= rotl(x[5] + x[4], 7);   x[7] ^= rotl(x[6] + x[5], 9);
            x[4] ^= rotl(x[7] + x[6], 13);  x[5] ^= rotl(x[4] + x[7], 18);
            x[11] ^= rotl(x[10] + x[9], 7); x[8] ^= rotl(x[11] + x[10], 9);
            x[9] ^= rotl(x[8] + x[11], 13); x[10] ^= rotl(x[9] + x[8], 18);
            x[12] ^= rotl(x[15] + x[14], 7); x[13] ^= rotl(x[12] + x[15], 9);
            x[14] ^= rotl(x[13] + x[12], 13); x[15] ^= rotl(x[14] + x[13], 18);
        }
        for (int i = 0; i < 16; i++) b[i] += x[i];
    }
    static void blockMix(int[] B, int[] Y, int r) {
        int[] X = new int[16];
        System.arraycopy(B, (2 * r - 1) * 16, X, 0, 16);
        for (int i = 0; i < 2 * r; i++) {
            for (int k = 0; k < 16; k++) X[k] ^= B[i * 16 + k];
            salsa8(X);
            System.arraycopy(X, 0, Y, ((i & 1) == 0 ? i / 2 : r + i / 2) * 16, 16);
        }
        System.arraycopy(Y, 0, B, 0, 32 * r);
    }
    static void roMix(byte[] B, int off, int r, int N) {
        int w = 32 * r;
        int[] X = new int[w], Y = new int[w], V = new int[N * w];
        for (int i = 0; i < w; i++) {
            int o = off + 4 * i;
            X[i] = (B[o] & 0xff) | ((B[o + 1] & 0xff) << 8) | ((B[o + 2] & 0xff) << 16) | ((B[o + 3] & 0xff) << 24);
        }
        for (int i = 0; i < N; i++) { System.arraycopy(X, 0, V, i * w, w); blockMix(X, Y, r); }
        for (int i = 0; i < N; i++) {
            int j = X[(2 * r - 1) * 16] & (N - 1);
            for (int k = 0; k < w; k++) X[k] ^= V[j * w + k];
            blockMix(X, Y, r);
        }
        for (int i = 0; i < w; i++) {
            int o = off + 4 * i;
            B[o] = (byte) X[i]; B[o + 1] = (byte) (X[i] >>> 8); B[o + 2] = (byte) (X[i] >>> 16); B[o + 3] = (byte) (X[i] >>> 24);
        }
    }
    static byte[] scrypt(byte[] pw, byte[] salt, int N, int r, int p, int dkLen) {
        byte[] B = pbkdf2(pw, salt, 1, p * 128 * r);
        for (int i = 0; i < p; i++) roMix(B, i * 128 * r, r, N);
        return pbkdf2(pw, B, 1, dkLen);
    }
    /** hạt giống -> khóa chủ 64 byte: scrypt (tốn RAM) rồi PBKDF2 (tốn CPU). */
    static byte[] deriveMaster(String seed, byte[] salt) throws Exception {
        byte[] sb = seed.getBytes("UTF-8");
        byte[] k1 = scrypt(sb, salt, SC_N, SC_R, SC_P, 64);
        byte[] salt2 = hmac(salt, "mx50-kdf2");
        return pbkdf2(k1, salt2, ITER, 64);
    }

    /** Bộ sinh số giả ngẫu nhiên xác định từ hạt giống (HMAC-SHA256 ở chế độ đếm). */
    static class Rng {
        final byte[] key; long ctr = 0; byte[] buf = new byte[0]; int pos = 0;
        Rng(byte[] k, String label) { key = hmac(k, label); }
        int u8() {
            if (pos >= buf.length) {
                byte[] c = new byte[8];
                for (int i = 0; i < 8; i++) c[i] = (byte) (ctr >>> (56 - 8 * i));
                ctr++;
                buf = hmac(key, c); pos = 0;
            }
            return buf[pos++] & 0xff;
        }
        int next(int bound) {
            long range = 1L << 32;
            long limit = range - (range % bound);
            while (true) {
                long v = ((long) u8() << 24) | ((long) u8() << 16) | ((long) u8() << 8) | u8();
                if (v < limit) return (int) (v % bound);
            }
        }
    }

    static int[] shuffle(int n, Rng r) {
        int[] p = new int[n];
        for (int i = 0; i < n; i++) p[i] = i;
        for (int i = n - 1; i > 0; i--) {
            int j = r.next(i + 1);
            int t = p[i]; p[i] = p[j]; p[j] = t;
        }
        return p;
    }

    static byte[] keystream(byte[] lk, String tag, int n) throws GeneralSecurityException {
        byte[] key = hmac(lk, "ks" + tag);
        byte[] iv = new byte[16];
        System.arraycopy(hmac(lk, "iv" + tag), 0, iv, 0, 16);
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c.doFinal(new byte[n]);
    }

    static void diffuse(byte[] d, boolean forward, int r, boolean enc) {
        int n = d.length, prev = 0;
        for (int t = 0; t < n; t++) {
            int k = forward ? t : n - 1 - t;
            int o = d[k] & 0xff, v = (o ^ rot8(prev, r)) & 0xff;
            d[k] = (byte) v;
            prev = enc ? v : o;
        }
    }

    static int rot8(int x, int r) { return ((x << r) | (x >>> (8 - r))) & 0xff; }

    // ---------- 30 loại lớp ----------
    public static final int TYPES = 30;

    /** Thứ tự loại lớp: nhiều lượt xáo trộn đủ 30 loại, nên mỗi loại xuất hiện ít nhất 2 lần; thứ tự do hạt giống quyết định. */
    static int typeOf(byte[] master, int i) {
        Rng r = new Rng(master, "typeseq");
        int reps = (CUSTOM + TYPES - 1) / TYPES + 1;
        int[] seq = new int[reps * TYPES];
        for (int rep = 0; rep < reps; rep++) System.arraycopy(shuffle(TYPES, r), 0, seq, rep * TYPES, TYPES);
        return seq[i];
    }

    static byte[] layer(byte[] d, int i, byte[] master, boolean enc) throws GeneralSecurityException {
        return layerT(d, i, master, enc, typeOf(master, i));
    }

    static byte[] layerT(byte[] d, int i, byte[] master, boolean enc, int type) throws GeneralSecurityException {
        byte[] lk = hmac(master, "layer" + i);
        int n = d.length;
        switch (type) {
            case 0: { // AES-256-CTR
                byte[] iv = new byte[16];
                System.arraycopy(hmac(master, "civ" + i), 0, iv, 0, 16);
                Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(lk, "AES"), new IvParameterSpec(iv));
                return c.doFinal(d);
            }
            case 1: { // hoán đổi byte (S-box xáo theo hạt giống)
                int[] p = shuffle(256, new Rng(lk, "sbox"));
                int[] t = new int[256];
                for (int k = 0; k < 256; k++) { if (enc) t[k] = p[k]; else t[p[k]] = k; }
                for (int k = 0; k < n; k++) d[k] = (byte) t[d[k] & 0xff];
                return d;
            }
            case 2: { // xáo trộn vị trí theo khối 4096 byte
                byte[] o = new byte[n];
                int[] full = null;
                for (int off = 0; off < n; off += BLOCK) {
                    int len = Math.min(BLOCK, n - off);
                    int[] p;
                    if (len == BLOCK) {
                        if (full == null) full = shuffle(BLOCK, new Rng(lk, "t" + BLOCK));
                        p = full;
                    } else p = shuffle(len, new Rng(lk, "t" + len));
                    if (enc) { for (int j = 0; j < len; j++) o[off + j] = d[off + p[j]]; }
                    else { for (int j = 0; j < len; j++) o[off + p[j]] = d[off + j]; }
                }
                return o;
            }
            case 3: { // cộng/trừ theo dãy khóa (mod 256)
                byte[] ks = keystream(lk, "add", n);
                if (enc) for (int k = 0; k < n; k++) d[k] = (byte) (d[k] + ks[k]);
                else for (int k = 0; k < n; k++) d[k] = (byte) (d[k] - ks[k]);
                return d;
            }
            case 4: { // xor + xoay bit + móc xích byte trước
                byte[] ks = keystream(lk, "rot", n);
                int prev = 0;
                if (enc) {
                    for (int k = 0; k < n; k++) {
                        int kk = ks[k] & 0xff, r = (kk >>> 5) & 7;
                        int x = (d[k] ^ kk) & 0xff;
                        int c = rot8(x, r) ^ prev;
                        d[k] = (byte) c; prev = c;
                    }
                } else {
                    for (int k = 0; k < n; k++) {
                        int kk = ks[k] & 0xff, r = (kk >>> 5) & 7;
                        int c = d[k] & 0xff;
                        int y = c ^ prev; prev = c;
                        int x = rot8(y, (8 - r) & 7);
                        d[k] = (byte) (x ^ kk);
                    }
                }
                return d;
            }
            case 5: { // khuếch tán hai chiều (mã hóa: xuôi rồi ngược; giải mã: ngược rồi xuôi)
                if (enc) { diffuse(d, true, 3, true); diffuse(d, false, 5, true); }
                else { diffuse(d, false, 5, false); diffuse(d, true, 3, false); }
                return d;
            }
            case 6: { // nhân lẻ + cộng dãy khóa (mod 256)
                int m = (hmac(lk, "mul")[0] & 0xff) | 1;
                int inv = 1;
                for (int x = 1; x < 256; x += 2) if (((m * x) & 255) == 1) { inv = x; break; }
                byte[] ks = keystream(lk, "aff", n);
                if (enc) for (int k = 0; k < n; k++) d[k] = (byte) ((d[k] & 0xff) * m + ks[k]);
                else for (int k = 0; k < n; k++) d[k] = (byte) (((d[k] & 0xff) - (ks[k] & 0xff)) * inv);
                return d;
            }
            case 7: { // ChaCha20 (tự cài đặt)
                xorWith(d, chachaStream(lk, Arrays.copyOf(hmac(lk, "cn"), 12), n));
                return d;
            }
            case 8: { // XTEA ở chế độ CTR
                xorWith(d, xteaStream(Arrays.copyOf(hmac(lk, "xtea"), 16), n));
                return d;
            }
            case 9: { // RC4 bỏ 3072 byte đầu
                xorWith(d, rc4Stream(hmac(lk, "rc4"), n));
                return d;
            }
            case 10: { // xoay vòng từng khối 256 byte theo độ lệch khóa
                int nb = (n + 255) / 256;
                byte[] ks = keystream(lk, "brot", nb * 2);
                byte[] o = new byte[n];
                for (int b = 0, off = 0; off < n; b++, off += 256) {
                    int len = Math.min(256, n - off);
                    int sft = (((ks[2 * b] & 0xff) << 8) | (ks[2 * b + 1] & 0xff)) % len;
                    if (enc) { for (int j = 0; j < len; j++) o[off + (j + sft) % len] = d[off + j]; }
                    else { for (int j = 0; j < len; j++) o[off + j] = d[off + (j + sft) % len]; }
                }
                return o;
            }
            case 11: { // cắt ngang (shear) hai byte một cặp, mod 256
                byte[] h = hmac(lk, "shear");
                int mm = (h[0] & 0xff) | 1, nn = (h[1] & 0xff) | 1;
                for (int k = 0; k + 1 < n; k += 2) {
                    int a = d[k] & 0xff, b = d[k + 1] & 0xff;
                    if (enc) { a = (a + b * mm) & 255; b = (b + a * nn) & 255; }
                    else { b = (b - a * nn) & 255; a = (a - b * mm) & 255; }
                    d[k] = (byte) a; d[k + 1] = (byte) b;
                }
                return d;
            }
            case 12: { // dòng khóa từ SHA-256 đếm
                xorWith(d, sha256Stream(lk, n));
                return d;
            }
            case 13: { // Salsa20/20 (tự cài đặt)
                xorWith(d, salsa20Stream(lk, Arrays.copyOf(hmac(lk, "sn"), 8), n));
                return d;
            }
            case 14: { // Speck64/128 ở chế độ CTR
                xorWith(d, speckStream(Arrays.copyOf(hmac(lk, "speck"), 16), n));
                return d;
            }
            case 15: { // Vigenère (cộng theo khóa lặp 32 byte)
                byte[] key = hmac(lk, "vig");
                if (enc) for (int k = 0; k < n; k++) d[k] = (byte) (d[k] + key[k & 31]);
                else for (int k = 0; k < n; k++) d[k] = (byte) (d[k] - key[k & 31]);
                return d;
            }
            case 16: { // chuyển vị ma trận bit 8x8 (mỗi nhóm 8 byte)
                for (int off = 0; off + 8 <= n; off += 8) bitTranspose(d, off);
                return d;
            }
            case 17: { // hàng rào ray (rail fence) theo khối 4096 byte
                int rails = 2 + (hmac(lk, "rail")[0] & 0xff) % 8;
                byte[] o = new byte[n];
                int[] full = null;
                for (int off = 0; off < n; off += BLOCK) {
                    int len = Math.min(BLOCK, n - off);
                    int[] ord;
                    if (len == BLOCK) { if (full == null) full = railOrder(BLOCK, rails); ord = full; }
                    else ord = railOrder(len, rails);
                    if (enc) { for (int j = 0; j < len; j++) o[off + j] = d[off + ord[j]]; }
                    else { for (int j = 0; j < len; j++) o[off + ord[j]] = d[off + j]; }
                }
                return o;
            }
            case 18: { // Autokey: khóa lặp cộng thêm byte bản rõ liền trước
                byte[] key = hmac(lk, "auto");
                int prev = 0;
                if (enc) {
                    for (int k = 0; k < n; k++) { int pl = d[k] & 0xff; d[k] = (byte) (pl + key[k & 31] + prev); prev = pl; }
                } else {
                    for (int k = 0; k < n; k++) { int pl = ((d[k] & 0xff) - key[k & 31] - prev) & 0xff; d[k] = (byte) pl; prev = pl; }
                }
                return d;
            }
            case 19: { // xoshiro256** làm dòng khóa
                xorWith(d, xoshiroStream(hmac(lk, "xosh"), n));
                return d;
            }
            case 20: { // mạng Feistel 128 bit, 12 vòng
                long[] rk = new long[12];
                for (int q = 0; q < 3; q++) { byte[] h = hmac(lk, "feis" + q); for (int w = 0; w < 4; w++) rk[q * 4 + w] = getLong(h, 8 * w); }
                int full = n & ~15;
                for (int off = 0; off < full; off += 16) feistel(d, off, rk, enc);
                if (full < n) { byte[] kt = hmac(lk, "feistail"); for (int k = full; k < n; k++) d[k] ^= kt[(k - full) & 31]; }
                return d;
            }
            case 21: { // chuyển vị cột có khóa, theo khối 4096 byte
                int w = 5 + (hmac(lk, "col")[0] & 0xff) % 12;
                int[] co = shuffle(w, new Rng(lk, "colo"));
                byte[] o = new byte[n];
                int[] full = null;
                for (int off = 0; off < n; off += BLOCK) {
                    int len = Math.min(BLOCK, n - off);
                    int[] ord;
                    if (len == BLOCK) { if (full == null) full = columnOrder(BLOCK, w, co); ord = full; }
                    else ord = columnOrder(len, w, co);
                    if (enc) { for (int j = 0; j < len; j++) o[off + j] = d[off + ord[j]]; }
                    else { for (int j = 0; j < len; j++) o[off + ord[j]] = d[off + j]; }
                }
                return o;
            }
            case 22: { // Hill 3x3 trên Z256
                int[] m = hillMatrix(lk);
                int[] u = enc ? m : hillInverse(m);
                for (int off = 0; off + 3 <= n; off += 3) {
                    int x0 = d[off] & 0xff, x1 = d[off + 1] & 0xff, x2 = d[off + 2] & 0xff;
                    d[off] = (byte) (u[0] * x0 + u[1] * x1 + u[2] * x2);
                    d[off + 1] = (byte) (u[3] * x0 + u[4] * x1 + u[5] * x2);
                    d[off + 2] = (byte) (u[6] * x0 + u[7] * x1 + u[8] * x2);
                }
                int rem = n % 3;
                if (rem > 0) { byte[] kt = hmac(lk, "hilltail"); for (int k = n - rem; k < n; k++) d[k] ^= kt[k - (n - rem)]; }
                return d;
            }
            case 23: { // LFSR 64 bit
                xorWith(d, lfsrStream(hmac(lk, "lfsr"), n));
                return d;
            }
            case 24: { // PCG32
                xorWith(d, pcgStream(hmac(lk, "pcg"), n));
                return d;
            }
            case 25: { // Mersenne Twister MT19937
                xorWith(d, mtStream(hmac(lk, "mt"), n));
                return d;
            }
            case 26: { // XXTEA trên cả khối (khối rất rộng)
                int words = n / 4;
                byte[] kb = hmac(lk, "xxtea");
                int[] key = new int[4];
                for (int q = 0; q < 4; q++) key[q] = le32(kb, 4 * q);
                if (words >= 2) {
                    int[] v = new int[words];
                    for (int q = 0; q < words; q++) v[q] = le32(d, 4 * q);
                    if (enc) xxteaEnc(v, key); else xxteaDec(v, key);
                    for (int q = 0; q < words; q++) for (int k = 0; k < 4; k++) d[4 * q + k] = (byte) (v[q] >>> (8 * k));
                    for (int k = words * 4; k < n; k++) d[k] ^= kb[16 + (k - words * 4)];
                } else for (int k = 0; k < n; k++) d[k] ^= kb[16 + k];
                return d;
            }
            case 27: { // xáo bài hoàn hảo (riffle) nhiều vòng
                int rounds = 2 + (hmac(lk, "riffle")[0] & 0xff) % 7;
                byte[] cur = d;
                for (int r = 0; r < rounds; r++) cur = riffle(cur, enc);
                return cur;
            }
            case 28: { // xoay vòng bit cả khối
                if (n == 0) return d;
                long raw = getLong(hmac(lk, "brot2"), 0) >>> 1;
                int sft = 1 + (int) (raw % (8L * n - 1));
                return rotBits(d, enc ? sft : (int) (8L * n - sft));
            }
            default: { // 29: ChaCha12
                xorWith(d, chachaStreamR(lk, Arrays.copyOf(hmac(lk, "c12n"), 12), n, 6));
                return d;
            }
        }
    }


    static byte[] salsa20Stream(byte[] key, byte[] nonce8, int n) {
        int[] st = new int[16];
        st[0] = 0x61707865; st[5] = 0x3320646e; st[10] = 0x79622d32; st[15] = 0x6b206574;
        for (int i = 0; i < 4; i++) { st[1 + i] = le32(key, 4 * i); st[11 + i] = le32(key, 16 + 4 * i); }
        st[6] = le32(nonce8, 0); st[7] = le32(nonce8, 4);
        byte[] out = new byte[n];
        int[] x = new int[16];
        for (int pos = 0; pos < n; pos += 64) {
            System.arraycopy(st, 0, x, 0, 16);
            salsaN(x, 10);
            for (int i = 0; i < 16; i++)
                for (int k = 0; k < 4; k++) { int o = pos + 4 * i + k; if (o < n) out[o] = (byte) (x[i] >>> (8 * k)); }
            if (++st[8] == 0) st[9]++;
        }
        return out;
    }

    static int ror(int x, int r) { return (x >>> r) | (x << (32 - r)); }

    static void speckKeys(byte[] key16, int[] rk) {
        int[] l = new int[rk.length + 3];
        l[0] = le32(key16, 4); l[1] = le32(key16, 8); l[2] = le32(key16, 12);
        rk[0] = le32(key16, 0);
        for (int i = 0; i < rk.length - 1; i++) {
            l[i + 3] = (rk[i] + ror(l[i], 8)) ^ i;
            rk[i + 1] = rotl(rk[i], 3) ^ l[i + 3];
        }
    }

    static long speckBlock(int x, int y, int[] rk) {
        for (int i = 0; i < rk.length; i++) { x = (ror(x, 8) + y) ^ rk[i]; y = rotl(y, 3) ^ x; }
        return ((long) x << 32) | (y & 0xffffffffL);
    }

    static byte[] speckStream(byte[] key16, int n) {
        int[] rk = new int[27];
        speckKeys(key16, rk);
        byte[] out = new byte[n];
        long ctr = 0;
        for (int pos = 0; pos < n; pos += 8, ctr++) {
            long blk = speckBlock((int) ctr, (int) (ctr >>> 32) ^ 0x2545F491, rk);
            for (int j = 0; j < 8 && pos + j < n; j++) out[pos + j] = (byte) (blk >>> (8 * j));
        }
        return out;
    }

    static void bitTranspose(byte[] d, int off) {
        int[] b = new int[8];
        for (int i = 0; i < 8; i++) b[i] = d[off + i] & 0xff;
        for (int j = 0; j < 8; j++) {
            int v = 0;
            for (int i = 0; i < 8; i++) v |= ((b[i] >>> j) & 1) << i;
            d[off + j] = (byte) v;
        }
    }

    static int[] railOrder(int len, int rails) {
        int[] ord = new int[len];
        int idx = 0, cycle = 2 * (rails - 1);
        for (int rail = 0; rail < rails; rail++) {
            for (int i = rail; i < len; i += cycle) {
                ord[idx++] = i;
                if (rail > 0 && rail < rails - 1) {
                    int j = i + cycle - 2 * rail;
                    if (j < len) ord[idx++] = j;
                }
            }
        }
        return ord;
    }

    static byte[] xoshiroStream(byte[] key, int n) {
        long[] s = new long[4];
        long z = 0;
        for (int i = 0; i < 8; i++) z = (z << 8) | (key[i] & 0xff);
        for (int i = 0; i < 4; i++) { // splitmix64
            z += 0x9E3779B97F4A7C15L;
            long t = z;
            t = (t ^ (t >>> 30)) * 0xBF58476D1CE4E5B9L;
            t = (t ^ (t >>> 27)) * 0x94D049BB133111EBL;
            s[i] = t ^ (t >>> 31);
        }
        byte[] out = new byte[n];
        for (int pos = 0; pos < n; pos += 8) {
            long res = Long.rotateLeft(s[1] * 5, 7) * 9;
            long t = s[1] << 17;
            s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = Long.rotateLeft(s[3], 45);
            for (int j = 0; j < 8 && pos + j < n; j++) out[pos + j] = (byte) (res >>> (8 * j));
        }
        return out;
    }


    static long getLong(byte[] b, int o) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[o + i] & 0xff);
        return v;
    }
    static void putLong(byte[] b, int o, long v) { for (int i = 0; i < 8; i++) b[o + i] = (byte) (v >>> (56 - 8 * i)); }

    static long feistelF(long x, long k) {
        x ^= k;
        x *= 0xD6E8FEB86659FD93L;
        x ^= x >>> 32;
        x *= 0xD6E8FEB86659FD93L;
        return Long.rotateLeft(x, 29);
    }
    static void feistel(byte[] d, int off, long[] rk, boolean enc) {
        long l = getLong(d, off), r = getLong(d, off + 8);
        if (enc) { for (int i = 0; i < rk.length; i++) { long t = l ^ feistelF(r, rk[i]); l = r; r = t; } }
        else { for (int i = rk.length - 1; i >= 0; i--) { long t = r ^ feistelF(l, rk[i]); r = l; l = t; } }
        putLong(d, off, l); putLong(d, off + 8, r);
    }

    static int[] columnOrder(int len, int w, int[] colOrder) {
        int[] ord = new int[len];
        int idx = 0;
        for (int c = 0; c < w; c++) for (int i = colOrder[c]; i < len; i += w) ord[idx++] = i;
        return ord;
    }

    static int[] hillMatrix(byte[] lk) {
        int[] m = new int[9];
        Rng r = new Rng(lk, "hill");
        while (true) {
            for (int i = 0; i < 9; i++) m[i] = r.u8();
            int det = m[0] * (m[4] * m[8] - m[5] * m[7]) - m[1] * (m[3] * m[8] - m[5] * m[6]) + m[2] * (m[3] * m[7] - m[4] * m[6]);
            if ((det & 1) == 1) return m;
        }
    }
    static int[] hillInverse(int[] m) {
        int det = (m[0] * (m[4] * m[8] - m[5] * m[7]) - m[1] * (m[3] * m[8] - m[5] * m[6]) + m[2] * (m[3] * m[7] - m[4] * m[6])) & 255;
        int inv = 1;
        for (int x = 1; x < 256; x += 2) if (((det * x) & 255) == 1) { inv = x; break; }
        int c00 = m[4] * m[8] - m[5] * m[7], c01 = -(m[3] * m[8] - m[5] * m[6]), c02 = m[3] * m[7] - m[4] * m[6];
        int c10 = -(m[1] * m[8] - m[2] * m[7]), c11 = m[0] * m[8] - m[2] * m[6], c12 = -(m[0] * m[7] - m[1] * m[6]);
        int c20 = m[1] * m[5] - m[2] * m[4], c21 = -(m[0] * m[5] - m[2] * m[3]), c22 = m[0] * m[4] - m[1] * m[3];
        int[] a = {c00, c10, c20, c01, c11, c21, c02, c12, c22};
        for (int i = 0; i < 9; i++) a[i] = (a[i] * inv) & 255;
        return a;
    }

    static byte[] lfsrStream(byte[] key, int n) {
        long st = getLong(key, 0) | 1L;
        byte[] out = new byte[n];
        for (int i = 0; i < 64; i++) st = (st >>> 1) ^ (-(st & 1) & 0xD800000000000000L);
        for (int k = 0; k < n; k++) {
            int b = 0;
            for (int j = 0; j < 8; j++) { b = (b << 1) | (int) (st & 1); st = (st >>> 1) ^ (-(st & 1) & 0xD800000000000000L); }
            out[k] = (byte) b;
        }
        return out;
    }

    static byte[] pcgStream(byte[] key, int n) {
        long seed = getLong(key, 0), seq = getLong(key, 8);
        long inc = (seq << 1) | 1L, state = 0;
        state = state * 6364136223846793005L + inc;
        state += seed;
        state = state * 6364136223846793005L + inc;
        byte[] out = new byte[n];
        for (int pos = 0; pos < n; pos += 4) {
            long old = state;
            state = old * 6364136223846793005L + inc;
            int xs = (int) (((old >>> 18) ^ old) >>> 27);
            int rot = (int) (old >>> 59);
            int v = (xs >>> rot) | (xs << ((-rot) & 31));
            for (int j = 0; j < 4 && pos + j < n; j++) out[pos + j] = (byte) (v >>> (8 * j));
        }
        return out;
    }

    static int[] mtInit(int[] key) {
        int[] mt = new int[624];
        mt[0] = 19650218;
        for (int i = 1; i < 624; i++) mt[i] = 1812433253 * (mt[i - 1] ^ (mt[i - 1] >>> 30)) + i;
        int i = 1, j = 0;
        for (int k = Math.max(624, key.length); k > 0; k--) {
            mt[i] = (mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >>> 30)) * 1664525)) + key[j] + j;
            i++; j++;
            if (i >= 624) { mt[0] = mt[623]; i = 1; }
            if (j >= key.length) j = 0;
        }
        for (int k = 623; k > 0; k--) {
            mt[i] = (mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >>> 30)) * 1566083941)) - i;
            i++;
            if (i >= 624) { mt[0] = mt[623]; i = 1; }
        }
        mt[0] = 0x80000000;
        return mt;
    }
    static void mtGen(int[] mt) {
        for (int k = 0; k < 624; k++) {
            int y = (mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7fffffff);
            mt[k] = mt[(k + 397) % 624] ^ (y >>> 1) ^ ((y & 1) != 0 ? 0x9908b0df : 0);
        }
    }
    static int mtTemper(int y) {
        y ^= y >>> 11; y ^= (y << 7) & 0x9d2c5680; y ^= (y << 15) & 0xefc60000; y ^= y >>> 18;
        return y;
    }
    static byte[] mtStream(byte[] key, int n) {
        int[] kw = new int[8];
        for (int i = 0; i < 8; i++) kw[i] = le32(key, 4 * i);
        int[] mt = mtInit(kw);
        byte[] out = new byte[n];
        int idx = 624;
        for (int pos = 0; pos < n; pos += 4) {
            if (idx >= 624) { mtGen(mt); idx = 0; }
            int v = mtTemper(mt[idx++]);
            for (int j = 0; j < 4 && pos + j < n; j++) out[pos + j] = (byte) (v >>> (8 * j));
        }
        return out;
    }

    static final int XD = 0x9E3779B9;
    static int xmx(int sum, int y, int z, int p, int e, int[] k) {
        return (((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) ^ ((sum ^ y) + (k[(p & 3) ^ e] ^ z));
    }
    static void xxteaEnc(int[] v, int[] k) {
        int n = v.length, rounds = 6 + 52 / n, sum = 0, z = v[n - 1], y;
        while (rounds-- > 0) {
            sum += XD;
            int e = (sum >>> 2) & 3;
            int p;
            for (p = 0; p < n - 1; p++) { y = v[p + 1]; z = v[p] += xmx(sum, y, z, p, e, k); }
            y = v[0]; z = v[n - 1] += xmx(sum, y, z, p, e, k);
        }
    }
    static void xxteaDec(int[] v, int[] k) {
        int n = v.length, rounds = 6 + 52 / n, sum = rounds * XD, y = v[0], z;
        while (rounds-- > 0) {
            int e = (sum >>> 2) & 3;
            int p;
            for (p = n - 1; p > 0; p--) { z = v[p - 1]; y = v[p] -= xmx(sum, y, z, p, e, k); }
            z = v[n - 1]; y = v[0] -= xmx(sum, y, z, p, e, k);
            sum -= XD;
        }
    }

    static byte[] riffle(byte[] in, boolean enc) {
        int n = in.length, half = (n + 1) / 2;
        byte[] o = new byte[n];
        if (enc) { for (int i = 0; i < half; i++) o[2 * i] = in[i]; for (int i = 0; i < n / 2; i++) o[2 * i + 1] = in[half + i]; }
        else { for (int i = 0; i < half; i++) o[i] = in[2 * i]; for (int i = 0; i < n / 2; i++) o[half + i] = in[2 * i + 1]; }
        return o;
    }

    static byte[] rotBits(byte[] d, int s) {
        int n = d.length, bs = (s / 8) % n, b = s % 8;
        byte[] o = new byte[n];
        for (int i = 0; i < n; i++) {
            int hi = d[(i + bs) % n] & 0xff, lo = d[(i + bs + 1) % n] & 0xff;
            o[i] = (byte) (((hi << b) | (lo >>> (8 - b))) & 0xff);
        }
        return o;
    }


    static void xorWith(byte[] d, byte[] ks) { for (int k = 0; k < d.length; k++) d[k] ^= ks[k]; }

    static void qr(int[] x, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
    }
    static int le32(byte[] b, int o) { return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8) | ((b[o + 2] & 0xff) << 16) | ((b[o + 3] & 0xff) << 24); }

    static byte[] chachaStream(byte[] key, byte[] nonce, int n) { return chachaStreamR(key, nonce, n, 10); }

    static byte[] chachaStreamR(byte[] key, byte[] nonce, int n, int dr) {
        int[] st = new int[16];
        st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) st[4 + i] = le32(key, 4 * i);
        st[12] = 0;
        for (int i = 0; i < 3; i++) st[13 + i] = le32(nonce, 4 * i);
        byte[] out = new byte[n];
        int[] x = new int[16];
        for (int pos = 0; pos < n; pos += 64) {
            System.arraycopy(st, 0, x, 0, 16);
            for (int r = 0; r < dr; r++) {
                qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
                qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                int v = x[i] + st[i];
                for (int k = 0; k < 4; k++) { int o = pos + 4 * i + k; if (o < n) out[o] = (byte) (v >>> (8 * k)); }
            }
            st[12]++;
        }
        return out;
    }

    static byte[] xteaStream(byte[] key16, int n) {
        int[] k = new int[4];
        for (int i = 0; i < 4; i++) k[i] = le32(key16, 4 * i);
        byte[] out = new byte[n];
        long ctr = 0;
        for (int pos = 0; pos < n; pos += 8, ctr++) {
            int v0 = (int) ctr, v1 = (int) (ctr >>> 32) ^ 0x5bd1e995, sum = 0;
            for (int r = 0; r < 32; r++) {
                v0 += (((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (sum + k[sum & 3]);
                sum += 0x9E3779B9;
                v1 += (((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (sum + k[(sum >>> 11) & 3]);
            }
            for (int j = 0; j < 8 && pos + j < n; j++) out[pos + j] = (byte) ((j < 4 ? v0 : v1) >>> (8 * (j & 3)));
        }
        return out;
    }

    static byte[] rc4Stream(byte[] key, int n) {
        int[] S = new int[256];
        for (int i = 0; i < 256; i++) S[i] = i;
        int j = 0;
        for (int i = 0; i < 256; i++) {
            j = (j + S[i] + (key[i % key.length] & 0xff)) & 255;
            int t = S[i]; S[i] = S[j]; S[j] = t;
        }
        int a = 0, b = 0;
        byte[] out = new byte[n];
        for (int k = 0; k < 3072 + n; k++) {
            a = (a + 1) & 255; b = (b + S[a]) & 255;
            int t = S[a]; S[a] = S[b]; S[b] = t;
            if (k >= 3072) out[k - 3072] = (byte) S[(S[a] + S[b]) & 255];
        }
        return out;
    }

    static byte[] sha256Stream(byte[] key, int n) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] out = new byte[n];
        byte[] c = new byte[8];
        for (long ctr = 0, pos = 0; pos < n; ctr++, pos += 32) {
            for (int i = 0; i < 8; i++) c[i] = (byte) (ctr >>> (56 - 8 * i));
            md.update(key); md.update(c);
            byte[] h = md.digest();
            for (int i = 0; i < 32 && pos + i < n; i++) out[(int) pos + i] = h[i];
        }
        return out;
    }

    // =====================================================================
    //  MÃ HÓA DẠNG LUỒNG (không giới hạn kích thước)
    //  Văn bản đầu ra = base64 (bảng chữ xáo theo hạt giống) của:
    //      salt(16) | khung 0 (siêu dữ liệu) | khung 1..n (dữ liệu) | khung cuối (rỗng)
    //  Mỗi khung = độ dài 4 byte (đã che bằng khóa, bit cao = khung cuối) | AES-GCM(49 lớp(...))
    //  Mỗi khối 1 MB có khóa riêng, thứ tự lớp riêng và được mã hóa song song.
    // =====================================================================
    static int chunkSize = 1 << 20;
    static final int MAXFRAME = (1 << 20) + 8192;
    static final SecureRandom SR = new SecureRandom();

    /** Chuẩn hóa hạt giống: dấu tiếng Việt về dạng NFC, bỏ ký tự vô hình, khoảng trắng đặc biệt, cắt hai đầu. */
    static String norm(String seed) {
        String t = Normalizer.normalize(seed, Normalizer.Form.NFC);
        StringBuilder sb = new StringBuilder(t.length());
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if ((c >= '\u200B' && c <= '\u200F') || c == '\uFEFF' || c == '\u2060') continue;
            if (c == '\u00A0' || c == '\u202F' || c == '\u3000') c = ' ';
            sb.append(c);
        }
        return sb.toString().trim();
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) { sb.append("0123456789abcdef".charAt((x >> 4) & 15)); sb.append("0123456789abcdef".charAt(x & 15)); }
        return sb.toString();
    }

    static class Item {
        final Future<byte[]> f; final boolean last;
        Item(Future<byte[]> f, boolean last) { this.f = f; this.last = last; }
    }

    static int threads() { return Math.max(1, Math.min(Runtime.getRuntime().availableProcessors(), 6)); }

    static ExecutorService pool() {
        return Executors.newFixedThreadPool(threads(), new ThreadFactory() {
            public Thread newThread(Runnable r) { Thread t = new Thread(r); t.setDaemon(true); return t; }
        });
    }

    static int readFully(InputStream in, byte[] b, int len) throws IOException {
        int n = 0;
        while (n < len) {
            int r = in.read(b, n, len - n);
            if (r < 0) break;
            n += r;
        }
        return n;
    }

    static byte[] take(Future<byte[]> f) throws Exception {
        try { return f.get(); }
        catch (ExecutionException e) {
            Throwable c = e.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw new Exception(c instanceof OutOfMemoryError ? "E_OOM" : String.valueOf(c));
        }
    }

    static byte[] deflate(byte[] d, int level) {
        Deflater df = new Deflater(level);
        df.setInput(d); df.finish();
        ByteArrayOutputStream bo = new ByteArrayOutputStream(d.length / 2 + 64);
        byte[] tmp = new byte[65536];
        while (!df.finished()) { int n = df.deflate(tmp); bo.write(tmp, 0, n); }
        df.end();
        return bo.toByteArray();
    }

    static byte[] inflate(byte[] d, int off) throws Exception {
        Inflater inf = new Inflater();
        inf.setInput(d, off, d.length - off);
        ByteArrayOutputStream bo = new ByteArrayOutputStream(d.length * 2);
        byte[] tmp = new byte[65536];
        try {
            while (!inf.finished()) {
                int n = inf.inflate(tmp);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) throw new CryptoException("E_INFL");
                bo.write(tmp, 0, n);
                if (bo.size() > 4 * MAXFRAME) throw new CryptoException("E_INFL_BIG");
            }
        } catch (DataFormatException e) { throw new CryptoException("E_INFL"); }
        finally { inf.end(); }
        return bo.toByteArray();
    }

    static byte[] metaBytes(int type, String name) throws Exception {
        byte[] nb = name.getBytes("UTF-8");
        if (nb.length > 60000) nb = new byte[0];
        byte[] m = new byte[3 + nb.length];
        m[0] = (byte) type; m[1] = (byte) (nb.length >>> 8); m[2] = (byte) nb.length;
        System.arraycopy(nb, 0, m, 3, nb.length);
        return m;
    }

    static byte[] aad(long idx, boolean last) {
        byte[] a = new byte[9];
        for (int i = 0; i < 8; i++) a[i] = (byte) (idx >>> (56 - 8 * i));
        a[8] = (byte) (last ? 1 : 0);
        return a;
    }

    static byte[] encryptChunk(byte[] master, long idx, byte[] data, boolean last, int level) throws Exception {
        byte[] cm = hmac(master, "chunk" + idx);
        byte[] body;
        if (idx > 0 && data.length > 0) {
            byte[] z = deflate(data, level);
            if (z.length < data.length) { body = new byte[1 + z.length]; body[0] = 1; System.arraycopy(z, 0, body, 1, z.length); }
            else { body = new byte[1 + data.length]; System.arraycopy(data, 0, body, 1, data.length); }
        } else { body = new byte[1 + data.length]; System.arraycopy(data, 0, body, 1, data.length); }
        int padLen = SR.nextInt(64);
        byte[] d = new byte[1 + padLen + body.length];
        d[0] = (byte) padLen;
        byte[] pad = new byte[padLen]; SR.nextBytes(pad);
        System.arraycopy(pad, 0, d, 1, padLen);
        System.arraycopy(body, 0, d, 1 + padLen, body.length);
        for (int i = 0; i < CUSTOM; i++) d = layer(d, i, cm, true);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(hmac(cm, "gcm"), "AES"), new GCMParameterSpec(128, Arrays.copyOf(hmac(cm, "gn"), 12)));
        c.updateAAD(aad(idx, last));
        byte[] ct = c.doFinal(d);
        byte[] mask = hmac(master, "len" + idx);
        int field = ct.length | (last ? 0x80000000 : 0);
        byte[] f = new byte[4 + ct.length];
        for (int i = 0; i < 4; i++) f[i] = (byte) ((field >>> (24 - 8 * i)) ^ mask[i]);
        System.arraycopy(ct, 0, f, 4, ct.length);
        return f;
    }

    static byte[] decryptChunk(byte[] master, long idx, boolean last, byte[] ct) throws Exception {
        byte[] cm = hmac(master, "chunk" + idx);
        byte[] d;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(hmac(cm, "gcm"), "AES"), new GCMParameterSpec(128, Arrays.copyOf(hmac(cm, "gn"), 12)));
            c.updateAAD(aad(idx, last));
            d = c.doFinal(ct);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("E_SEED");
        }
        for (int i = CUSTOM - 1; i >= 0; i--) d = layer(d, i, cm, false);
        int padLen = d[0] & 0xff;
        if (d.length < 2 + padLen) throw new CryptoException("E_BAD");
        int flag = d[1 + padLen];
        int off = 2 + padLen;
        if (idx == 0 || flag == 0) return Arrays.copyOfRange(d, off, d.length);
        return inflate(d, off);
    }

    static Future<byte[]> submitEnc(ExecutorService ex, final byte[] master, final long idx, final byte[] data, final boolean last, final int level) {
        return ex.submit(new Callable<byte[]>() { public byte[] call() throws Exception { return encryptChunk(master, idx, data, last, level); } });
    }
    static Future<byte[]> submitDec(ExecutorService ex, final byte[] master, final long idx, final boolean last, final byte[] ct) {
        return ex.submit(new Callable<byte[]>() { public byte[] call() throws Exception { return decryptChunk(master, idx, last, ct); } });
    }

    /** Ghi base64 dạng luồng với bảng chữ riêng, xuống dòng mỗi 76 ký tự. */
    static class B64Out {
        final OutputStream o; final byte[] al = new byte[64]; final byte[] buf = new byte[1 << 16];
        int bl = 0, nc = 0, col = 0; final int[] cr = new int[3];
        B64Out(OutputStream o, String alphabet) { this.o = o; for (int i = 0; i < 64; i++) al[i] = (byte) alphabet.charAt(i); }
        void put(int ch) throws IOException {
            if (bl + 2 > buf.length) { o.write(buf, 0, bl); bl = 0; }
            buf[bl++] = (byte) ch;
            if (++col == 76) { buf[bl++] = '\n'; col = 0; }
        }
        void write(byte[] b, int off, int len) throws IOException {
            for (int i = off; i < off + len; i++) {
                cr[nc++] = b[i] & 0xff;
                if (nc == 3) {
                    int v = (cr[0] << 16) | (cr[1] << 8) | cr[2];
                    put(al[(v >>> 18) & 63]); put(al[(v >>> 12) & 63]); put(al[(v >>> 6) & 63]); put(al[v & 63]);
                    nc = 0;
                }
            }
        }
        void finish() throws IOException {
            if (nc == 1) { int v = cr[0] << 16; put(al[(v >>> 18) & 63]); put(al[(v >>> 12) & 63]); }
            else if (nc == 2) { int v = (cr[0] << 16) | (cr[1] << 8); put(al[(v >>> 18) & 63]); put(al[(v >>> 12) & 63]); put(al[(v >>> 6) & 63]); }
            nc = 0;
            o.write(buf, 0, bl); bl = 0; o.flush();
        }
    }

    /** Đọc base64 dạng luồng (bỏ qua khoảng trắng/xuống dòng). */
    static class B64In extends InputStream {
        final InputStream in; final int[] map = new int[256];
        final byte[] raw = new byte[1 << 16]; int rp = 0, rl = 0;
        final int[] q = new int[4]; final byte[] ob = new byte[3]; int op = 0, ol = 0;
        long consumed = 0;
        B64In(InputStream in, String alphabet) {
            this.in = in;
            Arrays.fill(map, -1);
            for (int i = 0; i < 64; i++) map[alphabet.charAt(i)] = i;
        }
        int next() throws IOException {
            if (rp >= rl) {
                rl = in.read(raw, 0, raw.length); rp = 0;
                if (rl <= 0) { rl = 0; return -1; }
                consumed += rl;
            }
            return raw[rp++] & 0xff;
        }
        boolean fill() throws IOException {
            int nq = 0;
            while (nq < 4) {
                int c = next();
                if (c < 0) break;
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
                int v = map[c];
                if (v < 0) continue; // BOM, ký tự ẩn... bị bỏ qua; AES-GCM vẫn phát hiện mọi chỉnh sửa thật
                q[nq++] = v;
            }
            if (nq == 0) return false;
            if (nq == 1) throw new IOException("E_B64");
            int v = 0;
            for (int k = 0; k < 4; k++) v = (v << 6) | (k < nq ? q[k] : 0);
            ob[0] = (byte) (v >>> 16); ob[1] = (byte) (v >>> 8); ob[2] = (byte) v;
            ol = nq - 1; op = 0;
            return true;
        }
        public int read() throws IOException { byte[] b = new byte[1]; return read(b, 0, 1) < 0 ? -1 : b[0] & 0xff; }
        public int read(byte[] b, int off, int len) throws IOException {
            int cnt = 0;
            while (cnt < len) {
                if (op < ol) { b[off + cnt++] = ob[op++]; continue; }
                if (!fill()) break;
            }
            return (cnt == 0 && len > 0) ? -1 : cnt;
        }
    }

    public static String encryptStream(InputStream in, long total, OutputStream out, String seed, int type, String name, Progress pr) throws Exception {
        seed = norm(seed);
        byte[] salt = new byte[16];
        SR.nextBytes(salt);
        byte[] master = deriveMaster(seed, salt);
        int level = (total >= 0 && total <= (8L << 20)) ? Deflater.DEFAULT_COMPRESSION : Deflater.BEST_SPEED;
        B64Out w = new B64Out(out, alphabet(seed));
        w.write(salt, 0, 16);
        ExecutorService ex = pool();
        ArrayDeque<Future<byte[]>> q = new ArrayDeque<Future<byte[]>>();
        int window = threads() * 2;
        try {
            long idx = 0, done = 0;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            q.add(submitEnc(ex, master, idx++, metaBytes(type, name), false, level));
            byte[] buf = new byte[chunkSize];
            while (true) {
                if (pr.cancelled()) throw new CryptoException("E_CANCEL");
                int n = readFully(in, buf, chunkSize);
                if (n <= 0) break;
                md.update(buf, 0, n);
                q.add(submitEnc(ex, master, idx++, Arrays.copyOf(buf, n), false, level));
                done += n;
                while (q.size() >= window) { byte[] f = take(q.poll()); w.write(f, 0, f.length); }
                pr.update(done);
                if (n < chunkSize) break;
            }
            byte[] digest = md.digest();
            q.add(submitEnc(ex, master, idx++, digest, true, level)); // khung cuối mang SHA-256 của toàn bộ dữ liệu gốc
            while (!q.isEmpty()) { byte[] f = take(q.poll()); w.write(f, 0, f.length); }
            w.finish();
            pr.update(done);
            return hex(digest);
        } finally { ex.shutdownNow(); }
    }

    public static Meta decryptStream(InputStream textIn, long total, OutputStream out, String seed, Progress pr) throws Exception {
        seed = norm(seed);
        B64In in = new B64In(textIn, alphabet(seed));
        byte[] salt = new byte[16];
        if (readFully(in, salt, 16) < 16) throw new CryptoException("E_TRUNC");
        byte[] master = deriveMaster(seed, salt);
        ExecutorService ex = pool();
        ArrayDeque<Item> q = new ArrayDeque<Item>();
        int window = threads() * 2;
        Meta meta = null;
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try {
            long idx = 0; boolean sawLast = false;
            byte[] hd = new byte[4];
            while (!sawLast) {
                if (pr.cancelled()) throw new CryptoException("E_CANCEL");
                if (readFully(in, hd, 4) < 4) throw new CryptoException("E_CUT");
                byte[] mask = hmac(master, "len" + idx);
                int field = 0;
                for (int i = 0; i < 4; i++) field = (field << 8) | ((hd[i] ^ mask[i]) & 0xff);
                boolean last = field < 0;
                int len = field & 0x7fffffff;
                if (len < 16 || len > MAXFRAME) throw new CryptoException("E_SEED");
                byte[] ct = new byte[len];
                if (readFully(in, ct, len) < len) throw new CryptoException("E_B64");
                q.add(new Item(submitDec(ex, master, idx++, last, ct), last));
                sawLast = last;
                while (q.size() >= window) meta = emit(q.poll(), meta, out, md);
                pr.update(in.consumed);
            }
            while (!q.isEmpty()) meta = emit(q.poll(), meta, out, md);
            out.flush();
            pr.update(total > 0 ? total : in.consumed);
        } finally { ex.shutdownNow(); }
        if (meta == null) throw new CryptoException("E_BAD");
        return meta;
    }

    static Meta emit(Item it, Meta meta, OutputStream out, MessageDigest md) throws Exception {
        byte[] plain = take(it.f);
        if (meta == null) {
            if (plain.length < 3) throw new CryptoException("E_BAD");
            Meta m = new Meta();
            m.type = plain[0];
            int nl = ((plain[1] & 0xff) << 8) | (plain[2] & 0xff);
            if (3 + nl > plain.length) throw new CryptoException("E_BAD");
            m.name = new String(plain, 3, nl, "UTF-8");
            return m;
        }
        if (it.last) {
            byte[] got = md.digest();
            meta.sha256 = hex(got);
            if (plain.length == 32) {
                if (!MessageDigest.isEqual(got, plain))
                    throw new CryptoException("E_HASH");
                meta.verified = true;
            }
            return meta;
        }
        out.write(plain);
        md.update(plain);
        meta.size += plain.length;
        return meta;
    }

    static final Progress NOP = new Progress() { public void update(long d) { } public boolean cancelled() { return false; } };

    static String L(int lang, String vi, String en, String ru) { return lang == 1 ? en : lang == 2 ? ru : vi; }

    /** Tự kiểm tra ngay trên thiết bị (lang: 0 = Việt, 1 = Anh, 2 = Nga). */
    public static String selfTest(int lang) {
        StringBuilder rep = new StringBuilder();
        boolean allOk = true;
        byte[] master = new byte[64]; SR.nextBytes(master);
        int[] sizes = {1, 2, 255, 256, 4097, 70001};
        int okTypes = 0;
        for (int t = 0; t < TYPES; t++) {
            String why = null;
            try {
                for (int sz : sizes) {
                    byte[] d = new byte[sz]; SR.nextBytes(d);
                    byte[] e = layerT(d.clone(), 3, master, true, t);
                    byte[] f = layerT(e.clone(), 3, master, false, t);
                    if (!Arrays.equals(d, f)) { why = L(lang, "không khôi phục được dữ liệu (cỡ ", "data not restored (size ", "данные не восстановлены (размер ") + sz + ")"; break; }
                }
            } catch (Throwable ex) { why = String.valueOf(ex); }
            if (why == null) okTypes++; else { allOk = false; rep.append("✗ ").append(L(lang, "Thành phần ", "Component ", "Компонент ")).append(t + 1).append(": ").append(why).append('\n'); }
        }
        rep.append(okTypes).append("/").append(TYPES).append(L(lang, " thành phần hoạt động đúng\n", " components work correctly\n", " компонентов работают верно\n"));
        try {
            long t0 = System.currentTimeMillis();
            byte[] data = new byte[1200000];
            SR.nextBytes(data);
            for (int i = 600000; i < data.length; i++) data[i] = (byte) (i % 97);
            String seedA = "tiếng việt kiểm tra 123";
            ByteArrayOutputStream eo = new ByteArrayOutputStream();
            encryptStream(new java.io.ByteArrayInputStream(data), data.length, eo, seedA, 1, "test.bin", NOP);
            byte[] txt = eo.toByteArray();
            String seedB = Normalizer.normalize(seedA, Normalizer.Form.NFD) + "\u200B";
            ByteArrayOutputStream junk = new ByteArrayOutputStream();
            junk.write(0xEF); junk.write(0xBB); junk.write(0xBF);
            for (int i = 0; i < txt.length; i++) { junk.write(txt[i]); if (i % 5000 == 4999) { junk.write(0xE2); junk.write(0x80); junk.write(0x8B); } }
            ByteArrayOutputStream dob = new ByteArrayOutputStream();
            Meta m = decryptStream(new java.io.ByteArrayInputStream(junk.toByteArray()), junk.size(), dob, seedB, NOP);
            boolean same = Arrays.equals(data, dob.toByteArray()) && m.type == 1 && "test.bin".equals(m.name) && m.verified;
            double sec = (System.currentTimeMillis() - t0) / 1000.0;
            if (same) rep.append("✓ ").append(L(lang, "Mã hóa/giải mã luồng 1,2 MB (nhiều khối) khớp từng byte, ", "Streaming encrypt/decrypt of 1.2 MB (multi-chunk) matches byte for byte, ", "Потоковое шифрование/расшифровка 1,2 МБ (несколько блоков) совпадает побайтно, ")).append(String.format(java.util.Locale.US, "%.1f", sec)).append(L(lang, " giây\n", " s\n", " с\n"));
            else { allOk = false; rep.append("✗ ").append(L(lang, "Dữ liệu sau giải mã KHÁC dữ liệu gốc\n", "Decrypted data DIFFERS from the original\n", "Расшифрованные данные ОТЛИЧАЮТСЯ от исходных\n")); }
            try {
                decryptStream(new java.io.ByteArrayInputStream(txt), txt.length, new ByteArrayOutputStream(), seedA + "x", NOP);
                allOk = false; rep.append("✗ ").append(L(lang, "Sai hạt giống vẫn giải được\n", "Wrong seed still decrypts\n", "Неверный ключ-сид всё равно расшифровывает\n"));
            } catch (CryptoException ce) { rep.append("✓ ").append(L(lang, "Sai hạt giống bị từ chối đúng\n", "Wrong seed is rejected\n", "Неверный ключ-сид отклоняется\n")); }
        } catch (Throwable ex) { allOk = false; rep.append("✗ ").append(L(lang, "Lỗi mã hóa luồng: ", "Streaming error: ", "Ошибка потока: ")).append(ex).append('\n'); }
        rep.append(allOk ? L(lang, "KẾT LUẬN: mọi thứ hoạt động đúng trên máy này.", "RESULT: everything works correctly on this device.", "ИТОГ: всё работает правильно на этом устройстве.")
                : L(lang, "KẾT LUẬN: có lỗi, hãy chụp màn hình báo cáo này.", "RESULT: errors found, please screenshot this report.", "ИТОГ: найдены ошибки, сделайте снимок этого отчёта."));
        return rep.toString();
    }

    static String alphabet(String seed) throws Exception {
        int[] p = shuffle(64, new Rng(hmac(seed.getBytes("UTF-8"), "alphabet"), "mx50"));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 64; i++) sb.append(AL.charAt(p[i]));
        return sb.toString();
    }
}
