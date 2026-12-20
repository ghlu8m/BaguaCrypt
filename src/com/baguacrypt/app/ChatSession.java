package com.baguacrypt.app;

import java.util.Arrays;
import java.util.zip.Deflater;

/**
 * Mã hóa từng tin nhắn bằng đúng bộ 99 lớp + AES-256-GCM của BaguaCrypt (Crypto.encryptChunk).
 * Mỗi chiều có khóa chủ riêng (tránh dùng lại nonce) và số thứ tự tăng dần (chống phát lại / đảo thứ tự).
 */
final class ChatSession {
    static final int MAX_TEXT = 16000;
    private final Wire w;
    private final byte[] sendMaster, recvMaster;
    private long sendCtr = 0, recvCtr = 0;

    ChatSession(Wire w, int role, byte[] master) {
        this.w = w;
        sendMaster = Crypto.hmac(master, "dir" + role);
        recvMaster = Crypto.hmac(master, "dir" + (1 - role));
    }

    synchronized void send(String text) throws Exception {
        byte[] data = text.getBytes("UTF-8");
        if (data.length == 0) return;
        if (data.length > MAX_TEXT) throw new Crypto.CryptoException("Tin nhắn quá dài.");
        byte[] frame = Crypto.encryptChunk(sendMaster, ++sendCtr, data, false, Deflater.BEST_SPEED);
        w.write(Wire.T_MSG, frame);
    }

    /** Trả về null khi đối phương rời phòng. */
    String receive() throws Exception {
        Wire.Frame f = w.read();
        if (f.type == Wire.T_BYE) return null;
        if (f.type != Wire.T_MSG) throw new Crypto.CryptoException("E_BAD");
        long idx = ++recvCtr;
        byte[] d = f.data;
        if (d.length < 4 + 16) throw new Crypto.CryptoException("E_BAD");
        byte[] mask = Crypto.hmac(recvMaster, "len" + idx);
        int field = 0;
        for (int i = 0; i < 4; i++) field = (field << 8) | ((d[i] ^ mask[i]) & 0xff);
        if (field < 0 || field != d.length - 4) throw new Crypto.CryptoException("E_SEED");
        byte[] plain = Crypto.decryptChunk(recvMaster, idx, false, Arrays.copyOfRange(d, 4, d.length));
        return new String(plain, "UTF-8");
    }

    void bye() {
        try { w.write(Wire.T_BYE, new byte[0]); } catch (Exception ignored) { }
    }
}
