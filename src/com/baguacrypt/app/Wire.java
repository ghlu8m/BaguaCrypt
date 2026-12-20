package com.baguacrypt.app;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;

/** Khung gói tin qua TCP: [loại 1 byte][độ dài 4 byte][dữ liệu]. */
final class Wire {
    static final int T_HELLO = 1, T_COMMIT = 2, T_REVEAL = 3, T_CONFIRM = 4, T_MSG = 5, T_BYE = 6;
    static final int MAX = 2 << 20;

    static class Frame {
        final int type; final byte[] data;
        Frame(int t, byte[] d) { type = t; data = d; }
    }

    final Socket sock;
    private final DataInputStream in;
    private final DataOutputStream out;

    Wire(Socket s) throws IOException {
        sock = s;
        s.setTcpNoDelay(true);
        s.setKeepAlive(true);
        in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
        out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
    }

    void setTimeout(int ms) throws IOException { sock.setSoTimeout(ms); }

    synchronized void write(int type, byte[] p) throws IOException {
        out.writeByte(type);
        out.writeInt(p.length);
        out.write(p);
        out.flush();
    }

    Frame read() throws IOException {
        int type = in.readUnsignedByte();
        int len = in.readInt();
        if (len < 0 || len > MAX) throw new IOException("E_PROTO");
        byte[] d = new byte[len];
        in.readFully(d);
        return new Frame(type, d);
    }

    void close() {
        try { sock.close(); } catch (IOException ignored) { }
    }
}
