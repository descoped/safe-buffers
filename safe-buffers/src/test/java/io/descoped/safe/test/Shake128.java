package io.descoped.safe.test;

import java.io.ByteArrayOutputStream;

/**
 * SHAKE-128 (FIPS 202) for C2SP's accumulated XAES-256-GCM test: an absorbing instance, or a stream read in pieces.
 * The JDK offers no SHAKE-128 of any output length, and OpenSSL is what is being tested.
 */
final class Shake128 {

    private static final int RATE = 168;
    private static final long[] ROUND_CONSTANTS = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
            0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L};
    private static final int[] ROTATIONS = {
            0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};

    private final long[] state = new long[25];
    private final ByteArrayOutputStream absorbed = new ByteArrayOutputStream();
    private byte[] block;
    private int read;

    void write(byte[] bytes) {
        if (block != null) {
            throw new IllegalStateException("Already squeezing");
        }
        absorbed.write(bytes, 0, bytes.length);
    }

    byte[] read(int length) {
        if (block == null) {
            absorb(absorbed.toByteArray());
            block = squeeze();
        }
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            if (read == RATE) {
                permute();
                block = squeeze();
                read = 0;
            }
            out[i] = block[read++];
        }
        return out;
    }

    private void absorb(byte[] message) {
        byte[] padded = new byte[(message.length / RATE + 1) * RATE];
        System.arraycopy(message, 0, padded, 0, message.length);
        padded[message.length] ^= 0x1F;
        padded[padded.length - 1] ^= (byte) 0x80;
        for (int at = 0; at < padded.length; at += RATE) {
            for (int i = 0; i < RATE / 8; i++) {
                long lane = 0;
                for (int b = 7; b >= 0; b--) {
                    lane = lane << 8 | (padded[at + 8 * i + b] & 0xFF);
                }
                state[i] ^= lane;
            }
            permute();
        }
    }

    private byte[] squeeze() {
        byte[] out = new byte[RATE];
        for (int i = 0; i < RATE; i++) {
            out[i] = (byte) (state[i / 8] >>> 8 * (i % 8));
        }
        return out;
    }

    /** Keccak-f[1600]. */
    private void permute() {
        long[] c = new long[5];
        long[] b = new long[25];
        for (long constant : ROUND_CONSTANTS) {
            for (int x = 0; x < 5; x++) {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                long d = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
                for (int y = 0; y < 25; y += 5) {
                    state[x + y] ^= d;
                }
            }
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = Long.rotateLeft(state[x + 5 * y], ROTATIONS[x + 5 * y]);
                }
            }
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 25; y += 5) {
                    state[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
                }
            }
            state[0] ^= constant;
        }
    }
}
