package io.descoped.safe.crypto;

import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * Writes DER (X.690) into native memory, for the PKCS#8 that a JWK becomes: the sizes first ({@link #tlv(long)},
 * {@link #integerLength(MemorySegment)}), then the bytes in order.
 */
final class Der {

    static final int INTEGER = 0x02;
    static final int BIT_STRING = 0x03;
    static final int OCTET_STRING = 0x04;
    static final int SEQUENCE = 0x30;
    /** {@code [1]}, explicit and constructed: ECPrivateKey's public key. */
    static final int CONTEXT_1 = 0xA1;

    private final MemorySegment out;
    private long at;

    Der(MemorySegment out) {
        this.out = out;
    }

    /** The size of a tag, a length and {@code content} bytes. */
    static long tlv(long content) {
        return 1 + lengthOfLength(content) + content;
    }

    private static long lengthOfLength(long length) {
        if (length < 0x80) {
            return 1;
        }
        long bytes = 1;
        for (long rest = length; rest > 0; rest >>>= 8) {
            bytes++;
        }
        return bytes;
    }

    /**
     * The content size of an INTEGER holding the unsigned big-endian {@code value}: its leading zero bytes dropped (one
     * kept for zero), and a zero byte added where the top bit is set. Dropping leading zeros of a secret takes time in
     * their number, which says only that the value is small; OpenSSL's own parsing does the same.
     */
    static long integerLength(MemorySegment value) {
        long skip = leadingZeros(value);
        long length = value.byteSize() - skip;
        return (value.get(JAVA_BYTE, skip) & 0x80) == 0 ? length : length + 1;
    }

    private static long leadingZeros(MemorySegment value) {
        long skip = 0;
        while (skip < value.byteSize() - 1 && value.get(JAVA_BYTE, skip) == 0) {
            skip++;
        }
        return skip;
    }

    void header(int tag, long length) {
        put(tag);
        if (length < 0x80) {
            put((int) length);
            return;
        }
        int bytes = (int) lengthOfLength(length) - 1;
        put(0x80 | bytes);
        for (int i = bytes - 1; i >= 0; i--) {
            put((int) (length >>> 8 * i));
        }
    }

    /** Bytes as they are: a constant prefix, or a value whose header was written. */
    void raw(MemorySegment bytes) {
        MemorySegment.copy(bytes, 0, out, at, bytes.byteSize());
        at += bytes.byteSize();
    }

    void raw(byte[] bytes) {
        raw(MemorySegment.ofArray(bytes));
    }

    /** An INTEGER of the unsigned big-endian {@code value}. */
    void writeInteger(MemorySegment value) {
        long skip = leadingZeros(value);
        header(INTEGER, integerLength(value));
        if ((value.get(JAVA_BYTE, skip) & 0x80) != 0) {
            put(0);
        }
        raw(value.asSlice(skip));
    }

    void put(int b) {
        out.set(JAVA_BYTE, at++, (byte) b);
    }

    /** The number of bytes written. */
    long position() {
        return at;
    }
}
