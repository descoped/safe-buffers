package io.descoped.safe;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * Base64 (RFC 4648) decoding from native memory into native memory, for a key or another secret that is stored as
 * text, such as a 32-byte key kept as 44 characters in a secrets store that holds only strings. Neither the text nor
 * the bytes are ever on the Java heap.
 *
 * <p>The decoding is strict: only the alphabet's 64 characters, the padding {@code =} that makes the length a multiple
 * of 4 (required, as in the canonical form), and unused bits of the last character that are zero. Anything else,
 * whitespace and line breaks included, is refused; a caller that reads a file with a final newline passes a slice
 * without it. It runs in constant time with respect to the characters' values, without a table indexed by a secret
 * byte (as libsodium's {@code sodium_base642bin}); only the length, which the output's length gives away anyway, and
 * the padding, which follows from it, decide how it runs. A refusal never says which character, and leaves nothing
 * decoded in the output.
 */
public final class SecretBase64 {

    /** The 64 characters, with {@code =} for padding in both. */
    public enum Alphabet {
        /** {@code A-Z a-z 0-9 + /}, RFC 4648 section 4. */
        STANDARD,
        /** {@code A-Z a-z 0-9 - _}, RFC 4648 section 5, safe in URLs and file names. */
        URL_SAFE
    }

    private static final int PAD = '=';
    private static final int INVALID = 0xFF;

    private SecretBase64() {
    }

    /**
     * The number of bytes {@code encoded} decodes to. It reads only the length and the last two characters, the
     * padding; it does not check the other characters, which {@link #decode(MemorySegment, Alphabet, MemorySegment)}
     * does.
     *
     * @param encoded the Base64 text, in native memory, typically a secret's segment
     * @return the decoded length
     * @throws IllegalArgumentException if {@code encoded} is on the heap, empty, or not a multiple of 4 characters
     *                                  long
     */
    public static long decodedLength(MemorySegment encoded) {
        checkEncoded(encoded);
        long length = encoded.byteSize();
        return length / 4 * 3 - padding(encoded);
    }

    /**
     * Decodes {@code encoded} into {@code out}. If it is refused, the part of {@code out} it would have written is
     * zeroed before the call throws.
     *
     * @param encoded  the Base64 text, in native memory, typically a secret's segment
     * @param alphabet the alphabet it is in
     * @param out      native memory of at least {@link #decodedLength(MemorySegment)} bytes, that does not overlap
     *                 {@code encoded}
     * @return the number of bytes written, {@link #decodedLength(MemorySegment)}
     * @throws IllegalArgumentException if {@code encoded} or {@code out} is on the heap, {@code out} is too short,
     *                                  read-only or overlaps {@code encoded}, or {@code encoded} is not strict Base64
     *                                  in {@code alphabet}
     */
    public static long decode(MemorySegment encoded, Alphabet alphabet, MemorySegment out) {
        Objects.requireNonNull(alphabet, "alphabet");
        long decoded = decodedLength(encoded);
        Objects.requireNonNull(out, "out");
        if (!out.isNative()) {
            throw new IllegalArgumentException("The output must be in native memory, such as a Secret's segment, not"
                    + " on the Java heap");
        }
        if (out.byteSize() < decoded) {
            throw new IllegalArgumentException("The output needs " + decoded + " bytes, not " + out.byteSize());
        }
        if (out.isReadOnly()) {
            throw new IllegalArgumentException("The output is read-only");
        }
        MemorySegment written = out.asSlice(0, decoded);
        if (written.asOverlappingSlice(encoded).isPresent()) {
            throw new IllegalArgumentException("The output overlaps the Base64 text");
        }
        boolean urlSafe = alphabet == Alphabet.URL_SAFE;
        int pad = (int) (encoded.byteSize() / 4 * 3 - decoded);
        long quads = encoded.byteSize() / 4;
        // Bit 0x40 is set in INVALID and in no character's value; the leftover bits must be zero
        int invalid = 0;
        int leftover = 0;
        long at = 0;
        for (long q = 0; q < quads; q++) {
            long in = q * 4;
            boolean last = q == quads - 1;
            int a = value(encoded.get(JAVA_BYTE, in), urlSafe);
            int b = value(encoded.get(JAVA_BYTE, in + 1), urlSafe);
            int c = last && pad == 2 ? 0 : value(encoded.get(JAVA_BYTE, in + 2), urlSafe);
            int d = last && pad >= 1 ? 0 : value(encoded.get(JAVA_BYTE, in + 3), urlSafe);
            invalid |= a | b | c | d;
            int bits = (a & 0x3F) << 18 | (b & 0x3F) << 12 | (c & 0x3F) << 6 | (d & 0x3F);
            written.set(JAVA_BYTE, at++, (byte) (bits >>> 16));
            if (!last || pad < 2) {
                written.set(JAVA_BYTE, at++, (byte) (bits >>> 8));
            }
            if (!last || pad < 1) {
                written.set(JAVA_BYTE, at++, (byte) bits);
            }
            if (last) {
                // The canonical form: the bits the padding leaves over are zero
                leftover |= pad == 2 ? bits & 0xFFFF : 0;
                leftover |= pad == 1 ? bits & 0xFF : 0;
            }
        }
        if ((invalid & 0x40 | leftover) != 0) {
            written.fill((byte) 0);
            throw new IllegalArgumentException("The text is not strict Base64 in the " + alphabet + " alphabet");
        }
        return decoded;
    }

    /**
     * Decodes {@code encoded} into a new secret. If it is refused, no secret is made, and the memory it would have
     * taken is wiped.
     *
     * @param memory   where the secret is allocated
     * @param encoded  the Base64 text
     * @param alphabet the alphabet it is in
     * @return the bytes, to close when they are no longer needed
     * @throws IllegalArgumentException as {@link #decode(MemorySegment, Alphabet, MemorySegment)}
     * @throws IllegalStateException    if the memory or the secret is closed
     */
    public static Secret decode(SecretMemory memory, Secret encoded, Alphabet alphabet) {
        Objects.requireNonNull(memory, "memory");
        Objects.requireNonNull(encoded, "encoded");
        Objects.requireNonNull(alphabet, "alphabet");
        return encoded.withSegment(text -> {
            long length = decodedLength(text);
            return memory.allocate(length, out -> decode(text, alphabet, out));
        });
    }

    private static void checkEncoded(MemorySegment encoded) {
        Objects.requireNonNull(encoded, "encoded");
        if (!encoded.isNative()) {
            throw new IllegalArgumentException("The Base64 text must be in native memory, such as a Secret's segment,"
                    + " not on the Java heap");
        }
        long length = encoded.byteSize();
        if (length == 0 || length % 4 != 0) {
            throw new IllegalArgumentException("Base64 text is a non-zero multiple of 4 characters long, not "
                    + length);
        }
    }

    /** 0, 1 or 2: the padding at the end; {@code x=} after {@code ==} is not padding, and the decoding refuses it. */
    private static int padding(MemorySegment encoded) {
        long length = encoded.byteSize();
        boolean lastPad = encoded.get(JAVA_BYTE, length - 1) == PAD;
        boolean secondPad = encoded.get(JAVA_BYTE, length - 2) == PAD;
        return lastPad ? (secondPad ? 2 : 1) : 0;
    }

    /**
     * The 6-bit value of character {@code ch}, or {@link #INVALID}, computed without a branch or a table on its value:
     * each range test is an arithmetic mask (libsodium's {@code b64_char_to_byte}).
     */
    private static int value(byte ch, boolean urlSafe) {
        int c = ch & 0xFF;
        int x = ge(c, 'A') & le(c, 'Z') & (c - 'A')
                | ge(c, 'a') & le(c, 'z') & (c - ('a' - 26))
                | ge(c, '0') & le(c, '9') & (c - ('0' - 52))
                | eq(c, urlSafe ? '-' : '+') & 62
                | eq(c, urlSafe ? '_' : '/') & 63;
        return x | eq(x, 0) & (eq(c, 'A') ^ INVALID);
    }

    /** 0xFF if {@code x == y}, else 0. */
    private static int eq(int x, int y) {
        return ((0 - (x ^ y)) >> 8 & 0xFF) ^ 0xFF;
    }

    /** 0xFF if {@code x > y}, else 0; both from 0 to 255. */
    private static int gt(int x, int y) {
        return (y - x) >> 8 & 0xFF;
    }

    private static int ge(int x, int y) {
        return gt(y, x) ^ 0xFF;
    }

    private static int le(int x, int y) {
        return ge(y, x);
    }
}
