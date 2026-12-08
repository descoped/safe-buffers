package io.descoped.safe.crypto;

import io.descoped.safe.SecretBase64;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * PEM (RFC 7468) of an unencrypted PKCS#8 private key, {@code -----BEGIN PRIVATE KEY-----}, decoded in native memory.
 * Text before the block (such as {@code openssl pkcs12}'s bag attributes) and after it is ignored; inside it, the
 * Base64 lines may end in LF or CRLF. The search for the markers and the line ends branches on {@code -} and line
 * breaks only, which the Base64 body never holds; the body is decoded in constant time.
 */
final class Pem {

    private static final byte[] BEGIN = ascii("-----BEGIN ");
    private static final byte[] DASHES = ascii("-----");
    private static final String LABEL = "PRIVATE KEY";
    private static final byte[] END = ascii("-----END " + LABEL + "-----");

    private Pem() {
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** The DER inside {@code text}, in {@code scratch}. */
    static MemorySegment decode(MemorySegment text, Scratch scratch) {
        long begin = indexOf(text, BEGIN, 0);
        if (begin < 0) {
            throw new IllegalArgumentException("The key is neither PKCS#8 DER nor PEM: no -----BEGIN line");
        }
        long labelStart = begin + BEGIN.length;
        long labelEnd = indexOf(text, DASHES, labelStart);
        if (labelEnd < 0) {
            throw new IllegalArgumentException("The PEM's -----BEGIN line does not end");
        }
        MemorySegment label = text.asSlice(labelStart, labelEnd - labelStart);
        if (!is(label, LABEL)) {
            throw new IllegalArgumentException(refusal(label));
        }
        long body = labelEnd + DASHES.length;
        long end = indexOf(text, END, body);
        if (end < 0) {
            throw new IllegalArgumentException("The PEM has no -----END " + LABEL + "----- line");
        }
        MemorySegment base64 = scratch.allocate(end - body);
        long length = 0;
        for (long i = body; i < end; i++) {
            byte b = text.get(JAVA_BYTE, i);
            if (b != '\n' && b != '\r') {
                base64.set(JAVA_BYTE, length++, b);
            }
        }
        if (length == 0) {
            throw new IllegalArgumentException("The PEM holds no key");
        }
        MemorySegment compact = base64.asSlice(0, length);
        MemorySegment der = scratch.allocate(SecretBase64.decodedLength(compact));
        SecretBase64.decode(compact, SecretBase64.Alphabet.STANDARD, der);
        return der;
    }

    /**
     * What to do with a PEM that is not an unencrypted PKCS#8 key. The label is compared in place and named only if it
     * is a known one: a malformed line could run into the key itself, which must not reach a message.
     */
    private static String refusal(MemorySegment label) {
        if (is(label, "ENCRYPTED PRIVATE KEY")) {
            return "An encrypted PKCS#8 key is not read; decrypt it once with"
                    + " 'openssl pkcs8 -in key.pem -out plain.pem' and keep the result as a secret";
        }
        for (String legacy : new String[]{"RSA PRIVATE KEY", "EC PRIVATE KEY"}) {
            if (is(label, legacy)) {
                return "A " + legacy + " PEM is a legacy format; convert it once with"
                        + " 'openssl pkcs8 -topk8 -nocrypt -in key.pem -out pkcs8.pem'";
            }
        }
        return "The PEM is not an unencrypted PKCS#8 private key (-----BEGIN " + LABEL + "-----)";
    }

    private static boolean is(MemorySegment label, String expected) {
        byte[] bytes = ascii(expected);
        return label.byteSize() == bytes.length && matchesAt(label, bytes, 0);
    }

    private static long indexOf(MemorySegment text, byte[] needle, long from) {
        long last = text.byteSize() - needle.length;
        for (long i = from; i <= last; i++) {
            if (matchesAt(text, needle, i)) {
                return i;
            }
        }
        return -1;
    }

    private static boolean matchesAt(MemorySegment text, byte[] needle, long at) {
        for (int j = 0; j < needle.length; j++) {
            if (text.get(JAVA_BYTE, at + j) != needle[j]) {
                return false;
            }
        }
        return true;
    }
}
