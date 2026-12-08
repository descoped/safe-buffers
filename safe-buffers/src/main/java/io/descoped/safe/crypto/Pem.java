package io.descoped.safe.crypto;

import io.descoped.safe.SecretBase64;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * PEM (RFC 7468) of an unencrypted PKCS#8 private key, {@code -----BEGIN PRIVATE KEY-----}, decoded in native memory.
 * Text around the block (such as {@code openssl pkcs12}'s bag attributes) and blocks of other kinds (such as the
 * certificates {@code openssl pkcs12 -nodes} writes before the key) are skipped; a private key block of any other form,
 * or a second one, is refused, and so is a block with no END line. Inside the key's block, the Base64 lines may end in
 * LF or CRLF and hold spaces or tabs. The search for the markers and the line ends branches on {@code -} and
 * whitespace only, which the Base64 body never holds; the body is decoded in constant time.
 */
final class Pem {

    private static final byte[] BEGIN = ascii("-----BEGIN ");
    private static final byte[] DASHES = ascii("-----");
    private static final byte[] END_OF_ANY = ascii("-----END ");
    private static final String LABEL = "PRIVATE KEY";
    private static final byte[] SPACED_LABEL = ascii(" " + LABEL);
    private static final byte[] END = ascii("-----END " + LABEL + "-----");

    private Pem() {
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** Whether {@code text} holds a {@code -----BEGIN} line at all. */
    static boolean contains(MemorySegment text) {
        return indexOf(text, BEGIN, 0) >= 0;
    }

    /**
     * The DER inside {@code text}'s private key block, in {@code scratch}. A block of any private key form, beside or
     * after that one, is refused: which key was meant is not for this class to guess.
     */
    static MemorySegment decode(MemorySegment text, Scratch scratch) {
        @Nullable MemorySegment der = null;
        long from = 0;
        long begin;
        while ((begin = indexOf(text, BEGIN, from)) >= 0) {
            long labelStart = begin + BEGIN.length;
            long labelEnd = indexOf(text, DASHES, labelStart);
            if (labelEnd < 0) {
                throw new IllegalArgumentException("The PEM's -----BEGIN line does not end");
            }
            MemorySegment label = text.asSlice(labelStart, labelEnd - labelStart);
            long body = labelEnd + DASHES.length;
            if (!isPrivateKey(label)) {
                // Another kind of block, such as a CERTIFICATE: on past its END line
                from = pastEnd(text, body, begin);
            } else if (der != null) {
                throw new IllegalArgumentException("The PEM holds more than one private key");
            } else if (!is(label, LABEL)) {
                throw new IllegalArgumentException(refusal(label));
            } else {
                long end = indexOf(text, END, body);
                if (end < 0) {
                    throw new IllegalArgumentException("The PEM has no -----END " + LABEL + "----- line");
                }
                der = body(text, body, end, scratch);
                from = end + END.length;
            }
        }
        if (der == null) {
            throw new IllegalArgumentException(from == 0
                    ? "The key is neither PKCS#8 DER nor PEM: no -----BEGIN line"
                    : "The PEM holds no -----BEGIN " + LABEL + "----- block");
        }
        return der;
    }

    /** Where the text goes on after the END line of the block that begins at {@code begin}. */
    private static long pastEnd(MemorySegment text, long body, long begin) {
        long end = indexOf(text, END_OF_ANY, body);
        if (end < 0) {
            throw new IllegalArgumentException("A PEM block (-----BEGIN line at byte " + begin
                    + ") has no -----END line");
        }
        return end + END_OF_ANY.length;
    }

    private static MemorySegment body(MemorySegment text, long body, long end, Scratch scratch) {
        MemorySegment base64 = scratch.allocate(end - body);
        long length = 0;
        for (long i = body; i < end; i++) {
            byte b = text.get(JAVA_BYTE, i);
            if (b != '\n' && b != '\r' && b != ' ' && b != '\t') {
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
     * Why a private key block of another form is refused. The label is compared in place and never copied: a
     * malformed line could run into the key itself.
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
        return "Only an unencrypted PKCS#8 key, -----BEGIN " + LABEL + "-----, is read; this PEM holds a private"
                + " key of another form";
    }

    /** Whether a block is a private key of any form: {@code PRIVATE KEY}, or a label that ends in it. */
    private static boolean isPrivateKey(MemorySegment label) {
        return is(label, LABEL) || label.byteSize() > SPACED_LABEL.length
                && matchesAt(label, SPACED_LABEL, label.byteSize() - SPACED_LABEL.length);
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
