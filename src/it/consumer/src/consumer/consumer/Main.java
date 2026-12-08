package consumer;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.Utf8;
import io.descoped.safe.crypto.Sha256;
import io.descoped.safe.tls.TlsContext;
import io.descoped.safe.tls.TlsSession;

import java.util.HexFormat;
import java.util.Map;

/**
 * Uses each exported package: guarded memory, SHA-256 through OpenSSL, the UTF-8 check and a TLS context. Prints one
 * line per check and exits with 1 on the first failure.
 */
public final class Main {

    /** SHA-256 of "abc" (FIPS 180-2). */
    private static final String ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private Main() {
    }

    public static void main(String[] args) {
        String mode = args.length > 0 ? args[0] : "?";
        if (mode.endsWith("-without-native-access")) {
            refused(mode);
            return;
        }
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret secret = memory.fromChars("abc".toCharArray())) {
            check(mode + " guarded memory", memory.isGuarded() && "abc".equals(secret.withChars(String::new)));
            check(mode + " UTF-8", secret.withSegment(Utf8::isValid));
            try (Secret digest = memory.allocate(Sha256.LENGTH,
                    out -> secret.withSegment(in -> {
                        Sha256.digest(in, out);
                        return null;
                    }))) {
                check(mode + " SHA-256", ABC.equals(digest.withBytes(HexFormat.of()::formatHex)));
            }
        }
        try (TlsContext context = TlsContext.create(null); TlsSession session = context.open("example.com")) {
            check(mode + " TLS context", !session.hasBuffered());
        }
    }

    /** Without {@code --enable-native-access}, guarded memory refuses to start rather than run unguarded. */
    private static void refused(String mode) {
        try (SecretMemory memory = SecretMemory.create(Map.of())) {
            fail(mode + ": guarded memory started without native access (" + memory + ")");
        } catch (SafeBuffersException e) {
            if (!String.valueOf(e.getMessage()).startsWith("Guarded memory needs native access")) {
                fail(mode + ": " + e);
            }
            System.out.println("OK " + mode + " refused");
        }
    }

    private static void check(String what, boolean ok) {
        if (!ok) {
            fail(what);
        }
        System.out.println("OK " + what);
    }

    private static void fail(String message) {
        System.err.println("FAIL " + message);
        System.exit(1);
    }
}
