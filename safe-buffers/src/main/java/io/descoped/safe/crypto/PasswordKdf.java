package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static io.descoped.safe.internal.OpenSsl.call;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Password key derivation through OpenSSL's {@code EVP_KDF}, shared by {@link Pbkdf2} and {@link Argon2id}. The
 * password is handed to OpenSSL where it is, in the caller's native memory; OpenSSL copies it into its own context,
 * which it cleanses when the context is freed, on every path. The derived key is written straight to {@code out}.
 */
final class PasswordKdf {

    /** {@code struct ossl_param_st} on a 64-bit platform: key, data_type, data, data_size, return_size. */
    private static final long PARAM_SIZE = 40;
    private static final long KEY = 0;
    private static final long DATA_TYPE = 8;
    private static final long DATA = 16;
    private static final long DATA_SIZE = 24;
    private static final long RETURN_SIZE = 32;

    private PasswordKdf() {
    }

    /** The KDFs: OpenSSL's name for each, and the name messages give it. */
    enum Kdf {
        PBKDF2("PBKDF2", "PBKDF2"),
        ARGON2ID("ARGON2ID", "Argon2id");

        private final String openSsl;
        private final String label;

        Kdf(String openSsl, String label) {
            this.openSsl = openSsl;
            this.label = label;
        }
    }

    /**
     * Derives {@code out.byteSize()} bytes with {@code kdf}. {@code numbers} are unsigned 32-bit parameters,
     * {@code wide} unsigned 64-bit ones, {@code strings} UTF-8 ones. {@code out} is zeroed if it fails.
     */
    static void derive(Kdf kdf, MemorySegment password, MemorySegment salt, Map<String, Integer> numbers,
                       Map<String, Long> wide, Map<String, String> strings, MemorySegment out) {
        String name = kdf.openSsl;
        String label = kdf.label;
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        boolean done = false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment fetched = call(() -> (MemorySegment) ssl.kdfFetch.invokeExact(MemorySegment.NULL,
                    arena.allocateFrom(name), MemorySegment.NULL));
            if (fetched.equals(MemorySegment.NULL)) {
                throw new SafeBuffersException(label + " is not available in this OpenSSL: " + ssl.errors());
            }
            MemorySegment ctx = call(() -> (MemorySegment) ssl.kdfCtxNew.invokeExact(fetched));
            call(() -> {
                ssl.kdfFree.invokeExact(fetched);
                return null;
            });
            if (ctx.equals(MemorySegment.NULL)) {
                throw new SafeBuffersException(label + ": no KDF context: " + ssl.errors());
            }
            try {
                MemorySegment saltCopy = arena.allocate(Math.max(1, salt.byteSize()));
                MemorySegment.copy(salt, 0, saltCopy, 0, salt.byteSize());
                List<Param> params = new ArrayList<>();
                params.add(new Param("pass", OpenSsl.OSSL_PARAM_OCTET_STRING, password, password.byteSize()));
                params.add(new Param("salt", OpenSsl.OSSL_PARAM_OCTET_STRING, saltCopy, salt.byteSize()));
                numbers.forEach((key, value) -> params.add(new Param(key, OpenSsl.OSSL_PARAM_UNSIGNED_INTEGER,
                        arena.allocateFrom(JAVA_INT, value), JAVA_INT.byteSize())));
                wide.forEach((key, value) -> params.add(new Param(key, OpenSsl.OSSL_PARAM_UNSIGNED_INTEGER,
                        arena.allocateFrom(JAVA_LONG, value), JAVA_LONG.byteSize())));
                strings.forEach((key, value) -> {
                    MemorySegment text = arena.allocateFrom(value);
                    params.add(new Param(key, OpenSsl.OSSL_PARAM_UTF8_STRING, text, text.byteSize() - 1));
                });
                MemorySegment array = arena.allocate(PARAM_SIZE * (params.size() + 1), ADDRESS.byteAlignment());
                for (int i = 0; i < params.size(); i++) {
                    Param p = params.get(i);
                    long at = i * PARAM_SIZE;
                    array.set(ADDRESS, at + KEY, arena.allocateFrom(p.key()));
                    array.set(JAVA_INT, at + DATA_TYPE, p.type());
                    array.set(ADDRESS, at + DATA, p.data());
                    array.set(JAVA_LONG, at + DATA_SIZE, p.size());
                    array.set(JAVA_LONG, at + RETURN_SIZE, OpenSsl.OSSL_PARAM_UNMODIFIED);
                }
                long length = out.byteSize();
                int ok = call(() -> (int) ssl.kdfDerive.invokeExact(ctx, out, length, array));
                if (ok != 1) {
                    throw new SafeBuffersException(label + " failed: " + ssl.errors());
                }
                done = true;
            } finally {
                call(() -> {
                    ssl.kdfCtxFree.invokeExact(ctx);
                    return null;
                });
            }
        } finally {
            if (!done) {
                out.fill((byte) 0);
            }
        }
    }

    /** The checks both KDFs make: a password, a salt, and somewhere native to write the key. */
    static void check(MemorySegment password, MemorySegment salt, int minSaltLength, MemorySegment out,
                      int minOutLength) {
        Segments.secret(password, "password");
        if (password.byteSize() == 0) {
            throw new IllegalArgumentException("The password is empty");
        }
        Objects.requireNonNull(salt, "salt");
        if (salt.byteSize() < minSaltLength) {
            throw new IllegalArgumentException("A salt is at least " + minSaltLength + " bytes, not "
                    + salt.byteSize());
        }
        Segments.secret(out, Segments.OUTPUT);
        Segments.writable(out, Segments.OUTPUT, minOutLength);
        Segments.separate(out, Segments.OUTPUT, List.of(password, salt));
    }

    private record Param(String key, int type, MemorySegment data, long size) {
    }
}
