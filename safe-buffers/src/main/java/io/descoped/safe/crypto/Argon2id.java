package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.internal.OpenSsl;

import java.lang.foreign.MemorySegment;
import java.util.Map;
import java.util.Objects;

/**
 * Argon2id (RFC 9106), memory-hard password-based key derivation through the system's OpenSSL, from a password in
 * native memory into native memory. Needs OpenSSL 3.2 or later; on an older OpenSSL 3 it throws a
 * {@link SafeBuffersException} that says so, and the rest of the library works as before.
 *
 * <p>OpenSSL works in memory of its own: {@link Parameters#memoryKiB()} of native memory, never the Java heap, which
 * it wipes and frees as soon as the key is derived. That memory is not locked against swapping while the derivation
 * runs. OpenSSL's copy of the password is wiped right after its first use.
 *
 * <p>Only modern parameters are accepted: a salt of at least {@value #MIN_SALT_LENGTH} bytes, a key of at least
 * {@value #MIN_KEY_LENGTH} bytes, and at least OWASP's minimum cost ({@value Parameters#MIN_MEMORY_KIB} KiB,
 * {@value Parameters#MIN_PASSES} passes). {@link Parameters#RECOMMENDED} is RFC 9106's second recommendation. Use a
 * random salt for each password ({@link RandomBytes#fill}); it is not secret. One derivation runs in the calling
 * thread whatever the number of lanes. Thread-safe.
 */
public final class Argon2id {

    /** The shortest salt accepted, in bytes. */
    public static final int MIN_SALT_LENGTH = 16;
    /** The shortest key it derives, in bytes. */
    public static final int MIN_KEY_LENGTH = 16;

    private static final long OPENSSL_3_2 = 0x30200000L;

    private Argon2id() {
    }

    /**
     * The cost of a derivation.
     *
     * @param memoryKiB the memory it fills, in KiB: at least {@value #MIN_MEMORY_KIB}, and at least 8 per lane
     * @param passes    the passes over that memory (Argon2's {@code t}): at least {@value #MIN_PASSES}
     * @param lanes     the lanes (Argon2's {@code p}, parallelism): 1 to 2<sup>24</sup> - 1
     */
    public record Parameters(int memoryKiB, int passes, int lanes) {

        /** The least memory accepted, in KiB (19 MiB, OWASP's minimum for Argon2id). */
        public static final int MIN_MEMORY_KIB = 19_456;
        /** The fewest passes accepted. */
        public static final int MIN_PASSES = 2;
        private static final int MAX_LANES = (1 << 24) - 1;

        /** RFC 9106's second recommended option: 64 MiB, 3 passes, 4 lanes. */
        public static final Parameters RECOMMENDED = new Parameters(65_536, 3, 4);

        /**
         * Checks the parameters.
         *
         * @throws IllegalArgumentException if a parameter is below its minimum, or out of range
         */
        public Parameters {
            if (lanes < 1 || lanes > MAX_LANES) {
                throw new IllegalArgumentException("Argon2id needs 1 to " + MAX_LANES + " lanes, not " + lanes);
            }
            if (memoryKiB < MIN_MEMORY_KIB || memoryKiB < 8L * lanes) {
                throw new IllegalArgumentException("Argon2id needs at least " + Math.max(MIN_MEMORY_KIB, 8L * lanes)
                        + " KiB of memory, not " + memoryKiB);
            }
            if (passes < MIN_PASSES) {
                throw new IllegalArgumentException("Argon2id needs at least " + MIN_PASSES + " passes, not "
                        + passes);
            }
        }
    }

    /**
     * Derives a key from {@code password} and {@code salt} into {@code out}, which it fills.
     *
     * @param password   the password, in native memory (a secret's segment); not empty
     * @param salt       at least {@value #MIN_SALT_LENGTH} bytes, native or heap
     * @param parameters the cost
     * @param out        native memory of at least {@value #MIN_KEY_LENGTH} bytes, typically a secret's segment
     *                   inside {@link SecretMemory#allocate}; zeroed if the derivation fails
     * @throws IllegalArgumentException if the password is empty or on the heap, the salt is too short, or
     *                                  {@code out} is on the heap, too short, read-only, or overlaps the password
     *                                  or the salt
     * @throws SafeBuffersException     if OpenSSL 3.2 or later is not found, or it fails
     */
    public static void derive(MemorySegment password, MemorySegment salt, Parameters parameters, MemorySegment out) {
        PasswordKdf.check(password, salt, MIN_SALT_LENGTH, out, MIN_KEY_LENGTH);
        Objects.requireNonNull(parameters, "parameters");
        long version = OpenSsl.get().version;
        if (Long.compareUnsigned(version, OPENSSL_3_2) < 0) {
            throw new SafeBuffersException("Argon2id needs OpenSSL 3.2 or later; this is OpenSSL "
                    + (version >>> 28 & 0xF) + "." + (version >>> 20 & 0xFF) + "." + (version >>> 4 & 0xFF));
        }
        PasswordKdf.derive(PasswordKdf.Kdf.ARGON2ID, password, salt, Map.of(
                "iter", parameters.passes(),
                "lanes", parameters.lanes(),
                "memcost", parameters.memoryKiB(),
                "early_clean", 1), Map.of(), Map.of(), out);
    }

    /**
     * Derives a key of {@code length} bytes from {@code password} and {@code salt} into a new secret.
     *
     * @param memory     where the key is allocated
     * @param password   the password; not empty
     * @param salt       at least {@value #MIN_SALT_LENGTH} bytes, native or heap
     * @param parameters the cost
     * @param length     the key's length, at least {@value #MIN_KEY_LENGTH} bytes, for example
     *                   {@link Aes256Gcm#KEY_LENGTH}
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException as {@link #derive(MemorySegment, MemorySegment, Parameters, MemorySegment)}
     * @throws SafeBuffersException     if OpenSSL 3.2 or later is not found, or it fails
     */
    public static Secret derive(SecretMemory memory, Secret password, MemorySegment salt, Parameters parameters,
                                int length) {
        Objects.requireNonNull(memory, "memory");
        Objects.requireNonNull(password, "password");
        if (length < MIN_KEY_LENGTH) {
            throw new IllegalArgumentException("The key needs at least " + MIN_KEY_LENGTH + " bytes, not " + length);
        }
        return memory.allocate(length, out -> password.withSegment(p -> {
            derive(p, salt, parameters, out);
            return null;
        }));
    }
}
