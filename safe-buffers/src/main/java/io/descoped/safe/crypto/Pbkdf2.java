package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;

import java.lang.foreign.MemorySegment;
import java.util.Map;
import java.util.Objects;

/**
 * PBKDF2 with HMAC-SHA256 (RFC 8018), password-based key derivation through the system's OpenSSL 3, from a password
 * in native memory into native memory. The JDK's {@code PBEKeySpec} holds the password in a {@code char[]} and the
 * key in a heap array, so it is not used.
 *
 * <p>Only modern parameters are accepted: at least {@value #MIN_ITERATIONS} iterations (the recommendation for
 * PBKDF2-HMAC-SHA256 in OWASP's Password Storage Cheat Sheet), a salt of at least {@value #MIN_SALT_LENGTH} bytes
 * (NIST SP 800-132), and a key of at least {@value #MIN_KEY_LENGTH} bytes. Use a random salt for each password
 * ({@link RandomBytes#fill}); it is not secret.
 * Where the choice is free, {@link Argon2id} resists hardware attacks better. Thread-safe.
 */
public final class Pbkdf2 {

    /** The fewest iterations accepted. */
    public static final int MIN_ITERATIONS = 600_000;
    /** The shortest salt accepted, in bytes. */
    public static final int MIN_SALT_LENGTH = 16;
    /** The shortest key it derives, in bytes. */
    public static final int MIN_KEY_LENGTH = 16;

    private Pbkdf2() {
    }

    /**
     * Derives a key from {@code password} and {@code salt} into {@code out}, which it fills.
     *
     * @param password   the password, in native memory (a secret's segment); not empty
     * @param salt       at least {@value #MIN_SALT_LENGTH} bytes, native or heap
     * @param iterations at least {@value #MIN_ITERATIONS}
     * @param out        native memory of at least {@value #MIN_KEY_LENGTH} bytes, typically a secret's segment
     *                   inside {@link SecretMemory#allocate}; zeroed if the derivation fails
     * @throws IllegalArgumentException if the password is empty or on the heap, the salt is too short, there are too
     *                                  few iterations, or {@code out} is on the heap, too short, read-only, or
     *                                  overlaps the password or the salt
     * @throws SafeBuffersException     if {@link Capability#PBKDF2} is not available, or OpenSSL fails
     */
    public static void derive(MemorySegment password, MemorySegment salt, int iterations, MemorySegment out) {
        PasswordKdf.check(password, salt, MIN_SALT_LENGTH, out, MIN_KEY_LENGTH);
        if (iterations < MIN_ITERATIONS) {
            throw new IllegalArgumentException("PBKDF2 needs at least " + MIN_ITERATIONS + " iterations, not "
                    + iterations);
        }
        Capability.PBKDF2.check();
        PasswordKdf.derive(PasswordKdf.Kdf.PBKDF2, password, salt, Map.of(), Map.of("iter", (long) iterations),
                Map.of("digest", "SHA256"), out);
    }

    /**
     * Derives a key of {@code length} bytes from {@code password} and {@code salt} into a new secret.
     *
     * @param memory     where the key is allocated
     * @param password   the password; not empty
     * @param salt       at least {@value #MIN_SALT_LENGTH} bytes, native or heap
     * @param iterations at least {@value #MIN_ITERATIONS}
     * @param length     the key's length, at least {@value #MIN_KEY_LENGTH} bytes, for example
     *                   {@link Aes256Gcm#KEY_LENGTH}
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException as {@link #derive(MemorySegment, MemorySegment, int, MemorySegment)}
     * @throws SafeBuffersException     if {@link Capability#PBKDF2} is not available, or OpenSSL fails
     */
    public static Secret derive(SecretMemory memory, Secret password, MemorySegment salt, int iterations,
                                int length) {
        Objects.requireNonNull(memory, "memory");
        Objects.requireNonNull(password, "password");
        if (length < MIN_KEY_LENGTH) {
            throw new IllegalArgumentException("The key needs at least " + MIN_KEY_LENGTH + " bytes, not " + length);
        }
        return memory.allocate(length, out -> password.withSegment(p -> {
            derive(p, salt, iterations, out);
            return null;
        }));
    }
}
