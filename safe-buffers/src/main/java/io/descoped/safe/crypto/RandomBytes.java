package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.internal.OpenSsl;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.Objects;

import static io.descoped.safe.internal.OpenSsl.call;

/**
 * Cryptographically secure random bytes from OpenSSL's generator, written straight to where they are needed: key
 * material into guarded memory ({@code RAND_priv_bytes}, OpenSSL's generator kept apart for private values), public
 * values such as salts anywhere ({@code RAND_bytes}). The JDK's {@code SecureRandom} returns its bytes in heap arrays,
 * so it is not used for keys.
 *
 * <p>A failure of the generator is a {@link SafeBuffersException}; it never returns weak or partial output.
 * Thread-safe.
 */
public final class RandomBytes {

    /** Each call to OpenSSL fills at most this much: its length argument is an {@code int}. */
    private static final long CHUNK = 1L << 30;
    /** A heap segment is filled in smaller steps, since a critical call holds off the garbage collector. */
    private static final long HEAP_CHUNK = 1L << 20;

    private RandomBytes() {
    }

    /**
     * A new secret of {@code length} random bytes, for a key: generated straight into guarded memory.
     *
     * @param memory where the secret is allocated
     * @param length its length in bytes, for example {@link Aes256Gcm#KEY_LENGTH}
     * @return the secret, to close when it is no longer needed
     * @throws IllegalArgumentException if {@code length} is negative
     * @throws SafeBuffersException     if {@link Capability#RANDOM} is not available, or the generator fails
     */
    public static Secret secret(SecretMemory memory, int length) {
        Objects.requireNonNull(memory, "memory");
        if (length < 0) {
            throw new IllegalArgumentException("Invalid length " + length);
        }
        return memory.allocate(length, RandomBytes::fillPrivate);
    }

    /**
     * Fills {@code out} with random bytes for a private value, from OpenSSL's private generator.
     *
     * @param out native memory, typically a secret's segment inside {@link SecretMemory#allocate}
     * @throws IllegalArgumentException if {@code out} is on the Java heap or read-only
     * @throws SafeBuffersException     if {@link Capability#RANDOM} is not available, or the generator fails
     */
    public static void fillPrivate(MemorySegment out) {
        Segments.secret(out, Segments.OUTPUT);
        Segments.writable(out, Segments.OUTPUT, 0);
        Capability.RANDOM.check();
        fill(out, OpenSsl.get().randPrivBytes, CHUNK);
    }

    /**
     * Fills {@code out} with public random bytes, for a salt or another value that is not secret.
     *
     * @param out native or heap memory
     * @throws IllegalArgumentException if {@code out} is read-only
     * @throws SafeBuffersException     if {@link Capability#RANDOM} is not available, or the generator fails
     */
    public static void fill(MemorySegment out) {
        Segments.writable(out, Segments.OUTPUT, 0);
        Capability.RANDOM.check();
        OpenSsl ssl = OpenSsl.get();
        if (out.isNative()) {
            fill(out, ssl.randBytes, CHUNK);
        } else {
            fill(out, ssl.randBytesCritical, HEAP_CHUNK);
        }
    }

    private static void fill(MemorySegment out, MethodHandle rand, long chunk) {
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        for (long at = 0; at < out.byteSize(); at += chunk) {
            MemorySegment part = out.asSlice(at, Math.min(chunk, out.byteSize() - at));
            int length = (int) part.byteSize();
            int ok = call(() -> (int) rand.invokeExact(part, length));
            if (ok != 1) {
                out.fill((byte) 0);
                throw new SafeBuffersException("OpenSSL's random generator failed: " + ssl.errors());
            }
        }
    }
}
