package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.Objects;

import static io.descoped.safe.internal.OpenSsl.call;

/**
 * SHA-256 and HMAC-SHA256 through the system's OpenSSL 3 ({@code libcrypto}), in place on the caller's memory: a key
 * or a message in guarded memory is read where it is, and OpenSSL keeps its working state in native memory that it
 * clears. The JDK's {@code Mac} copies the key into a heap array ({@code SecretKeySpec}), and {@code MessageDigest}
 * buffers the message through heap arrays, so neither is used for secrets.
 *
 * <p>An HMAC key must be native memory, as every key in this package: a heap segment is refused. The message and the
 * output may be native or on the heap, since a digest or a tag of data that is not secret is not secret either; a
 * result that is a secret, such as a key derived with HMAC, belongs in native (guarded) memory. With a heap segment,
 * the call holds off the garbage collector until it returns, so heap inputs should be small (a date, a region, a
 * request's head). Thread-safe.
 */
public final class Sha256 {

    /** The length of a SHA-256 digest and of an HMAC-SHA256, in bytes. */
    public static final int LENGTH = 32;

    private Sha256() {
    }

    /**
     * The SHA-256 of {@code message}.
     *
     * @param message the bytes to hash
     * @param out     where to write the digest, at least {@link #LENGTH} bytes
     * @throws IllegalArgumentException if {@code out} is too short or read-only
     * @throws SafeBuffersException     if {@link Capability#SHA_256} is not available, or OpenSSL fails
     */
    public static void digest(MemorySegment message, MemorySegment out) {
        Objects.requireNonNull(message, "message");
        Segments.writable(out, Segments.OUTPUT, LENGTH);
        Capability.SHA_256.check();
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment md = call(() -> (MemorySegment) ssl.evpSha256.invokeExact());
        long length = message.byteSize();
        MethodHandle evpDigest = Segments.allNative(message, out) ? ssl.evpDigest : ssl.evpDigestCritical;
        int ok = call(() -> (int) evpDigest.invokeExact(message, length, out, MemorySegment.NULL, md,
                MemorySegment.NULL));
        if (ok != 1) {
            throw new SafeBuffersException("SHA-256 failed: " + ssl.errors());
        }
    }

    /**
     * The HMAC-SHA256 of {@code message} with {@code key}.
     *
     * @param key     the key, in native memory, typically a secret's segment
     * @param message the bytes to authenticate
     * @param out     where to write the result, at least {@link #LENGTH} bytes
     * @throws IllegalArgumentException if the key is on the Java heap or 2 GiB or longer, or {@code out} is too short
     *                                  or read-only
     * @throws SafeBuffersException     if {@link Capability#SHA_256} is not available, or OpenSSL fails
     */
    public static void hmac(MemorySegment key, MemorySegment message, MemorySegment out) {
        Segments.secret(key, "key");
        Objects.requireNonNull(message, "message");
        Segments.writable(out, Segments.OUTPUT, LENGTH);
        if (key.byteSize() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("An HMAC key is at most " + Integer.MAX_VALUE + " bytes");
        }
        int keyLength = (int) key.byteSize();
        Capability.SHA_256.check();
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment md = call(() -> (MemorySegment) ssl.evpSha256.invokeExact());
        long length = message.byteSize();
        MethodHandle hmac = Segments.allNative(message, out) ? ssl.hmac : ssl.hmacCritical;
        MemorySegment result = call(() -> (MemorySegment) hmac.invokeExact(md, key, keyLength, message, length, out,
                MemorySegment.NULL));
        if (result.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("HMAC-SHA256 failed: " + ssl.errors());
        }
    }
}
