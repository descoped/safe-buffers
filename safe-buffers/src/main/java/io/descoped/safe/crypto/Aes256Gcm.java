package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.internal.OpenSsl;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import static io.descoped.safe.internal.OpenSsl.call;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * AES-256-GCM, authenticated encryption, through the system's OpenSSL 3 ({@code libcrypto}), in place on the caller's
 * memory: the key and the plaintext are read where they are, and decryption writes the plaintext only to native
 * memory, typically a new {@link Secret}. The JDK's {@code Cipher} copies the key and the plaintext through heap
 * arrays, so it is not used for secrets.
 *
 * <p>The nonce never comes from the caller. {@link #nonce()} makes a random one, which the caller can read (to store
 * it with the ciphertext, or to include it in the associated data) and which {@link #encrypt} accepts once: a GCM
 * nonce used twice with the same key gives away the authentication key and the XOR of the two plaintexts. With random
 * nonces, one key should encrypt no more than 2<sup>32</sup> messages (NIST SP 800-38D, section 8.3).
 *
 * <p>The key is {@value #KEY_LENGTH} bytes of native memory, a secret's segment; the tag is {@value #TAG_LENGTH}
 * bytes and follows the ciphertext. Associated data may be given in several segments, which are authenticated in
 * order, as if they were one. Each call has an OpenSSL context of its own, freed (and cleansed) on every path.
 * Thread-safe.
 */
public final class Aes256Gcm {

    /** The length of a key, in bytes. */
    public static final int KEY_LENGTH = 32;
    /** The length of a nonce, in bytes (96 bits). */
    public static final int NONCE_LENGTH = 12;
    /** The length of the authentication tag, in bytes (128 bits). */
    public static final int TAG_LENGTH = 16;

    private static final long CHUNK = 1L << 30;
    private static final long HEAP_CHUNK = 1L << 20;
    /** The native buffer a check of the tag alone decrypts through. */
    private static final long SINK = 1L << 16;

    private Aes256Gcm() {
    }

    /**
     * A new random nonce, for one {@link #encrypt}.
     *
     * @return the nonce
     * @throws SafeBuffersException if {@link Capability#RANDOM} is not available, or the generator fails
     */
    public static Nonce nonce() {
        byte[] value = new byte[NONCE_LENGTH];
        RandomBytes.fill(MemorySegment.ofArray(value));
        return new Nonce(value);
    }

    /**
     * Encrypts {@code plaintext} with {@code key} and {@code nonce}, authenticating {@code associatedData} too, and
     * writes the ciphertext followed by the tag to {@code out}. The nonce is spent when the call starts, before
     * anything else, also if the call then fails.
     *
     * @param key            {@value #KEY_LENGTH} bytes of native memory, typically a secret's segment
     * @param nonce          a nonce from {@link #nonce()}, not used before
     * @param associatedData authenticated but not encrypted, in order; may be empty
     * @param plaintext      what to encrypt: a secret's segment, or any segment; may be empty
     * @param out            at least {@code plaintext.byteSize() + }{@value #TAG_LENGTH} bytes, native or heap: it
     *                       receives the ciphertext and then the tag
     * @throws IllegalStateException    if the nonce was used already
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes of native memory, or {@code out}
     *                                  is too short, read-only, or overlaps the key, the plaintext or the associated
     *                                  data
     * @throws SafeBuffersException     if {@link Capability#AES_256_GCM} is not available, or OpenSSL fails
     */
    public static void encrypt(MemorySegment key, Nonce nonce, List<MemorySegment> associatedData,
                               MemorySegment plaintext, MemorySegment out) {
        Objects.requireNonNull(nonce, "nonce");
        nonce.spend();
        seal(key, nonce.segment(), associatedData, plaintext, out);
    }

    /**
     * {@link #encrypt} with the {@value #NONCE_LENGTH}-byte {@code iv} given, for XAES-256-GCM, which derives it.
     * The caller guarantees that {@code iv} is never used twice with {@code key}.
     */
    static void seal(MemorySegment key, MemorySegment iv, List<MemorySegment> associatedData,
                     MemorySegment plaintext, MemorySegment out) {
        checkKey(key);
        checkAssociatedData(associatedData);
        Objects.requireNonNull(plaintext, "plaintext");
        long length = plaintext.byteSize();
        Segments.writable(out, Segments.OUTPUT, length + TAG_LENGTH);
        Segments.separate(out.asSlice(0, length + TAG_LENGTH), Segments.OUTPUT, read(key, plaintext, associatedData));
        Capability.AES_256_GCM.check();
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment ctx = newContext(ssl);
        boolean done = false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment nativeIv = arena.allocate(NONCE_LENGTH);
            MemorySegment.copy(iv, 0, nativeIv, 0, NONCE_LENGTH);
            MemorySegment outLength = arena.allocate(JAVA_INT);
            MemorySegment cipher = call(() -> (MemorySegment) ssl.aes256Gcm.invokeExact());
            check(ssl, call(() -> (int) ssl.encryptInit.invokeExact(ctx, cipher, MemorySegment.NULL, key,
                            nativeIv)),
                    "initialise");
            for (MemorySegment data : associatedData) {
                update(ssl, ssl.encryptUpdate, ssl.encryptUpdateCritical, ctx, MemorySegment.NULL, data, outLength);
            }
            update(ssl, ssl.encryptUpdate, ssl.encryptUpdateCritical, ctx, out.asSlice(0, length), plaintext,
                    outLength);
            MemorySegment rest = arena.allocate(TAG_LENGTH);
            check(ssl, call(() -> (int) ssl.encryptFinal.invokeExact(ctx, rest, outLength)), "finish");
            MemorySegment tag = arena.allocate(TAG_LENGTH);
            check(ssl, call(() -> (int) ssl.cipherCtxCtrl.invokeExact(ctx, OpenSsl.EVP_CTRL_GCM_GET_TAG, TAG_LENGTH,
                    tag)), "read the tag");
            MemorySegment.copy(tag, 0, out, length, TAG_LENGTH);
            done = true;
        } finally {
            freeContext(ssl, ctx);
            if (!done) {
                out.asSlice(0, length + TAG_LENGTH).fill((byte) 0);
            }
        }
    }

    /**
     * Decrypts and verifies {@code ciphertext} (the ciphertext followed by the tag) into {@code out}. Unless the tag
     * verifies, {@code out} is zeroed before the call throws, so no plaintext is left in it.
     *
     * @param key            {@value #KEY_LENGTH} bytes of native memory, typically a secret's segment
     * @param nonce          the {@value #NONCE_LENGTH} bytes of the nonce it was encrypted with
     * @param associatedData the associated data it was encrypted with, in the same order
     * @param ciphertext     the ciphertext and then the tag, at least {@value #TAG_LENGTH} bytes, native or heap
     * @param out            native memory of at least {@code ciphertext.byteSize() - }{@value #TAG_LENGTH} bytes,
     *                       typically a secret's segment inside {@link SecretMemory#allocate}
     * @throws AuthenticationException  if the tag does not verify
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes of native memory, the nonce is not
     *                                  {@value #NONCE_LENGTH} bytes, the ciphertext is shorter than the tag, or
     *                                  {@code out} is on the heap, too short, read-only, or overlaps the key, the
     *                                  ciphertext or the associated data
     * @throws SafeBuffersException     if {@link Capability#AES_256_GCM} is not available, or OpenSSL fails
     */
    public static void decrypt(MemorySegment key, MemorySegment nonce, List<MemorySegment> associatedData,
                               MemorySegment ciphertext, MemorySegment out) {
        checkKey(key);
        Objects.requireNonNull(nonce, "nonce");
        if (nonce.byteSize() != NONCE_LENGTH) {
            throw new IllegalArgumentException("A nonce is " + NONCE_LENGTH + " bytes, not " + nonce.byteSize());
        }
        checkAssociatedData(associatedData);
        long length = plaintextLength(ciphertext);
        Segments.secret(out, Segments.OUTPUT);
        Segments.writable(out, Segments.OUTPUT, length);
        Segments.separate(out.asSlice(0, length), Segments.OUTPUT, read(key, ciphertext, associatedData));
        open(key, nonce, associatedData, ciphertext, out.asSlice(0, length));
    }

    /**
     * {@link #decrypt(MemorySegment, MemorySegment, List, MemorySegment, MemorySegment)} after its checks, into
     * {@code plaintext} (exactly the plaintext's length, native or heap), zeroed unless the tag verifies; or, with
     * {@code null}, only whether the tag verifies: the plaintext goes through a small native buffer, wiped after.
     */
    static void open(MemorySegment key, MemorySegment nonce, List<MemorySegment> associatedData,
                     MemorySegment ciphertext, @Nullable MemorySegment plaintext) {
        long length = ciphertext.byteSize() - TAG_LENGTH;
        Capability.AES_256_GCM.check();
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment ctx = newContext(ssl);
        boolean verified = false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment iv = arena.allocate(NONCE_LENGTH);
            MemorySegment.copy(nonce, 0, iv, 0, NONCE_LENGTH);
            MemorySegment tag = arena.allocate(TAG_LENGTH);
            MemorySegment.copy(ciphertext, length, tag, 0, TAG_LENGTH);
            MemorySegment outLength = arena.allocate(JAVA_INT);
            MemorySegment cipher = call(() -> (MemorySegment) ssl.aes256Gcm.invokeExact());
            check(ssl, call(() -> (int) ssl.decryptInit.invokeExact(ctx, cipher, MemorySegment.NULL, key, iv)),
                    "initialise");
            for (MemorySegment data : associatedData) {
                update(ssl, ssl.decryptUpdate, ssl.decryptUpdateCritical, ctx, MemorySegment.NULL, data, outLength);
            }
            if (plaintext != null) {
                update(ssl, ssl.decryptUpdate, ssl.decryptUpdateCritical, ctx, plaintext,
                        ciphertext.asSlice(0, length), outLength);
            } else {
                discard(ssl, ctx, ciphertext.asSlice(0, length), arena.allocate(SINK), outLength);
            }
            check(ssl, call(() -> (int) ssl.cipherCtxCtrl.invokeExact(ctx, OpenSsl.EVP_CTRL_GCM_SET_TAG, TAG_LENGTH,
                    tag)), "set the tag");
            MemorySegment rest = arena.allocate(TAG_LENGTH);
            int ok = call(() -> (int) ssl.decryptFinal.invokeExact(ctx, rest, outLength));
            if (ok != 1) {
                ssl.clearErrors();
                throw new AuthenticationException();
            }
            verified = true;
        } finally {
            freeContext(ssl, ctx);
            if (!verified && plaintext != null) {
                plaintext.fill((byte) 0);
            }
        }
    }

    /**
     * Decrypts and verifies {@code ciphertext} (the ciphertext followed by the tag) into a new secret. Unless the tag
     * verifies, no secret is made, and the memory it would have taken is wiped.
     *
     * @param memory         where the secret is allocated
     * @param key            the {@value #KEY_LENGTH}-byte key
     * @param nonce          the {@value #NONCE_LENGTH} bytes of the nonce it was encrypted with
     * @param associatedData the associated data it was encrypted with, in the same order
     * @param ciphertext     the ciphertext and then the tag, native or heap
     * @return the plaintext, to close when it is no longer needed
     * @throws AuthenticationException  if the tag does not verify
     * @throws IllegalArgumentException as {@link #decrypt(MemorySegment, MemorySegment, List, MemorySegment,
     *                                  MemorySegment)}
     * @throws SafeBuffersException     if {@link Capability#AES_256_GCM} is not available, or OpenSSL fails
     */
    public static Secret decrypt(SecretMemory memory, Secret key, MemorySegment nonce,
                                 List<MemorySegment> associatedData, MemorySegment ciphertext) {
        Objects.requireNonNull(memory, "memory");
        Objects.requireNonNull(key, "key");
        long length = plaintextLength(ciphertext);
        return memory.allocate(length, out -> key.withSegment(k -> {
            decrypt(k, nonce, associatedData, ciphertext, out);
            return null;
        }));
    }

    /** Everything a call reads besides the nonce, which it copies first. */
    static List<MemorySegment> read(MemorySegment key, MemorySegment input,
                                            List<MemorySegment> associatedData) {
        List<MemorySegment> read = new ArrayList<>(associatedData.size() + 2);
        read.add(key);
        read.add(input);
        read.addAll(associatedData);
        return read;
    }

    static long plaintextLength(MemorySegment ciphertext) {
        Objects.requireNonNull(ciphertext, "ciphertext");
        if (ciphertext.byteSize() < TAG_LENGTH) {
            throw new IllegalArgumentException("The ciphertext is shorter than its " + TAG_LENGTH + "-byte tag");
        }
        return ciphertext.byteSize() - TAG_LENGTH;
    }

    static void checkKey(MemorySegment key) {
        Segments.secret(key, "key");
        if (key.byteSize() != KEY_LENGTH) {
            throw new IllegalArgumentException("An AES-256 key is " + KEY_LENGTH + " bytes, not " + key.byteSize());
        }
    }

    static void checkAssociatedData(List<MemorySegment> associatedData) {
        Objects.requireNonNull(associatedData, "associatedData");
        for (MemorySegment data : associatedData) {
            Objects.requireNonNull(data, "associatedData");
        }
    }

    private static MemorySegment newContext(OpenSsl ssl) {
        MemorySegment ctx = call(() -> (MemorySegment) ssl.cipherCtxNew.invokeExact());
        if (ctx.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("AES-256-GCM: no cipher context: " + ssl.errors());
        }
        return ctx;
    }

    private static void freeContext(OpenSsl ssl, MemorySegment ctx) {
        call(() -> {
            ssl.cipherCtxFree.invokeExact(ctx);
            return null;
        });
    }

    /**
     * Feeds {@code in} to the cipher in steps an {@code int} can count, writing to {@code out} (or, with
     * {@link MemorySegment#NULL}, authenticating it only).
     */
    private static void update(OpenSsl ssl, MethodHandle nativeUpdate, MethodHandle criticalUpdate, MemorySegment ctx,
                               MemorySegment out, MemorySegment in, MemorySegment outLength) {
        boolean onlyNative = Segments.allNative(in, out);
        MethodHandle handle = onlyNative ? nativeUpdate : criticalUpdate;
        long chunk = onlyNative ? CHUNK : HEAP_CHUNK;
        boolean authenticateOnly = out.equals(MemorySegment.NULL);
        for (long at = 0; at < in.byteSize(); at += chunk) {
            long size = Math.min(chunk, in.byteSize() - at);
            MemorySegment from = in.asSlice(at, size);
            MemorySegment to = authenticateOnly ? MemorySegment.NULL : out.asSlice(at, size);
            int length = (int) size;
            check(ssl, call(() -> (int) handle.invokeExact(ctx, to, outLength, from, length)), "process the data");
            if (!authenticateOnly && outLength.get(JAVA_INT, 0) != length) {
                throw new SafeBuffersException("AES-256-GCM wrote " + outLength.get(JAVA_INT, 0) + " bytes for "
                        + length);
            }
        }
    }

    /** Decrypts {@code in} through {@code sink}, a chunk at a time, keeping nothing: for the tag only. */
    private static void discard(OpenSsl ssl, MemorySegment ctx, MemorySegment in, MemorySegment sink,
                                MemorySegment outLength) {
        MethodHandle handle = in.isNative() ? ssl.decryptUpdate : ssl.decryptUpdateCritical;
        try {
            for (long at = 0; at < in.byteSize(); at += SINK) {
                long size = Math.min(SINK, in.byteSize() - at);
                MemorySegment from = in.asSlice(at, size);
                MemorySegment to = sink.asSlice(0, size);
                int length = (int) size;
                check(ssl, call(() -> (int) handle.invokeExact(ctx, to, outLength, from, length)), "process the data");
                if (outLength.get(JAVA_INT, 0) != length) {
                    throw new SafeBuffersException("AES-256-GCM wrote " + outLength.get(JAVA_INT, 0) + " bytes for "
                            + length);
                }
            }
        } finally {
            sink.fill((byte) 0);
        }
    }

    private static void check(OpenSsl ssl, int ok, String step) {
        if (ok != 1) {
            throw new SafeBuffersException("AES-256-GCM could not " + step + ": " + ssl.errors());
        }
    }

    /**
     * A nonce for one {@link #encrypt}: {@value #NONCE_LENGTH} random bytes, made only by {@link #nonce()}. Its bytes
     * are not secret; the caller reads them to store them with the ciphertext. It is spent, atomically, when an
     * encryption with it starts, so two encryptions can never share it. Thread-safe.
     */
    public static final class Nonce extends SingleUseNonce {

        private Nonce(byte[] value) {
            super(value, "a GCM nonce is used once");
        }
    }
}
