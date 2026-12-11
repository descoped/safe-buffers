package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.internal.OpenSsl;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Objects;

import static io.descoped.safe.internal.OpenSsl.call;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * XAES-256-GCM (<a href="https://c2sp.org/XAES-256-GCM">C2SP</a>), authenticated encryption with
 * {@value #NONCE_LENGTH}-byte random nonces, through the system's OpenSSL 3, in place on the caller's memory as
 * {@link Aes256Gcm} is. From the key and the first half of the nonce it derives a key for this message alone, and then
 * encrypts with AES-256-GCM under that key and the second half of the nonce. Random nonces are then safe for any
 * practical number of messages under one key, without the 2<sup>32</sup> limit of AES-256-GCM's 12-byte nonces.
 *
 * <p>The derived key, and the values it is derived from, live only in native memory the call owns, and are wiped
 * before the call returns or throws; they are never on the Java heap. As with {@link Aes256Gcm}, the nonce never comes
 * from the caller ({@link #nonce()}), decryption writes only to native memory, and no plaintext is left unless the tag
 * verifies. The ciphertext is AES-256-GCM's: the ciphertext and then the {@value #TAG_LENGTH}-byte tag. Thread-safe.
 */
public final class XAes256Gcm {

    /** The length of a key, in bytes. */
    public static final int KEY_LENGTH = 32;
    /** The length of a nonce, in bytes (192 bits). */
    public static final int NONCE_LENGTH = 24;
    /** The length of the authentication tag, in bytes (128 bits). */
    public static final int TAG_LENGTH = Aes256Gcm.TAG_LENGTH;

    private static final int BLOCK = 16;
    private static final int HALF_NONCE = 12;
    // The scratch the derivation uses: L, K1, the two input blocks, the derived key and AES-256-GCM's nonce
    private static final long L = 0;
    private static final long K1 = 16;
    private static final long BLOCKS = 32;
    private static final long KX = 64;
    private static final long NX = 96;
    private static final long SCRATCH = NX + HALF_NONCE;

    private XAes256Gcm() {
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
     *                       receives the ciphertext and then the tag, and holds none of it if the call fails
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
        Aes256Gcm.checkKey(key);
        Aes256Gcm.checkAssociatedData(associatedData);
        Objects.requireNonNull(plaintext, "plaintext");
        long length = plaintext.byteSize() + TAG_LENGTH;
        Segments.writable(out, Segments.OUTPUT, length);
        Segments.separate(out.asSlice(0, length), Segments.OUTPUT, Aes256Gcm.read(key, plaintext, associatedData));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment scratch = arena.allocate(SCRATCH);
            try {
                derive(key, nonce.segment(), scratch);
                Aes256Gcm.seal(scratch.asSlice(KX, KEY_LENGTH), scratch.asSlice(NX, HALF_NONCE), associatedData,
                        plaintext, out);
            } finally {
                scratch.fill((byte) 0);
            }
        }
    }

    /**
     * Decrypts and verifies {@code ciphertext} (the ciphertext followed by the tag) into {@code out}. Unless the tag
     * verifies, {@code out} is zeroed before the call throws, so no plaintext is left in it.
     *
     * @param key            {@value #KEY_LENGTH} bytes of native memory, typically a secret's segment
     * @param nonce          the {@value #NONCE_LENGTH} bytes of the nonce it was encrypted with, native or heap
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
        checkDecryption(key, nonce, associatedData, ciphertext, out, true);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment scratch = arena.allocate(SCRATCH);
            try {
                derive(key, nonce, scratch);
                Aes256Gcm.decrypt(scratch.asSlice(KX, KEY_LENGTH), scratch.asSlice(NX, HALF_NONCE), associatedData,
                        ciphertext, out);
            } finally {
                scratch.fill((byte) 0);
            }
        }
    }

    /**
     * Decrypts and verifies {@code ciphertext} into {@code out} on the Java heap or in native memory, for data that is
     * <em>not secret</em>, such as a large document whose confidentiality the encryption protects at rest, but which
     * the caller keeps in a {@code byte[]} anyway. For a secret, use
     * {@link #decrypt(MemorySegment, MemorySegment, List, MemorySegment, MemorySegment)}, which writes only to native
     * memory.
     *
     * <p>It takes two passes over the ciphertext, which is read in place and never copied. The first only checks the
     * tag: the plaintext it makes goes through a small native buffer, wiped after. Only if the tag verifies does the
     * second decrypt into {@code out}, and it checks the tag again. So unless the ciphertext changes during the call,
     * no plaintext that has not been verified is ever written to {@code out}, nor copied by the garbage collector. The
     * ciphertext must not change during the call: if it does, the second check fails, and the plaintext the second
     * pass wrote is zeroed before the call throws. Whatever fails once the arguments are accepted, the plaintext's
     * length at the start of {@code out} is zeroed, and the rest is never written; an argument that is refused leaves
     * {@code out} as it was, since nothing was written. Do not read it before the call returns. The derived key never
     * leaves native memory the call owns, as for
     * {@link #decrypt(MemorySegment, MemorySegment, List, MemorySegment, MemorySegment)}. The cost is a second pass of
     * AES-256-GCM.
     *
     * @param key            {@value #KEY_LENGTH} bytes of native memory, typically a secret's segment
     * @param nonce          the {@value #NONCE_LENGTH} bytes of the nonce it was encrypted with, native or heap
     * @param associatedData the associated data it was encrypted with, in the same order
     * @param ciphertext     the ciphertext and then the tag, at least {@value #TAG_LENGTH} bytes, native or heap
     * @param out            at least {@code ciphertext.byteSize() - }{@value #TAG_LENGTH} bytes, native or heap
     * @throws AuthenticationException  if the tag does not verify
     * @throws IllegalArgumentException if the key is not {@value #KEY_LENGTH} bytes of native memory, the nonce is not
     *                                  {@value #NONCE_LENGTH} bytes, the ciphertext is shorter than the tag, or
     *                                  {@code out} is too short, read-only, or overlaps the key, the ciphertext or the
     *                                  associated data
     * @throws SafeBuffersException     if {@link Capability#AES_256_GCM} is not available, or OpenSSL fails
     */
    public static void decryptNotSecret(MemorySegment key, MemorySegment nonce, List<MemorySegment> associatedData,
                                        MemorySegment ciphertext, MemorySegment out) {
        long length = checkDecryption(key, nonce, associatedData, ciphertext, out, false);
        MemorySegment plaintext = out.asSlice(0, length);
        boolean verified = false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment scratch = arena.allocate(SCRATCH);
            try {
                derive(key, nonce, scratch);
                MemorySegment kx = scratch.asSlice(KX, KEY_LENGTH);
                MemorySegment nx = scratch.asSlice(NX, HALF_NONCE);
                Aes256Gcm.open(kx, nx, associatedData, ciphertext, null);
                Aes256Gcm.open(kx, nx, associatedData, ciphertext, plaintext);
                verified = true;
            } finally {
                scratch.fill((byte) 0);
            }
        } finally {
            if (!verified) {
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
        long length = Aes256Gcm.plaintextLength(ciphertext);
        return memory.allocate(length, out -> key.withSegment(k -> {
            decrypt(k, nonce, associatedData, ciphertext, out);
            return null;
        }));
    }

    /** The checks both decryptions make, in {@link Aes256Gcm}'s order; the plaintext's length. */
    private static long checkDecryption(MemorySegment key, MemorySegment nonce, List<MemorySegment> associatedData,
                                        MemorySegment ciphertext, MemorySegment out, boolean nativeOut) {
        Aes256Gcm.checkKey(key);
        Objects.requireNonNull(nonce, "nonce");
        if (nonce.byteSize() != NONCE_LENGTH) {
            throw new IllegalArgumentException("An XAES-256-GCM nonce is " + NONCE_LENGTH + " bytes, not "
                    + nonce.byteSize());
        }
        Aes256Gcm.checkAssociatedData(associatedData);
        long length = Aes256Gcm.plaintextLength(ciphertext);
        if (nativeOut) {
            Segments.secret(out, Segments.OUTPUT);
        }
        Segments.writable(out, Segments.OUTPUT, length);
        Segments.separate(out.asSlice(0, length), Segments.OUTPUT, Aes256Gcm.read(key, ciphertext, associatedData));
        return length;
    }

    /**
     * C2SP's derivation, into {@code scratch}: L = AES-256<sub>K</sub>(0<sup>128</sup>); K1 = L &lt;&lt; 1, with 0x87
     * in the last byte if L's top bit was set; Kx = AES-256<sub>K</sub>(M1 ⊕ K1) || AES-256<sub>K</sub>(M2 ⊕ K1), with
     * M1 = 00 01 58 00 || N[0:12] and M2 = 00 02 58 00 || N[0:12]; and AES-256-GCM's nonce N[12:24].
     */
    private static void derive(MemorySegment key, MemorySegment nonce, MemorySegment scratch) {
        Capability.AES_256_GCM.check();
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment ctx = call(() -> (MemorySegment) ssl.cipherCtxNew.invokeExact());
        if (ctx.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("XAES-256-GCM: no cipher context: " + ssl.errors());
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLength = arena.allocate(JAVA_INT);
            MemorySegment ecb = call(() -> (MemorySegment) ssl.aes256Ecb.invokeExact());
            check(ssl, call(() -> (int) ssl.encryptInit.invokeExact(ctx, ecb, MemorySegment.NULL, key,
                    MemorySegment.NULL)), "initialise");
            check(ssl, call(() -> (int) ssl.cipherCtxSetPadding.invokeExact(ctx, 0)), "turn off padding");
            MemorySegment l = scratch.asSlice(L, BLOCK);
            MemorySegment blocks = scratch.asSlice(BLOCKS, 2L * BLOCK);
            // L: the zero block, which the first input block holds until it is filled
            blocks.asSlice(0, BLOCK).fill((byte) 0);
            encryptBlocks(ssl, ctx, l, blocks.asSlice(0, BLOCK), outLength);
            MemorySegment k1 = scratch.asSlice(K1, BLOCK);
            int carry = 0;
            for (int i = BLOCK - 1; i >= 0; i--) {
                int b = l.get(JAVA_BYTE, i) & 0xFF;
                k1.set(JAVA_BYTE, i, (byte) (b << 1 | carry));
                carry = b >>> 7;
            }
            if (carry == 1) {
                k1.set(JAVA_BYTE, BLOCK - 1L, (byte) (k1.get(JAVA_BYTE, BLOCK - 1L) ^ 0x87));
            }
            for (int m = 0; m < 2; m++) {
                MemorySegment block = blocks.asSlice((long) m * BLOCK, BLOCK);
                block.set(JAVA_BYTE, 0, (byte) 0x00);
                block.set(JAVA_BYTE, 1, (byte) (m + 1));
                block.set(JAVA_BYTE, 2, (byte) 0x58);
                block.set(JAVA_BYTE, 3, (byte) 0x00);
                MemorySegment.copy(nonce, 0, block, 4, HALF_NONCE);
                for (int i = 0; i < BLOCK; i++) {
                    block.set(JAVA_BYTE, i, (byte) (block.get(JAVA_BYTE, i) ^ k1.get(JAVA_BYTE, i)));
                }
            }
            encryptBlocks(ssl, ctx, scratch.asSlice(KX, KEY_LENGTH), blocks, outLength);
            MemorySegment.copy(nonce, HALF_NONCE, scratch, NX, HALF_NONCE);
        } finally {
            call(() -> {
                ssl.cipherCtxFree.invokeExact(ctx);
                return null;
            });
        }
    }

    private static void encryptBlocks(OpenSsl ssl, MemorySegment ctx, MemorySegment out, MemorySegment in,
                                      MemorySegment outLength) {
        int length = (int) in.byteSize();
        check(ssl, call(() -> (int) ssl.encryptUpdate.invokeExact(ctx, out, outLength, in, length)), "derive the key");
        if (outLength.get(JAVA_INT, 0) != length) {
            throw new SafeBuffersException("XAES-256-GCM's key derivation wrote " + outLength.get(JAVA_INT, 0)
                    + " bytes for " + length);
        }
    }

    private static void check(OpenSsl ssl, int ok, String step) {
        if (ok != 1) {
            throw new SafeBuffersException("XAES-256-GCM could not " + step + ": " + ssl.errors());
        }
    }

    /**
     * A nonce for one {@link #encrypt}: {@value #NONCE_LENGTH} random bytes, made only by {@link #nonce()}. Its bytes
     * are not secret; the caller reads them to store them with the ciphertext. It is spent, atomically, when an
     * encryption with it starts, so two encryptions can never share it. Thread-safe.
     */
    public static final class Nonce extends SingleUseNonce {

        private Nonce(byte[] value) {
            super(value, "an XAES-256-GCM nonce is used once");
        }
    }
}
