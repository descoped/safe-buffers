package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.internal.OpenSsl;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import static io.descoped.safe.internal.OpenSsl.call;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * A private key that signs where it is, in OpenSSL's memory: read once from a {@link Secret} (PKCS#8, PEM or DER, or a
 * private JWK) or generated, and never on the Java heap. Signing takes a message, native or on the heap (a message is
 * not secret), and gives the signature, which is not secret either, as a {@code byte[]}.
 * <pre>{@code
 * try (SigningKey key = SigningKey.fromPkcs8(pem)) {
 *     byte[] signature = key.sign(SignatureAlgorithm.ES256, MemorySegment.ofArray(signingInput));
 * }
 * }</pre>
 *
 * <p>The keys are modern ones only: RSA of 2048 to 16384 bits (PS256), EC on P-256 (ES256) and Ed25519 (EdDSA). The
 * key is held as an OpenSSL {@code EVP_PKEY}. Its private values are in OpenSSL's secure heap, which this class sets
 * up on first use where the process has none yet: locked memory, with guard pages, cleared when it is freed. If the
 * secure heap cannot be had (a limit on locked memory) or is full, OpenSSL keeps them in its ordinary memory, still
 * off the Java heap, and clears them when the key is freed. Some values OpenSSL derives for speed, such as RSA's
 * Montgomery contexts, are in its ordinary memory either way.
 *
 * <p>A key is checked when it is read: its kind and size, and that its private and public halves belong together.
 * Thread-safe: any number of threads may sign at once, and {@link #close()} waits for signatures in progress. Close a
 * key as soon as it is no longer needed; one that becomes unreachable without being closed is freed when the garbage
 * collector finds it, and that is logged.
 */
public final class SigningKey implements AutoCloseable {

    /** The kinds of key. */
    public enum Type {
        /** RSA, 2048 to 16384 bits: {@link SignatureAlgorithm#PS256}. */
        RSA(EnumSet.of(SignatureAlgorithm.PS256)),
        /** ECDSA on P-256: {@link SignatureAlgorithm#ES256}. */
        EC_P256(EnumSet.of(SignatureAlgorithm.ES256)),
        /** Ed25519: {@link SignatureAlgorithm#EDDSA}. */
        ED25519(EnumSet.of(SignatureAlgorithm.EDDSA));

        private final Set<SignatureAlgorithm> algorithms;

        Type(Set<SignatureAlgorithm> algorithms) {
            this.algorithms = Set.copyOf(algorithms);
        }

        /**
         * The algorithms a key of this kind signs with.
         *
         * @return the algorithms
         */
        public Set<SignatureAlgorithm> algorithms() {
            return algorithms;
        }
    }

    private static final System.Logger LOG = System.getLogger(SigningKey.class.getName());
    private static final Cleaner CLEANER = Cleaner.create();
    private static final int MIN_RSA_BITS = 2048;
    private static final int MAX_RSA_BITS = 16384;
    private static final int EVP_PKEY_RSA = 6;
    private static final int EVP_PKEY_EC = 408;
    private static final int EVP_PKEY_ED25519 = 1087;
    private static final int RSA_PKCS1_PSS_PADDING = 6;
    private static final int RSA_PSS_SALTLEN_DIGEST = -1;
    /** OpenSSL's secure heap: enough for some dozens of keys; beyond it, OpenSSL uses its ordinary memory. */
    private static final long SECURE_HEAP = 1L << 16;
    private static final long SECURE_HEAP_MIN = 32;
    private static final int FIELD = 32;

    private final Type type;
    private final Set<SignatureAlgorithm> algorithms;
    private final PublicKey publicKey;
    private final MemorySegment pkey;
    private final Free free;
    private final Cleaner.Cleanable cleanable;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    private SigningKey(Type type, Set<SignatureAlgorithm> algorithms, MemorySegment pkey) {
        this.type = type;
        this.algorithms = Set.copyOf(algorithms);
        this.pkey = pkey;
        this.free = new Free(pkey, new AtomicBoolean());
        this.cleanable = CLEANER.register(this, free);
        try {
            this.publicKey = exportPublicKey(type, pkey);
        } catch (RuntimeException e) {
            free.explicit.set(true);
            cleanable.clean();
            throw e;
        }
    }

    /** Frees the key; for one that was never closed, logs it. Holds no reference to the key. */
    private record Free(MemorySegment pkey, AtomicBoolean explicit) implements Runnable {
        @Override
        public void run() {
            if (!explicit.get()) {
                LOG.log(System.Logger.Level.WARNING, "A signing key was not closed; it is freed now that it is"
                        + " unreachable");
            }
            OpenSsl ssl = OpenSsl.get();
            call(() -> {
                ssl.pkeyFree.invokeExact(pkey);
                return null;
            });
        }
    }

    // ------------------------------------------------------------------------------------------------ Reading

    /**
     * Reads an unencrypted PKCS#8 private key, DER or PEM ({@code -----BEGIN PRIVATE KEY-----}; text around the block,
     * such as {@code openssl pkcs12}'s bag attributes, is ignored). Encrypted PKCS#8 and the legacy {@code RSA PRIVATE
     * KEY} and {@code EC PRIVATE KEY} forms are refused, with the {@code openssl} command that converts them once.
     *
     * @param pkcs8 the key; it stays the caller's, to close
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException if it is not such a key, or not RSA of 2048 to 16384 bits, EC on P-256 or
     *                                  Ed25519, or its halves do not belong together; the message never holds key bytes
     * @throws IllegalStateException    if {@code pkcs8} is closed
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails
     */
    public static SigningKey fromPkcs8(Secret pkcs8) {
        Objects.requireNonNull(pkcs8, "pkcs8");
        OpenSsl ssl = ready();
        return pkcs8.withSegment(text -> {
            if (text.byteSize() > 0 && text.get(JAVA_BYTE, 0) == Der.SEQUENCE) {
                return load(ssl, text, null, null);
            }
            try (Scratch scratch = new Scratch()) {
                return load(ssl, Pem.decode(text, scratch), null, null);
            }
        });
    }

    /**
     * Reads a private JWK (RFC 7517): RSA with its CRT values ({@code n e d p q dp dq qi}), EC on P-256
     * ({@code x y d}), or OKP on Ed25519 ({@code x d}), in unpadded Base64url. A {@code use} other than {@code sig},
     * {@code key_ops} without {@code sign}, or an {@code alg} the key does not sign with here is refused; an
     * {@code alg} restricts the key to that algorithm. Other members, such as {@code kid}, are ignored.
     *
     * @param jwk the JSON object, UTF-8; it stays the caller's, to close
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException if it is not such a JWK, or its halves do not belong together; the message never
     *                                  holds key bytes
     * @throws IllegalStateException    if {@code jwk} is closed
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails
     */
    public static SigningKey fromJwk(Secret jwk) {
        Objects.requireNonNull(jwk, "jwk");
        OpenSsl ssl = ready();
        return jwk.withSegment(text -> {
            try (Scratch scratch = new Scratch()) {
                Jwk.Read read = Jwk.read(text, scratch);
                SigningKey key = load(ssl, read.pkcs8(), read.type(), read.algorithm());
                if (read.ed25519PublicKey() != null) {
                    try {
                        checkEd25519(ssl, key, read.ed25519PublicKey());
                    } catch (RuntimeException e) {
                        key.close();
                        throw e;
                    }
                }
                return key;
            }
        });
    }

    /**
     * Generates a new key in OpenSSL's memory, from OpenSSL's random generator, such as a DPoP key for a run.
     *
     * @param type {@link Type#EC_P256} or {@link Type#ED25519}
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException for {@link Type#RSA}, which is read, not generated here
     * @throws SafeBuffersException     if OpenSSL 3 is not found, or it fails
     */
    public static SigningKey generate(Type type) {
        Objects.requireNonNull(type, "type");
        if (type == Type.RSA) {
            throw new IllegalArgumentException("RSA keys are read, not generated: generate an EC_P256 or ED25519 key");
        }
        OpenSsl ssl = ready();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name = arena.allocateFrom(type == Type.EC_P256 ? "EC" : "ED25519");
            MemorySegment ctx = call(() -> (MemorySegment) ssl.pkeyCtxNewFromName.invokeExact(MemorySegment.NULL, name,
                    MemorySegment.NULL));
            if (ctx.equals(MemorySegment.NULL)) {
                throw new SafeBuffersException("No key generation context: " + ssl.errors());
            }
            try {
                check(ssl, call(() -> (int) ssl.pkeyKeygenInit.invokeExact(ctx)), "start the key generation");
                if (type == Type.EC_P256) {
                    MemorySegment group = arena.allocateFrom("P-256");
                    check(ssl, call(() -> (int) ssl.pkeyCtxSetGroupName.invokeExact(ctx, group)), "choose P-256");
                }
                MemorySegment slot = arena.allocate(ADDRESS);
                check(ssl, call(() -> (int) ssl.pkeyGenerate.invokeExact(ctx, slot)), "generate the key");
                return new SigningKey(type, type.algorithms(), slot.get(ADDRESS, 0));
            } finally {
                call(() -> {
                    ssl.pkeyCtxFree.invokeExact(ctx);
                    return null;
                });
            }
        }
    }

    /** OpenSSL, with its secure heap set up if the process has none yet. */
    private static OpenSsl ready() {
        OpenSsl ssl = OpenSsl.get();
        SecureHeap.ensure(ssl);
        return ssl;
    }

    /** Sets up OpenSSL's secure heap once; a failure (a limit on locked memory) leaves OpenSSL's ordinary memory. */
    private static final class SecureHeap {
        private static boolean tried;

        static synchronized void ensure(OpenSsl ssl) {
            if (tried) {
                return;
            }
            tried = true;
            if (call(() -> (int) ssl.secureMallocInitialized.invokeExact()) == 0) {
                int ok = call(() -> (int) ssl.secureMallocInit.invokeExact(SECURE_HEAP, SECURE_HEAP_MIN));
                if (ok == 0) {
                    ssl.clearErrors();
                    LOG.log(System.Logger.Level.INFO, "OpenSSL's secure heap could not be set up (a limit on locked"
                            + " memory?); private keys are kept in OpenSSL's ordinary memory, off the Java heap");
                }
            }
        }
    }

    /**
     * The key in {@code der}, checked: PKCS#8 and nothing after it, a kind and size this class takes, and halves that
     * belong together. {@code expected} is the kind a JWK named; {@code algorithm}, its {@code alg}.
     */
    private static SigningKey load(OpenSsl ssl, MemorySegment der, @Nullable Type expected,
                                   @Nullable SignatureAlgorithm algorithm) {
        ssl.clearErrors();
        MemorySegment pkey = decode(ssl, der);
        boolean owned = false;
        try {
            Type type = classify(ssl, pkey);
            if (expected != null && type != expected) {
                throw new IllegalArgumentException("The key is not the JWK's kty");
            }
            pairwise(ssl, pkey);
            Set<SignatureAlgorithm> algorithms = algorithm == null ? type.algorithms() : EnumSet.of(algorithm);
            owned = true;
            return new SigningKey(type, algorithms, pkey);
        } finally {
            if (!owned) {
                call(() -> {
                    ssl.pkeyFree.invokeExact(pkey);
                    return null;
                });
            }
        }
    }

    private static MemorySegment decode(OpenSsl ssl, MemorySegment der) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment cursor = arena.allocate(ADDRESS);
            cursor.set(ADDRESS, 0, der);
            long length = der.byteSize();
            MemorySegment info = call(() -> (MemorySegment) ssl.d2iPkcs8PrivKeyInfo.invokeExact(MemorySegment.NULL,
                    cursor, length));
            if (info.equals(MemorySegment.NULL)) {
                ssl.clearErrors();
                throw new IllegalArgumentException("The key is not PKCS#8 (PrivateKeyInfo)");
            }
            try {
                if (cursor.get(ADDRESS, 0).address() - der.address() != length) {
                    throw new IllegalArgumentException("The PKCS#8 key has bytes after it");
                }
                MemorySegment pkey = call(() -> (MemorySegment) ssl.pkcs82Pkey.invokeExact(info));
                if (pkey.equals(MemorySegment.NULL)) {
                    ssl.clearErrors();
                    throw new IllegalArgumentException("OpenSSL does not read the key in the PKCS#8");
                }
                return pkey;
            } finally {
                // PKCS8_PRIV_KEY_INFO_free clears the key's bytes before it frees them
                call(() -> {
                    ssl.pkcs8PrivKeyInfoFree.invokeExact(info);
                    return null;
                });
            }
        }
    }

    private static Type classify(OpenSsl ssl, MemorySegment pkey) {
        int id = call(() -> (int) ssl.pkeyGetBaseId.invokeExact(pkey));
        switch (id) {
            case EVP_PKEY_RSA -> {
                int bits = call(() -> (int) ssl.pkeyGetBits.invokeExact(pkey));
                if (bits < MIN_RSA_BITS || bits > MAX_RSA_BITS) {
                    throw new IllegalArgumentException("An RSA key of " + MIN_RSA_BITS + " to " + MAX_RSA_BITS
                            + " bits is read, not " + bits);
                }
                return Type.RSA;
            }
            case EVP_PKEY_EC -> {
                String group = group(ssl, pkey);
                if (!group.equals("prime256v1") && !group.equals("P-256")) {
                    throw new IllegalArgumentException("An EC key is read on P-256 only, not on " + group);
                }
                return Type.EC_P256;
            }
            case EVP_PKEY_ED25519 -> {
                return Type.ED25519;
            }
            default -> throw new IllegalArgumentException("An RSA, EC P-256 or Ed25519 key is read; this one is"
                    + " OpenSSL's kind " + id);
        }
    }

    private static String group(OpenSsl ssl, MemorySegment pkey) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name = arena.allocateFrom("group");
            MemorySegment buffer = arena.allocate(80);
            MemorySegment length = arena.allocate(JAVA_LONG);
            int ok = call(() -> (int) ssl.pkeyGetUtf8StringParam.invokeExact(pkey, name, buffer, buffer.byteSize(),
                    length));
            if (ok != 1) {
                ssl.clearErrors();
                return "no named curve";
            }
            return buffer.getString(0);
        }
    }

    private static void pairwise(OpenSsl ssl, MemorySegment pkey) {
        MemorySegment ctx = call(() -> (MemorySegment) ssl.pkeyCtxNewFromPkey.invokeExact(MemorySegment.NULL, pkey,
                MemorySegment.NULL));
        if (ctx.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("No context to check the key: " + ssl.errors());
        }
        try {
            if (call(() -> (int) ssl.pkeyPairwiseCheck.invokeExact(ctx)) != 1) {
                ssl.clearErrors();
                throw new IllegalArgumentException("The key's private and public halves do not belong together");
            }
        } finally {
            call(() -> {
                ssl.pkeyCtxFree.invokeExact(ctx);
                return null;
            });
        }
    }

    /** An Ed25519 JWK's {@code x} is the public key OpenSSL derives from its {@code d}. */
    private static void checkEd25519(OpenSsl ssl, SigningKey key, MemorySegment x) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment derived = arena.allocate(FIELD);
            MemorySegment length = arena.allocate(JAVA_LONG);
            length.set(JAVA_LONG, 0, derived.byteSize());
            check(ssl, call(() -> (int) ssl.pkeyGetRawPublicKey.invokeExact(key.pkey, derived, length)),
                    "read the public key");
            if (length.get(JAVA_LONG, 0) != x.byteSize() || derived.mismatch(x) != -1) {
                throw new IllegalArgumentException("The JWK's x is not the public key of its d");
            }
        }
    }

    private static PublicKey exportPublicKey(Type type, MemorySegment pkey) {
        OpenSsl ssl = OpenSsl.get();
        int size = call(() -> (int) ssl.i2dPubkey.invokeExact(pkey, MemorySegment.NULL));
        if (size <= 0) {
            throw new SafeBuffersException("OpenSSL could not write the public key: " + ssl.errors());
        }
        byte[] encoded;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buffer = arena.allocate(size);
            MemorySegment cursor = arena.allocate(ADDRESS);
            cursor.set(ADDRESS, 0, buffer);
            int written = call(() -> (int) ssl.i2dPubkey.invokeExact(pkey, cursor));
            if (written != size) {
                throw new SafeBuffersException("OpenSSL could not write the public key: " + ssl.errors());
            }
            encoded = buffer.toArray(JAVA_BYTE);
        }
        String algorithm = switch (type) {
            case RSA -> "RSA";
            case EC_P256 -> "EC";
            case ED25519 -> "Ed25519";
        };
        try {
            return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (GeneralSecurityException e) {
            throw new SafeBuffersException("The JDK does not read the public key OpenSSL wrote", e);
        }
    }

    // ------------------------------------------------------------------------------------------------ Using

    /**
     * The kind of key.
     *
     * @return the kind
     */
    public Type type() {
        return type;
    }

    /**
     * The algorithms this key signs with: its kind's, or the one a JWK's {@code alg} named.
     *
     * @return the algorithms
     */
    public Set<SignatureAlgorithm> algorithms() {
        return algorithms;
    }

    /**
     * The public key, as the JDK's: to verify, to compare with a certificate's, or to write a public JWK from (such as
     * DPoP's {@code jwk} header).
     *
     * @return the public key
     */
    public PublicKey publicKey() {
        return publicKey;
    }

    /**
     * Signs {@code message}. ECDSA's signature is JOSE's {@code r || s}; RSA-PSS's and ECDSA's are randomised, Ed25519's
     * is not. A message on the heap is signed through a critical native call, which holds off the garbage collector
     * for as long as it takes: fine for a JWS signing input, less so for megabytes.
     *
     * @param algorithm one of {@link #algorithms()}
     * @param message   the bytes to sign, native or heap
     * @return the signature
     * @throws IllegalArgumentException if this key does not sign with {@code algorithm}
     * @throws IllegalStateException    if the key is closed
     * @throws SafeBuffersException     if OpenSSL fails
     */
    public byte[] sign(SignatureAlgorithm algorithm, MemorySegment message) {
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(message, "message");
        if (!algorithms.contains(algorithm)) {
            throw new IllegalArgumentException("This " + type + " key signs with " + algorithms + ", not " + algorithm);
        }
        lock.readLock().lock();
        try {
            if (free.explicit.get()) {
                throw new IllegalStateException("The signing key is closed");
            }
            byte[] signature = signNative(algorithm, message);
            return algorithm == SignatureAlgorithm.ES256 ? jose(signature) : signature;
        } finally {
            lock.readLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    private byte[] signNative(SignatureAlgorithm algorithm, MemorySegment message) {
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment md = call(() -> (MemorySegment) ssl.mdCtxNew.invokeExact());
        if (md.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("No digest context: " + ssl.errors());
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pctx = arena.allocate(ADDRESS);
            String digestName = algorithm.digest();
            MemorySegment digest = digestName == null ? MemorySegment.NULL : arena.allocateFrom(digestName);
            check(ssl, call(() -> (int) ssl.digestSignInit.invokeExact(md, pctx, digest, MemorySegment.NULL,
                    MemorySegment.NULL, pkey, MemorySegment.NULL)), "start signing");
            if (algorithm == SignatureAlgorithm.PS256) {
                MemorySegment ctx = pctx.get(ADDRESS, 0);
                check(ssl, call(() -> (int) ssl.pkeyCtxSetRsaPadding.invokeExact(ctx, RSA_PKCS1_PSS_PADDING)),
                        "choose PSS");
                check(ssl, call(() -> (int) ssl.pkeyCtxSetRsaPssSaltlen.invokeExact(ctx, RSA_PSS_SALTLEN_DIGEST)),
                        "choose PSS's salt length");
            }
            int max = call(() -> (int) ssl.pkeyGetSize.invokeExact(pkey));
            MemorySegment signature = arena.allocate(max);
            MemorySegment length = arena.allocate(JAVA_LONG);
            length.set(JAVA_LONG, 0, max);
            long size = message.byteSize();
            if (message.isNative()) {
                check(ssl, call(() -> (int) ssl.digestSign.invokeExact(md, signature, length, message, size)), "sign");
            } else {
                check(ssl, call(() -> (int) ssl.digestSignCritical.invokeExact(md, signature, length, message, size)),
                        "sign");
            }
            return signature.asSlice(0, length.get(JAVA_LONG, 0)).toArray(JAVA_BYTE);
        } finally {
            call(() -> {
                ssl.mdCtxFree.invokeExact(md);
                return null;
            });
        }
    }

    /** ECDSA-Sig-Value (DER: a SEQUENCE of r and s) as JOSE's fixed-length {@code r || s}. Not secret. */
    static byte[] jose(byte[] der) {
        byte[] out = new byte[2 * FIELD];
        int at = 2;
        if (der.length < 8 || der[0] != Der.SEQUENCE || (der[1] & 0xFF) != der.length - 2) {
            throw new SafeBuffersException("OpenSSL's ECDSA signature is not the DER expected");
        }
        for (int half = 0; half < 2; half++) {
            if (der[at] != Der.INTEGER) {
                throw new SafeBuffersException("OpenSSL's ECDSA signature is not the DER expected");
            }
            int length = der[at + 1];
            int start = at + 2;
            int skip = 0;
            while (length - skip > FIELD && der[start + skip] == 0) {
                skip++;
            }
            if (length - skip > FIELD || start + length > der.length) {
                throw new SafeBuffersException("OpenSSL's ECDSA signature is not the DER expected");
            }
            System.arraycopy(der, start + skip, out, (half + 1) * FIELD - (length - skip), length - skip);
            at = start + length;
        }
        if (at != der.length) {
            throw new SafeBuffersException("OpenSSL's ECDSA signature is not the DER expected");
        }
        return out;
    }

    private static void check(OpenSsl ssl, int ok, String step) {
        if (ok != 1) {
            throw new SafeBuffersException("Could not " + step + ": " + ssl.errors());
        }
    }

    /**
     * Whether the key is closed.
     *
     * @return {@code true} once {@link #close()} has been called
     */
    public boolean isClosed() {
        return free.explicit.get();
    }

    /** Frees the key, which OpenSSL clears first, after any signatures in progress in other threads. Idempotent. */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            free.explicit.set(true);
            cleanable.clean();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** {@code SigningKey[EC_P256]}, or with {@code , closed}; never anything of the key. */
    @Override
    public String toString() {
        return "SigningKey[" + type + (isClosed() ? ", closed" : "") + "]";
    }
}
