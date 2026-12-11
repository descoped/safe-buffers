package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.internal.OpenSsl;
import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;
import java.util.Objects;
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
 * <p>The keys are modern ones only, RSA of 2048 to 16384 bits, EC on P-256 or P-384, and Ed25519, signing with PS256,
 * ES256, ES384 and EdDSA; RS256 is the one older signature, for peers that require it. Those are classical; ML-DSA
 * (FIPS 204) is post-quantum, in its three parameter sets, where the platform has {@link Capability#ML_DSA} (OpenSSL
 * 3.5 or later). The key is held as an OpenSSL {@code EVP_PKEY}, in OpenSSL's native memory: off the Java heap, and
 * cleared by OpenSSL when the key is freed, but not in guarded memory, so not locked against swapping nor kept out of
 * a core dump. (This class does not set up OpenSSL's secure heap: it is one per process, and OpenSSL then takes from
 * it what other calls need too, such as Argon2id's working memory, which would fail.)
 *
 * <p>A key is checked when it is read: its kind and size, and that its private and public halves belong together.
 * For RSA, that check also tests p and q for primality: a tenth of a second for a 4096-bit key, but some seconds for
 * 8192 bits and over ten for 16384. Read a key once, and sign with it many times.
 * Thread-safe: any number of threads may sign at once, and {@link #close()} waits for signatures in progress. Close a
 * key as soon as it is no longer needed; one that becomes unreachable without being closed is freed when the garbage
 * collector finds it, and that is logged.
 */
public final class SigningKey implements AutoCloseable {

    /** The kinds of key. */
    public enum Type {
        /**
         * RSA, 2048 to 16384 bits: {@link SignatureAlgorithm#PS256}, then {@link SignatureAlgorithm#RS256} for peers
         * that take no PSS.
         */
        RSA(List.of(SignatureAlgorithm.PS256, SignatureAlgorithm.RS256)),
        /** ECDSA on P-256: {@link SignatureAlgorithm#ES256}. */
        EC_P256(List.of(SignatureAlgorithm.ES256)),
        /** ECDSA on P-384: {@link SignatureAlgorithm#ES384}. */
        EC_P384(List.of(SignatureAlgorithm.ES384)),
        /** Ed25519: {@link SignatureAlgorithm#EDDSA}. */
        ED25519(List.of(SignatureAlgorithm.EDDSA)),
        /** ML-DSA-44 (FIPS 204): {@link SignatureAlgorithm#ML_DSA_44}. Post-quantum; {@link Capability#ML_DSA}. */
        ML_DSA_44(List.of(SignatureAlgorithm.ML_DSA_44)),
        /** ML-DSA-65 (FIPS 204): {@link SignatureAlgorithm#ML_DSA_65}. Post-quantum; {@link Capability#ML_DSA}. */
        ML_DSA_65(List.of(SignatureAlgorithm.ML_DSA_65)),
        /** ML-DSA-87 (FIPS 204): {@link SignatureAlgorithm#ML_DSA_87}. Post-quantum; {@link Capability#ML_DSA}. */
        ML_DSA_87(List.of(SignatureAlgorithm.ML_DSA_87));

        private final List<SignatureAlgorithm> algorithms;

        Type(List<SignatureAlgorithm> algorithms) {
            this.algorithms = algorithms;
        }

        /** OpenSSL's name for a key of this kind, for generating one and recognising it. */
        String openSslName() {
            return switch (this) {
                case RSA -> "RSA";
                case EC_P256, EC_P384 -> "EC";
                case ED25519 -> "ED25519";
                case ML_DSA_44 -> "ML-DSA-44";
                case ML_DSA_65 -> "ML-DSA-65";
                case ML_DSA_87 -> "ML-DSA-87";
            };
        }

        boolean isMlDsa() {
            return this == ML_DSA_44 || this == ML_DSA_65 || this == ML_DSA_87;
        }

        /** An EC key's curve by its NIST name, which OpenSSL takes; {@code null} for the other kinds. */
        @Nullable String curve() {
            return switch (this) {
                case EC_P256 -> "P-256";
                case EC_P384 -> "P-384";
                default -> null;
            };
        }

        /**
         * The algorithms a key of this kind signs with, in order of preference: the first is the strongest, and a
         * caller that picks the first one a peer also takes gets the best they share.
         *
         * @return the algorithms, best first
         */
        public List<SignatureAlgorithm> algorithms() {
            return algorithms;
        }
    }

    private static final System.Logger LOG = System.getLogger(SigningKey.class.getName());
    private static final Cleaner CLEANER = Cleaner.create();
    private static final int MIN_RSA_BITS = 2048;
    private static final int MAX_RSA_BITS = 16384;
    private static final int EVP_PKEY_RSA = 6;
    private static final int EVP_PKEY_RSA_PSS = 912;
    private static final int EVP_PKEY_EC = 408;
    private static final int EVP_PKEY_ED25519 = 1087;
    private static final int RSA_PKCS1_PADDING = 1;
    private static final int RSA_PKCS1_PSS_PADDING = 6;
    private static final int RSA_PSS_SALTLEN_DIGEST = -1;
    /** The size of a coordinate, and of ECDSA's r and s, on P-256 and on P-384, in bytes. */
    private static final int P256_FIELD = 32;
    private static final int P384_FIELD = 48;
    /**
     * An OID of NIST's signature arc (2.16.840.1.101.3.4.3), before its last byte: 17 to 19 are ML-DSA's (RFC 9881).
     */
    private static final byte[] ML_DSA_OID = {0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03};

    private final Type type;
    private final List<SignatureAlgorithm> algorithms;
    private final PublicKey publicKey;
    private final MemorySegment pkey;
    private final Free free;
    private final Cleaner.Cleanable cleanable;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    private SigningKey(Type type, List<SignatureAlgorithm> algorithms, MemorySegment pkey) {
        this.type = type;
        this.algorithms = List.copyOf(algorithms);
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
     * such as {@code openssl pkcs12}'s bag attributes, and blocks of other kinds, such as certificates, are skipped; a
     * PEM with more than one private key is refused).
     * Encrypted PKCS#8, RSA-PSS keys and the legacy {@code RSA PRIVATE KEY} and {@code EC PRIVATE KEY} forms are
     * refused, the legacy ones with the {@code openssl} command that converts them once. An ML-DSA key may be in any
     * of RFC 9881's three forms: the seed, the expanded key, or both, which must agree.
     *
     * @param pkcs8 the key; it stays the caller's, to close
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException if it is not such a key, or not RSA of 2048 to 16384 bits, EC on P-256 or
     *                                  P-384, Ed25519 or ML-DSA, or its halves do not belong together (for ML-DSA,
     *                                  also a seed and an expanded key that do not agree); the message never holds
     *                                  key bytes
     * @throws IllegalStateException    if {@code pkcs8} is closed
     * @throws SafeBuffersException     if the {@link Capability} of the key's kind is not available, or OpenSSL fails
     */
    public static SigningKey fromPkcs8(Secret pkcs8) {
        Objects.requireNonNull(pkcs8, "pkcs8");
        OpenSsl ssl = OpenSsl.get();
        return pkcs8.withSegment(text -> {
            if (text.byteSize() > 0 && text.get(JAVA_BYTE, 0) == Der.SEQUENCE) {
                try {
                    return load(ssl, text, null, null, null);
                } catch (NotPkcs8 e) {
                    // '0' is DER's SEQUENCE too: text before a PEM block may start with it
                    if (!Pem.contains(text)) {
                        throw e;
                    }
                }
            }
            try (Scratch scratch = new Scratch()) {
                return load(ssl, Pem.decode(text, scratch), null, null, null);
            }
        });
    }

    /** DER that is not PrivateKeyInfo at all, as opposed to a key that is refused: PEM may be tried instead. */
    private static final class NotPkcs8 extends IllegalArgumentException {
        @Serial
        private static final long serialVersionUID = 1L;

        NotPkcs8() {
            super("The key is not PKCS#8 (PrivateKeyInfo)");
        }
    }

    /**
     * Reads a private JWK (RFC 7517): RSA with its CRT values ({@code n e d p q dp dq qi}), EC on P-256 or P-384
     * ({@code x y d}, each the full size of the curve's coordinates), OKP on Ed25519 ({@code x d}), or AKP for ML-DSA
     * (RFC 9964: {@code alg}, required, names the parameter set, {@code priv} is the 32-byte seed and {@code pub} must
     * be the seed's public key), in unpadded Base64url. A {@code use} other than {@code sig},
     * {@code key_ops} without {@code sign}, or an {@code alg} the key does not sign with here is refused; an
     * {@code alg} restricts the key to that algorithm. A member of another kind, such as a {@code crv} on an RSA key,
     * is refused; other members, such as {@code kid}, are ignored.
     *
     * @param jwk the JSON object, UTF-8; it stays the caller's, to close
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException if it is not such a JWK, or its halves do not belong together; the message never
     *                                  holds key bytes
     * @throws IllegalStateException    if {@code jwk} is closed
     * @throws SafeBuffersException     if the {@link Capability} of the key's kind is not available, or OpenSSL fails
     */
    public static SigningKey fromJwk(Secret jwk) {
        Objects.requireNonNull(jwk, "jwk");
        OpenSsl ssl = OpenSsl.get();
        return jwk.withSegment(text -> {
            try (Scratch scratch = new Scratch()) {
                Jwk.Read read = Jwk.read(text, scratch);
                return load(ssl, read.pkcs8(), read.type(), read.algorithm(), read.publicKey());
            }
        });
    }

    /**
     * Generates a new key in OpenSSL's memory, from OpenSSL's random generator, such as a DPoP key for a run.
     *
     * @param type any kind but {@link Type#RSA}
     * @return the key, to close when it is no longer needed
     * @throws IllegalArgumentException for {@link Type#RSA}, which is read, not generated here
     * @throws SafeBuffersException     if the {@link Capability} of the key's kind is not available, or OpenSSL fails
     */
    public static SigningKey generate(Type type) {
        Objects.requireNonNull(type, "type");
        if (type == Type.RSA) {
            throw new IllegalArgumentException("RSA keys are read, not generated: generate an EC_P256, EC_P384, ED25519"
                    + " or ML-DSA key");
        }
        capability(type).check();
        OpenSsl ssl = OpenSsl.get();
        try (Arena arena = Arena.ofConfined();
             Native ctx = Native.of(ssl, call(() -> (MemorySegment) ssl.pkeyCtxNewFromName.invokeExact(
                     MemorySegment.NULL, arena.allocateFrom(type.openSslName()), MemorySegment.NULL)),
                     ssl.pkeyCtxFree, "key generation context")) {
            check(ssl, call(() -> (int) ssl.pkeyKeygenInit.invokeExact(ctx.pointer())), "start the key generation");
            String curve = type.curve();
            if (curve != null) {
                MemorySegment group = arena.allocateFrom(curve);
                check(ssl, call(() -> (int) ssl.pkeyCtxSetGroupName.invokeExact(ctx.pointer(), group)),
                        "choose " + curve);
            }
            MemorySegment slot = arena.allocate(ADDRESS);
            check(ssl, call(() -> (int) ssl.pkeyGenerate.invokeExact(ctx.pointer(), slot)), "generate the key");
            return new SigningKey(type, type.algorithms(), slot.get(ADDRESS, 0));
        }
    }

    /**
     * The key in {@code der}, checked: PKCS#8 and nothing after it, a kind and size this class takes and the platform
     * has ({@link Capability}), and halves that belong together. {@code expected} is the kind a JWK named,
     * {@code algorithm} its {@code alg}, and {@code publicKey} the raw public key it gives besides the private one (an
     * Ed25519 JWK's {@code x}, an ML-DSA JWK's {@code pub}), which must be the private key's.
     */
    static SigningKey load(OpenSsl ssl, MemorySegment der, @Nullable Type expected,
                           @Nullable SignatureAlgorithm algorithm, @Nullable MemorySegment publicKey) {
        ssl.clearErrors();
        if (expected != null) {
            // A JWK names its kind: a platform without it is refused with the capability's reason, before OpenSSL is
            // asked to read a key it may not know at all
            capability(expected).check();
        }
        MemorySegment pkey = decode(ssl, der);
        Type type;
        try {
            type = classify(ssl, pkey);
            if (expected != null && type != expected) {
                throw new IllegalArgumentException("The key is not the JWK's kty");
            }
            capability(type).check();
            pairwise(ssl, pkey);
            if (publicKey != null) {
                checkPublicKey(ssl, pkey, publicKey, type);
            }
        } catch (RuntimeException e) {
            new Native(pkey, ssl.pkeyFree).close();
            throw e;
        }
        return new SigningKey(type, algorithm == null ? type.algorithms() : List.of(algorithm), pkey);
    }

    /** What a key of {@code type} needs of the platform. */
    private static Capability capability(Type type) {
        return switch (type) {
            case RSA -> Capability.RSA;
            case EC_P256 -> Capability.EC_P256;
            case EC_P384 -> Capability.EC_P384;
            case ED25519 -> Capability.ED25519;
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> Capability.ML_DSA;
        };
    }

    private static MemorySegment decode(OpenSsl ssl, MemorySegment der) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment cursor = arena.allocate(ADDRESS);
            cursor.set(ADDRESS, 0, der);
            long length = der.byteSize();
            MemorySegment pointer = call(() -> (MemorySegment) ssl.d2iPkcs8PrivKeyInfo.invokeExact(MemorySegment.NULL,
                    cursor, length));
            if (pointer.equals(MemorySegment.NULL)) {
                ssl.clearErrors();
                throw new NotPkcs8();
            }
            // PKCS8_PRIV_KEY_INFO_free clears the key's bytes before it frees them
            try (Native info = new Native(pointer, ssl.pkcs8PrivKeyInfoFree)) {
                if (cursor.get(ADDRESS, 0).address() - der.address() != length) {
                    throw new IllegalArgumentException("The PKCS#8 key has bytes after it");
                }
                MemorySegment pkey = call(() -> (MemorySegment) ssl.pkcs82Pkey.invokeExact(info.pointer()));
                if (pkey.equals(MemorySegment.NULL)) {
                    ssl.clearErrors();
                    Type mlDsa = mlDsaOid(der);
                    if (mlDsa != null) {
                        // An OpenSSL without ML-DSA does not know the key: say why, as for any key it lacks
                        capability(mlDsa).check();
                    }
                    throw new IllegalArgumentException("OpenSSL does not read the key in the PKCS#8");
                }
                return pkey;
            }
        }
    }

    /**
     * The ML-DSA kind whose OID (RFC 9881) is the algorithm of this PrivateKeyInfo, which OpenSSL has already parsed,
     * or {@code null}. Only the header is read, before the key: the SEQUENCE's, the version's and the
     * AlgorithmIdentifier's, none of them secret.
     */
    private static @Nullable Type mlDsaOid(MemorySegment der) {
        if (der.byteSize() < 2) {
            return null;
        }
        int length = der.get(JAVA_BYTE, 1) & 0xFF;
        long at = (length < 0x80 ? 2L : 2L + (length & 0x7F)) + 3 + 2;
        if (der.byteSize() < at + ML_DSA_OID.length + 1
                || der.asSlice(at, ML_DSA_OID.length).mismatch(MemorySegment.ofArray(ML_DSA_OID)) != -1) {
            return null;
        }
        return switch (der.get(JAVA_BYTE, at + ML_DSA_OID.length)) {
            case 0x11 -> Type.ML_DSA_44;
            case 0x12 -> Type.ML_DSA_65;
            case 0x13 -> Type.ML_DSA_87;
            default -> null;
        };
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
                return switch (group) {
                    case "prime256v1", "P-256" -> Type.EC_P256;
                    case "secp384r1", "P-384" -> Type.EC_P384;
                    default -> throw new IllegalArgumentException("An EC key is read on P-256 or P-384 only, not on "
                            + group);
                };
            }
            case EVP_PKEY_ED25519 -> {
                return Type.ED25519;
            }
            case EVP_PKEY_RSA_PSS -> throw new IllegalArgumentException("An RSA-PSS key (id-RSASSA-PSS) is not read:"
                    + " give the key as an ordinary RSA key (rsaEncryption), which signs PS256 all the same");
            default -> {
                // A provider's key, such as ML-DSA, is known by its name rather than a legacy id
                for (Type type : List.of(Type.ML_DSA_44, Type.ML_DSA_65, Type.ML_DSA_87)) {
                    if (isA(ssl, pkey, type.openSslName())) {
                        return type;
                    }
                }
                throw new IllegalArgumentException("An RSA, EC P-256, EC P-384, Ed25519 or ML-DSA key is read; this"
                        + " one is OpenSSL's kind " + id);
            }
        }
    }

    private static boolean isA(OpenSsl ssl, MemorySegment pkey, String name) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = arena.allocateFrom(name);
            return call(() -> (int) ssl.pkeyIsA.invokeExact(pkey, text)) == 1;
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
        try (Native ctx = Native.of(ssl, call(() -> (MemorySegment) ssl.pkeyCtxNewFromPkey.invokeExact(
                MemorySegment.NULL, pkey, MemorySegment.NULL)), ssl.pkeyCtxFree, "context to check the key")) {
            if (call(() -> (int) ssl.pkeyPairwiseCheck.invokeExact(ctx.pointer())) != 1) {
                ssl.clearErrors();
                throw new IllegalArgumentException("The key's private and public halves do not belong together");
            }
        }
    }

    /**
     * A JWK's public key, an Ed25519 key's {@code x} or an ML-DSA key's {@code pub}, is the one OpenSSL derives from
     * its private key. Neither is secret, so the comparison need not take constant time.
     */
    private static void checkPublicKey(OpenSsl ssl, MemorySegment pkey, MemorySegment given, Type type) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment length = arena.allocate(JAVA_LONG);
            check(ssl, call(() -> (int) ssl.pkeyGetRawPublicKey.invokeExact(pkey, MemorySegment.NULL, length)),
                    "measure the public key");
            MemorySegment derived = arena.allocate(length.get(JAVA_LONG, 0));
            check(ssl, call(() -> (int) ssl.pkeyGetRawPublicKey.invokeExact(pkey, derived, length)),
                    "read the public key");
            if (length.get(JAVA_LONG, 0) != given.byteSize() || derived.mismatch(given) != -1) {
                throw new IllegalArgumentException(type.isMlDsa() ? "The JWK's pub is not the public key of its priv"
                        : "The JWK's x is not the public key of its d");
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
            case EC_P256, EC_P384 -> "EC";
            case ED25519 -> "Ed25519";
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> "ML-DSA";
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
     * The algorithms this key signs with, in order of preference: its kind's ({@link Type#algorithms()}), or the one a
     * JWK's {@code alg} named.
     *
     * @return the algorithms, best first
     */
    public List<SignatureAlgorithm> algorithms() {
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
     * Signs {@code message}. ECDSA's signature is JOSE's {@code r || s}; RSA-PSS's, ECDSA's and ML-DSA's are randomised
     * (ML-DSA's hedged, FIPS 204's default), Ed25519's is not. ML-DSA signs the message itself (pure ML-DSA) with the
     * empty context, as JOSE (RFC 9964) and X.509 (RFC 9881) use it. A message on the heap is signed through a
     * critical native call, which holds off the garbage collector for as long as it takes: fine for a JWS signing
     * input, less so for megabytes.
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
            return switch (algorithm) {
                case ES256 -> jose(signature, P256_FIELD);
                case ES384 -> jose(signature, P384_FIELD);
                default -> signature;
            };
        } finally {
            lock.readLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    private byte[] signNative(SignatureAlgorithm algorithm, MemorySegment message) {
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        try (Native md = Native.of(ssl, call(() -> (MemorySegment) ssl.mdCtxNew.invokeExact()), ssl.mdCtxFree,
                "digest context");
             Arena arena = Arena.ofConfined()) {
            MemorySegment pctx = arena.allocate(ADDRESS);
            String digestName = algorithm.digest();
            MemorySegment digest = digestName == null ? MemorySegment.NULL : arena.allocateFrom(digestName);
            check(ssl, call(() -> (int) ssl.digestSignInit.invokeExact(md.pointer(), pctx, digest, MemorySegment.NULL,
                    MemorySegment.NULL, pkey, MemorySegment.NULL)), "start signing");
            MemorySegment ctx = pctx.get(ADDRESS, 0);
            if (algorithm == SignatureAlgorithm.PS256) {
                check(ssl, call(() -> (int) ssl.pkeyCtxSetRsaPadding.invokeExact(ctx, RSA_PKCS1_PSS_PADDING)),
                        "choose PSS");
                check(ssl, call(() -> (int) ssl.pkeyCtxSetRsaPssSaltlen.invokeExact(ctx, RSA_PSS_SALTLEN_DIGEST)),
                        "choose PSS's salt length");
            } else if (algorithm == SignatureAlgorithm.RS256) {
                // OpenSSL's default for RSA, set all the same: the padding is never left to a default
                check(ssl, call(() -> (int) ssl.pkeyCtxSetRsaPadding.invokeExact(ctx, RSA_PKCS1_PADDING)),
                        "choose PKCS#1 v1.5");
            }
            int max = call(() -> (int) ssl.pkeyGetSize.invokeExact(pkey));
            MemorySegment signature = arena.allocate(max);
            MemorySegment length = arena.allocate(JAVA_LONG);
            length.set(JAVA_LONG, 0, max);
            long size = message.byteSize();
            MethodHandle sign = message.isNative() ? ssl.digestSign : ssl.digestSignCritical;
            check(ssl, call(() -> (int) sign.invokeExact(md.pointer(), signature, length, message, size)), "sign");
            return signature.asSlice(0, length.get(JAVA_LONG, 0)).toArray(JAVA_BYTE);
        }
    }

    /**
     * ECDSA-Sig-Value (DER: a SEQUENCE of r and s) as JOSE's fixed-length {@code r || s}, each {@code field} bytes. Not
     * secret. On P-256 and P-384 the SEQUENCE is shorter than 128 bytes, so its length is one byte.
     */
    static byte[] jose(byte[] der, int field) {
        byte[] out = new byte[2 * field];
        if (der.length < 8 || der[0] != Der.SEQUENCE || (der[1] & 0xFF) != der.length - 2) {
            throw notDer();
        }
        int at = 2;
        for (int half = 0; half < 2; half++) {
            if (at + 2 > der.length || der[at] != Der.INTEGER) {
                throw notDer();
            }
            int length = der[at + 1];
            int start = at + 2;
            if (length < 1 || start + length > der.length) {
                throw notDer();
            }
            int skip = 0;
            while (length - skip > field && der[start + skip] == 0) {
                skip++;
            }
            if (length - skip > field) {
                throw notDer();
            }
            System.arraycopy(der, start + skip, out, (half + 1) * field - (length - skip), length - skip);
            at = start + length;
        }
        if (at != der.length) {
            throw notDer();
        }
        return out;
    }

    private static SafeBuffersException notDer() {
        return new SafeBuffersException("OpenSSL's ECDSA signature is not the DER expected");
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
