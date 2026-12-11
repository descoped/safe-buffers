package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;
import io.descoped.safe.internal.TlsSettings;
import org.jspecify.annotations.Nullable;

import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * What the platform's OpenSSL can do for this library: the cryptography of this package and TLS
 * ({@code io.descoped.safe.tls}). Each capability is proved by a self-test, never inferred from OpenSSL's version: the
 * operations it covers run once through the library's own code, on known answers from their standards where the
 * standards publish them, and must give those answers. A platform whose OpenSSL is new enough but configured without
 * an algorithm, such as one whose providers lack it, has the capability unavailable.
 *
 * <p>The self-tests run once per process, when the first operation that needs OpenSSL, or one of the methods here, is
 * called. Their result is logged once: what is available, and why anything else is not. A capability that OpenSSL's
 * version should have but whose self-test fails is a warning.
 *
 * <p>An application decides what it needs, and asks for it at startup, so that a platform without it fails at once,
 * with one message, rather than at the first operation:
 * <pre>{@code
 * Capability.require(Capability.AES_256_GCM, Capability.HYBRID_TLS);   // OpenSSL 3.5 or later
 * }</pre>
 *
 * <p>Every operation also refuses, before it starts, when a capability it needs is not available: a
 * {@link SafeBuffersException} with the same reason. The library's own floor is OpenSSL 3.0, and it loads OpenSSL 3
 * only, not OpenSSL 4; what needs more is available where the platform has it, and is never refused where it does.
 *
 * <p>The result holds for the process: a provider that other code in the process loads or unloads after the
 * self-tests have run does not change what they found.
 */
public enum Capability {

    /** OpenSSL's random generator: {@link RandomBytes}, and the nonces and keys the library makes. OpenSSL 3.0. */
    RANDOM("OpenSSL's random generator", 0x30000000L, SelfTests::random),
    /** SHA-256 and HMAC-SHA256: {@link Sha256}. OpenSSL 3.0. */
    SHA_256("SHA-256", 0x30000000L, SelfTests::sha256),
    /** {@link Aes256Gcm} and {@link XAes256Gcm}. OpenSSL 3.0. */
    AES_256_GCM("AES-256-GCM", 0x30000000L, SelfTests::aes256Gcm),
    /** {@link Pbkdf2}. OpenSSL 3.0. */
    PBKDF2("PBKDF2", 0x30000000L, SelfTests::pbkdf2),
    /** {@link Argon2id}. OpenSSL 3.2 or later. */
    ARGON2ID("Argon2id", 0x30200000L, SelfTests::argon2id),
    /** {@link SigningKey}s of {@link SigningKey.Type#RSA}: PS256 and RS256. OpenSSL 3.0. */
    RSA("RSA signing", 0x30000000L, SelfTests::rsa),
    /** {@link SigningKey}s of {@link SigningKey.Type#EC_P256}: ES256. OpenSSL 3.0. */
    EC_P256("ECDSA on P-256", 0x30000000L, SelfTests::ecP256),
    /** {@link SigningKey}s of {@link SigningKey.Type#EC_P384}: ES384. OpenSSL 3.0. */
    EC_P384("ECDSA on P-384", 0x30000000L, SelfTests::ecP384),
    /** {@link SigningKey}s of {@link SigningKey.Type#ED25519}: EdDSA. OpenSSL 3.0. */
    ED25519("Ed25519", 0x30000000L, SelfTests::ed25519),
    /**
     * {@link SigningKey}s of {@link SigningKey.Type#ML_DSA_44}, {@link SigningKey.Type#ML_DSA_65} and
     * {@link SigningKey.Type#ML_DSA_87}: ML-DSA (FIPS 204), post-quantum signatures. OpenSSL 3.5 or later.
     */
    ML_DSA("ML-DSA signing", 0x30500000L, SelfTests::mlDsa),
    /**
     * TLS through OpenSSL ({@code io.descoped.safe.tls.TlsContext}): TLS 1.2 and 1.3 with the library's cipher
     * suites and elliptic-curve key exchange. OpenSSL 3.0.
     */
    TLS("TLS", 0x30000000L, TlsSettings::selfTest),
    /**
     * TLS 1.3's hybrid post-quantum key exchange X25519MLKEM768 (X25519 with ML-KEM-768, FIPS 203), which every
     * {@code TlsContext} then offers, except one that requires ML-KEM-1024. OpenSSL 3.5 or later.
     */
    HYBRID_TLS("TLS's hybrid post-quantum key exchange X25519MLKEM768", 0x30500000L, TlsSettings::hybridSelfTest),
    /**
     * TLS 1.3's hybrid post-quantum key exchange SecP384r1MLKEM1024 (ECDH on P-384 with ML-KEM-1024, FIPS 203), which a
     * {@code TlsContext} that requires ML-KEM-1024 takes alone, and every other offers too. OpenSSL 3.5 or later.
     */
    HYBRID_TLS_ML_KEM_1024("TLS's hybrid post-quantum key exchange SecP384r1MLKEM1024", 0x30500000L,
            TlsSettings::hybrid1024SelfTest);

    private static final System.Logger LOG = System.getLogger(Capability.class.getName());
    /** Bound while the self-tests run: the operations they run do not wait for the result they are making. */
    private static final ScopedValue<Boolean> SELF_TESTING = ScopedValue.newInstance();

    private final String label;
    private final long minimum;
    private final Runnable selfTest;

    Capability(String label, long minimum, Runnable selfTest) {
        this.label = label;
        this.minimum = minimum;
        this.selfTest = selfTest;
    }

    /** Why a capability is not available: a sentence that names it, and what failed. */
    private record Unavailable(String reason, @Nullable Throwable cause, boolean unexpected) {
    }

    /**
     * The self-tests' results, made on first use. Nothing a self-test or loading OpenSSL throws escapes, short of the
     * JVM's own errors: this class must initialise, or every later operation would fail with a
     * {@link NoClassDefFoundError} instead of the reason.
     */
    private static final class Results {
        static final Map<Capability, Unavailable> UNAVAILABLE = run();

        private Results() {
        }

        private static Map<Capability, Unavailable> run() {
            Map<Capability, Unavailable> unavailable = new EnumMap<>(Capability.class);
            OpenSsl ssl;
            try {
                ssl = OpenSsl.get();
            } catch (RuntimeException | LinkageError e) {
                String reason = e instanceof SafeBuffersException ? e.getMessage()
                        : "OpenSSL 3 could not be loaded: " + e;
                for (Capability capability : values()) {
                    unavailable.put(capability, new Unavailable(reason, e, true));
                }
                LOG.log(System.Logger.Level.WARNING, "No cryptography and no TLS: " + reason);
                return Collections.unmodifiableMap(unavailable);
            }
            ScopedValue.where(SELF_TESTING, Boolean.TRUE).run(() -> {
                for (Capability capability : values()) {
                    try {
                        capability.selfTest.run();
                    } catch (RuntimeException | LinkageError e) {
                        unavailable.put(capability, capability.unavailable(ssl, e));
                    } finally {
                        ssl.clearErrors();
                    }
                }
            });
            log(ssl, unavailable);
            return Collections.unmodifiableMap(unavailable);
        }

        private static void log(OpenSsl ssl, Map<Capability, Unavailable> unavailable) {
            StringBuilder info = new StringBuilder("OpenSSL ").append(ssl.versionText()).append(": available ")
                    .append(EnumSet.complementOf(unavailable.isEmpty() ? EnumSet.noneOf(Capability.class)
                            : EnumSet.copyOf(unavailable.keySet())));
            String expected = describe(unavailable, false);
            if (!expected.isEmpty()) {
                info.append("; not available: ").append(expected);
            }
            LOG.log(System.Logger.Level.INFO, info.toString());
            String unexpected = describe(unavailable, true);
            if (!unexpected.isEmpty()) {
                LOG.log(System.Logger.Level.WARNING, "Not available although OpenSSL " + ssl.versionText()
                        + " should have it: " + unexpected);
            }
        }

        private static String describe(Map<Capability, Unavailable> unavailable, boolean unexpected) {
            return unavailable.entrySet().stream()
                    .filter(entry -> entry.getValue().unexpected() == unexpected)
                    .map(entry -> entry.getKey() + " (" + entry.getValue().reason() + ")")
                    .collect(Collectors.joining(", "));
        }
    }

    /**
     * Whether this capability is available on this platform. Runs the self-tests if they have not run yet.
     *
     * @return {@code true} if its self-test passed
     */
    public boolean isAvailable() {
        return !Results.UNAVAILABLE.containsKey(this);
    }

    /**
     * The capabilities available on this platform. Runs the self-tests if they have not run yet.
     *
     * @return those whose self-test passed, unmodifiable
     */
    public static Set<Capability> available() {
        EnumSet<Capability> available = EnumSet.allOf(Capability.class);
        available.removeAll(Results.UNAVAILABLE.keySet());
        return Collections.unmodifiableSet(available);
    }

    /**
     * Fails unless every one of {@code capabilities} is available: for an application to call at startup with what it
     * needs, so that a platform without it is refused at once. Runs the self-tests if they have not run yet.
     *
     * @param capabilities what the application needs
     * @throws SafeBuffersException if one or more is not available; the message names each with the reason
     * @throws NullPointerException if a capability is {@code null}
     */
    public static void require(Capability... capabilities) {
        List<Capability> required = Arrays.stream(Objects.requireNonNull(capabilities, "capabilities"))
                .map(capability -> Objects.requireNonNull(capability, "capability"))
                .toList();
        if (SELF_TESTING.isBound()) {
            return;
        }
        List<Unavailable> missing = required.stream()
                .map(Results.UNAVAILABLE::get)
                .filter(Objects::nonNull)
                .toList();
        if (!missing.isEmpty()) {
            throw new SafeBuffersException(missing.stream().map(Unavailable::reason).distinct()
                    .collect(Collectors.joining("; ")), missing.getFirst().cause());
        }
    }

    /** Fails before an operation that needs this capability starts, unless it is available. */
    void check() {
        require(this);
    }

    /** Why the self-test failed: an OpenSSL older than the capability needs, or one that should have it. */
    private Unavailable unavailable(OpenSsl ssl, Throwable e) {
        if (Long.compareUnsigned(ssl.version, minimum) < 0) {
            return new Unavailable(label + " needs OpenSSL " + (minimum >>> 28 & 0xF) + "." + (minimum >>> 20 & 0xFF)
                    + " or later; this is OpenSSL " + ssl.versionText(), e, false);
        }
        return new Unavailable(label + " is not available in OpenSSL " + ssl.versionText() + ": " + e.getMessage(),
                e, true);
    }
}
