package io.descoped.safe.crypto;

import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Optional;

/**
 * The signatures a {@link SigningKey} makes, by their JOSE names (RFC 7518, RFC 8037). Only modern ones: RSA-PSS,
 * ECDSA on P-256 and Ed25519. More may be added, such as ML-DSA once it is settled for JOSE.
 */
public enum SignatureAlgorithm {

    /** RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt (RFC 7518 section 3.5), for an RSA key. */
    PS256("SHA256", List.of("PS256")),
    /**
     * ECDSA on P-256 with SHA-256, for an EC P-256 key; the signature is JOSE's {@code r || s}, 64 bytes (RFC 7518
     * section 3.4), not DER.
     */
    ES256("SHA256", List.of("ES256")),
    /**
     * Ed25519 (RFC 8032), for an Ed25519 key; the signature is 64 bytes. JOSE names it {@code EdDSA} (RFC 8037), and
     * {@code Ed25519} (RFC 9864), which a JWK's {@code alg} may hold as well.
     */
    EDDSA(null, List.of("EdDSA", "Ed25519"));

    private final @Nullable String digest;
    private final List<String> joseNames;

    SignatureAlgorithm(@Nullable String digest, List<String> joseNames) {
        this.digest = digest;
        this.joseNames = joseNames;
    }

    /**
     * The name for a JWS header's {@code alg}.
     *
     * @return {@code PS256}, {@code ES256} or {@code EdDSA}
     */
    public String joseName() {
        return joseNames.getFirst();
    }

    /** Every name a JWK's {@code alg} may give it. */
    List<String> joseNames() {
        return joseNames;
    }

    /** OpenSSL's name for the digest, or {@code null} where the algorithm hashes on its own (Ed25519). */
    @Nullable String digest() {
        return digest;
    }

    /**
     * The algorithm with a JOSE name.
     *
     * @param name a JWS {@code alg}, such as {@code ES256}
     * @return the algorithm, or empty if it is not one of these
     */
    public static Optional<SignatureAlgorithm> fromJose(String name) {
        for (SignatureAlgorithm algorithm : values()) {
            if (algorithm.joseNames.contains(name)) {
                return Optional.of(algorithm);
            }
        }
        return Optional.empty();
    }
}
