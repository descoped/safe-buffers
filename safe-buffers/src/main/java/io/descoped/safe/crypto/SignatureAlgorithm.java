package io.descoped.safe.crypto;

import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Optional;

/**
 * The signatures a {@link SigningKey} makes, by their JOSE names (RFC 7518, RFC 8037). Modern ones, and RS256 where
 * a peer requires it: RSA-PSS, RSASSA-PKCS1-v1_5, ECDSA on P-256 and Ed25519. More may be added, such as ML-DSA once
 * it is settled for JOSE.
 */
public enum SignatureAlgorithm {

    /** RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt (RFC 7518 section 3.5), for an RSA key. */
    PS256(Digest.SHA256, List.of("PS256")),
    /**
     * RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 section 3.3), for an RSA key: the older RSA signature, for peers that
     * take no other, such as Maskinporten. Prefer {@link #PS256} where a peer takes both. It is also TLS 1.2's
     * {@code rsa_pkcs1_sha256}.
     */
    RS256(Digest.SHA256, List.of("RS256")),
    /**
     * ECDSA on P-256 with SHA-256, for an EC P-256 key; the signature is JOSE's {@code r || s}, 64 bytes (RFC 7518
     * section 3.4), not DER.
     */
    ES256(Digest.SHA256, List.of("ES256")),
    /**
     * Ed25519 (RFC 8032), for an Ed25519 key; the signature is 64 bytes. JOSE names it {@code EdDSA} (RFC 8037), and
     * {@code Ed25519} (RFC 9864), which a JWK's {@code alg} may hold as well.
     */
    EDDSA(null, List.of("EdDSA", "Ed25519"));

    /** OpenSSL's digest names; an enum's constants cannot refer to its own static fields. */
    private static final class Digest {
        static final String SHA256 = "SHA256";

        private Digest() {
        }
    }

    private final @Nullable String digest;
    private final List<String> joseNames;

    SignatureAlgorithm(@Nullable String digest, List<String> joseNames) {
        this.digest = digest;
        this.joseNames = joseNames;
    }

    /**
     * The name for a JWS header's {@code alg}.
     *
     * @return {@code PS256}, {@code RS256}, {@code ES256} or {@code EdDSA}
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
