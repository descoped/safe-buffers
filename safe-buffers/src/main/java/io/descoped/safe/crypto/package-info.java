/**
 * Cryptography on guarded memory, through the system's OpenSSL 3 ({@code libcrypto}): keys and messages are read
 * where they are, and results written straight into the caller's segment, so no key or message is copied to the Java
 * heap.
 *
 * <ul>
 *     <li>{@link io.descoped.safe.crypto.Sha256}: SHA-256 and HMAC-SHA256;</li>
 *     <li>{@link io.descoped.safe.crypto.Aes256Gcm}: AES-256-GCM, with nonces only the library makes;</li>
 *     <li>{@link io.descoped.safe.crypto.XAes256Gcm}: XAES-256-GCM, with 24-byte random nonces;</li>
 *     <li>{@link io.descoped.safe.crypto.SigningKey}: private keys that sign in OpenSSL's memory, read from a
 *     secret or generated, with the {@link io.descoped.safe.crypto.SignatureAlgorithm}s PS256, RS256, ES256, ES384,
 *     EdDSA, and the post-quantum ML-DSA-44, ML-DSA-65 and ML-DSA-87;</li>
 *     <li>{@link io.descoped.safe.crypto.Pbkdf2} and {@link io.descoped.safe.crypto.Argon2id}: keys from
 *     passwords;</li>
 *     <li>{@link io.descoped.safe.crypto.RandomBytes}: random keys straight into guarded memory, and salts;</li>
 *     <li>{@link io.descoped.safe.crypto.Capability}: what the platform's OpenSSL can do, here and for TLS, proved by
 *     self-tests, for an application to require at startup.</li>
 * </ul>
 *
 * <p>Only modern algorithms and parameters are offered. A failed decryption is an
 * {@link io.descoped.safe.crypto.AuthenticationException}, which says nothing about why.
 *
 * <p>Nothing in this package is {@code null} unless marked {@code @Nullable}; Kotlin sees non-null types.
 */
@NullMarked
package io.descoped.safe.crypto;

import org.jspecify.annotations.NullMarked;
