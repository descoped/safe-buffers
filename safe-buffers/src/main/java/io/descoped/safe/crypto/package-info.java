/**
 * Cryptography on guarded memory, through the system's OpenSSL 3 ({@code libcrypto}): keys and messages are read
 * where they are, and results written straight into the caller's segment, so no key or message is copied to the Java
 * heap. {@link io.descoped.safe.crypto.Sha256} gives SHA-256 and HMAC-SHA256.
 *
 * <p>Nothing in this package is {@code null} unless marked {@code @Nullable}; Kotlin sees non-null types.
 */
@NullMarked
package io.descoped.safe.crypto;

import org.jspecify.annotations.NullMarked;
