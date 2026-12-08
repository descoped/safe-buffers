/**
 * A TLS client on memory buffers, through the system's OpenSSL 3 ({@code libssl}) rather than the JDK's
 * {@code SSLEngine}, which copies plaintext through heap arrays. {@link io.descoped.safe.tls.TlsContext} holds the
 * settings and the trusted roots; {@link io.descoped.safe.tls.TlsSession} is one connection, for which the caller
 * moves ciphertext to and from the network and plaintext in and out of guarded memory.
 *
 * <p>Nothing in this package is {@code null} unless marked {@code @Nullable}; Kotlin sees non-null types.
 */
@NullMarked
package io.descoped.safe.tls;

import org.jspecify.annotations.NullMarked;
