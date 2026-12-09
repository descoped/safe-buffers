/**
 * A TLS client on memory buffers, through the system's OpenSSL 3 ({@code libssl}) rather than the JDK's
 * {@code SSLEngine}, which copies plaintext through heap arrays. {@link io.descoped.safe.tls.TlsContext} holds the
 * settings and the trusted roots; {@link io.descoped.safe.tls.TlsSession} is one connection, for which the caller
 * moves ciphertext to and from the network and plaintext in and out of guarded memory.
 *
 * <p>For mutual TLS that must go through the JDK's own TLS, {@link io.descoped.safe.tls.ClientKeyManager} gives the
 * JDK a client key that stays in OpenSSL, and {@link io.descoped.safe.tls.SigningKeyProvider}, which the application
 * installs, signs the handshake with it. Only the key stays off the heap there; the session's secrets are the JDK's.
 *
 * <p>Nothing in this package is {@code null} unless marked {@code @Nullable}; Kotlin sees non-null types.
 */
@NullMarked
package io.descoped.safe.tls;

import org.jspecify.annotations.NullMarked;
