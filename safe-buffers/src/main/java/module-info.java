/**
 * Safe buffers: secrets in guarded native memory, never on the Java heap, and the cryptography and TLS that work on
 * them in place through the system's OpenSSL 3.
 *
 * <ul>
 *     <li>{@link io.descoped.safe.SecretMemory} holds {@link io.descoped.safe.Secret}s in guarded memory;</li>
 *     <li>{@link io.descoped.safe.crypto} hashes, authenticates, encrypts and signs with them, derives keys from
 *     passwords into them, and fills them with random bytes;</li>
 *     <li>{@link io.descoped.safe.tls} moves them over TLS without a heap copy of the plaintext.</li>
 * </ul>
 *
 * <p>Needs native access: start the JVM with {@code --enable-native-access=io.descoped.safe}, or
 * {@code --enable-native-access=ALL-UNNAMED} when the library is on the class path. No other module needs it: the
 * native code is in a package this module exports to no one.
 */
module io.descoped.safe {
    // @NullMarked and @Nullable, for Kotlin: compile time only, and never transitive, so no user needs JSpecify.
    requires static org.jspecify;

    exports io.descoped.safe;
    exports io.descoped.safe.crypto;
    exports io.descoped.safe.tls;
}
