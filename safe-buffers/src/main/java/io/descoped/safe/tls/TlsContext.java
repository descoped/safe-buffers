package io.descoped.safe.tls;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.crypto.Capability;
import io.descoped.safe.internal.OpenSsl;
import io.descoped.safe.internal.TlsSettings;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import static io.descoped.safe.internal.OpenSsl.call;

/**
 * The TLS settings of one client, for {@link TlsSession}s through the system's OpenSSL 3, so that what is sent and
 * received is never on the Java heap: the JDK's {@code SSLEngine} copies plaintext through heap arrays.
 *
 * <ul>
 *     <li>TLS 1.3, and TLS 1.2 unless the context is created for {@link Version#TLS_1_3} only, with AES-GCM or
 *     ChaCha20-Poly1305 only, 256-bit keys first and AES-128-GCM last; no renegotiation, no compression. The key
 *     exchange is ECDHE (X25519 first, then P-256, X448, P-384 and P-521; P-521 before P-384 where no hybrid is
 *     available, OpenSSL 3.0's default order) and, before it, where the platform's OpenSSL has them (OpenSSL 3.5
 *     or later), the hybrid post-quantum X25519MLKEM768 ({@link Capability#HYBRID_TLS}), then
 *     SecP384r1MLKEM1024 ({@link Capability#HYBRID_TLS_ML_KEM_1024}); no finite-field DHE. A context created with
 *     {@link KeyExchange#REQUIRE_HYBRID} offers the hybrids alone, and one created with
 *     {@link KeyExchange#REQUIRE_ML_KEM_1024} SecP384r1MLKEM1024 alone.
 *     The library sets these, so they are the same on every platform, whatever the system's OpenSSL configuration
 *     says.
 *     OpenSSL clears decrypted data from its buffers once it is handed over ({@code SSL_OP_CLEANSE_PLAINTEXT}).</li>
 *     <li>OpenSSL's security level is at least 2 on every platform (at least 112 bits: RSA and DH keys of 2048 bits
 *     or more, EC keys of 224 bits or more, no SHA-1 signatures); a system configured higher keeps its own.</li>
 *     <li>The server's certificate must chain to a trusted root: the system's (OpenSSL's default locations) or, if a
 *     CA file is given, only the certificates in that PEM file. Its name must match the host, or its IP address the
 *     IP literal; SNI is sent for host names.</li>
 * </ul>
 *
 * <p>Thread-safe. Sessions opened from a context stay usable after it is closed. A context that becomes unreachable
 * without being closed is freed when the garbage collector finds it, and that is logged.
 */
// "exports": @Nullable in a signature, and JSpecify is not transitive on purpose; users never need it.
@SuppressWarnings("exports")
public final class TlsContext implements AutoCloseable {

    /** The oldest TLS version a context allows. */
    public enum Version {
        /** TLS 1.2 and 1.3: the most servers. TLS 1.2 has no post-quantum key exchange. */
        TLS_1_2,
        /**
         * TLS 1.3 only: a server that speaks only TLS 1.2, which has no post-quantum key exchange, is refused. Each
         * hybrid key exchange is offered only where its capability is available: X25519MLKEM768 where
         * {@link Capability#HYBRID_TLS} is, SecP384r1MLKEM1024 where {@link Capability#HYBRID_TLS_ML_KEM_1024} is.
         */
        TLS_1_3
    }

    /** Whether a context only takes a hybrid post-quantum key exchange, and which. */
    public enum KeyExchange {
        /**
         * The hybrids first, X25519MLKEM768 where {@link Capability#HYBRID_TLS} is available and SecP384r1MLKEM1024
         * where {@link Capability#HYBRID_TLS_ML_KEM_1024} is, and the elliptic curves for servers without either, or
         * everywhere else: the most servers.
         */
        PREFER_HYBRID,
        /**
         * A hybrid only, so that no connection's keys rest on classical cryptography alone: X25519MLKEM768, and
         * SecP384r1MLKEM1024 where {@link Capability#HYBRID_TLS_ML_KEM_1024} is available. A server that takes neither
         * is refused, and so is a platform without {@link Capability#HYBRID_TLS}, when the context is created. TLS 1.3
         * only, since TLS 1.2 has no hybrid.
         */
        REQUIRE_HYBRID,
        /**
         * The hybrid SecP384r1MLKEM1024 only: ECDH on P-384 with ML-KEM-1024, the parameter set CNSA 2.0 requires. A
         * server that does not take it is refused, and so is a platform without
         * {@link Capability#HYBRID_TLS_ML_KEM_1024}, when the context is created. TLS 1.3 only.
         */
        REQUIRE_ML_KEM_1024
    }

    /** OpenSSL's level 2: 112 bits of security. */
    private static final int MIN_SECURITY_LEVEL = 2;
    private static final System.Logger LOG = System.getLogger(TlsContext.class.getName());
    private static final Cleaner CLEANER = Cleaner.create();

    private final OpenSsl ssl;
    private final MemorySegment ctx;
    /** The groups a session's handshake must have negotiated one of; empty if any. */
    private final List<String> required;
    private final Free free;
    private final Cleaner.Cleanable cleanable;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    private TlsContext(OpenSsl ssl, MemorySegment ctx, List<String> required) {
        this.ssl = ssl;
        this.ctx = ctx;
        this.required = List.copyOf(required);
        this.free = new Free(ssl, ctx, new AtomicBoolean());
        this.cleanable = CLEANER.register(this, free);
    }

    /** Frees the context; for one that was never closed, logs it. Holds no reference to the context. */
    private record Free(OpenSsl ssl, MemorySegment ctx, AtomicBoolean explicit) implements Runnable {
        @Override
        public void run() {
            if (!explicit.get()) {
                LOG.log(System.Logger.Level.WARNING, "A TLS context was not closed; it is freed now that it is"
                        + " unreachable");
            }
            call(() -> {
                ssl.ctxFree.invokeExact(ctx);
                return null;
            });
        }
    }

    /**
     * Creates a context for TLS 1.2 and 1.3, with the key exchange {@link KeyExchange#PREFER_HYBRID}.
     *
     * @param caFile a PEM file of the only certificates to trust, or {@code null} for the system's
     * @return the context, to close when no more sessions are opened from it
     * @throws SafeBuffersException if {@link Capability#TLS} is not available, or the CA file cannot be applied
     */
    public static TlsContext create(@Nullable Path caFile) {
        return create(caFile, Version.TLS_1_2);
    }

    /**
     * Creates a context that allows TLS from {@code minimum} to 1.3, with the key exchange
     * {@link KeyExchange#PREFER_HYBRID}.
     *
     * @param caFile  a PEM file of the only certificates to trust, or {@code null} for the system's
     * @param minimum the oldest TLS version to allow
     * @return the context, to close when no more sessions are opened from it
     * @throws SafeBuffersException if {@link Capability#TLS} is not available, or the CA file cannot be applied
     * @throws NullPointerException if {@code minimum} is {@code null}
     */
    public static TlsContext create(@Nullable Path caFile, Version minimum) {
        return create(caFile, minimum, KeyExchange.PREFER_HYBRID);
    }

    /**
     * Creates a context that allows TLS from {@code minimum} to 1.3, with the key exchange {@code keyExchange}. A
     * context that must never fall back to a classical key exchange:
     * <pre>{@code
     * TlsContext.create(caFile, TlsContext.Version.TLS_1_3, TlsContext.KeyExchange.REQUIRE_HYBRID)
     * }</pre>
     *
     * @param caFile      a PEM file of the only certificates to trust, or {@code null} for the system's
     * @param minimum     the oldest TLS version to allow
     * @param keyExchange whether only a hybrid post-quantum key exchange is taken, and which
     * @return the context, to close when no more sessions are opened from it
     * @throws SafeBuffersException     if {@link Capability#TLS} is not available, or {@link Capability#HYBRID_TLS}
     *                                  for {@link KeyExchange#REQUIRE_HYBRID}, or
     *                                  {@link Capability#HYBRID_TLS_ML_KEM_1024} for
     *                                  {@link KeyExchange#REQUIRE_ML_KEM_1024}, or the CA file cannot be applied
     * @throws IllegalArgumentException for {@link KeyExchange#REQUIRE_HYBRID} or
     *                                  {@link KeyExchange#REQUIRE_ML_KEM_1024} with {@link Version#TLS_1_2}, which
     *                                  has no hybrid
     * @throws NullPointerException     if {@code minimum} or {@code keyExchange} is {@code null}
     */
    public static TlsContext create(@Nullable Path caFile, Version minimum, KeyExchange keyExchange) {
        Objects.requireNonNull(minimum, "minimum");
        Objects.requireNonNull(keyExchange, "keyExchange");
        if (keyExchange != KeyExchange.PREFER_HYBRID && minimum != Version.TLS_1_3) {
            throw new IllegalArgumentException("The hybrid key exchange is TLS 1.3's: a context that requires it allows"
                    + " TLS 1.3 only (Version.TLS_1_3)");
        }
        // The hybrids the self-tests proved, X25519MLKEM768 first: decided once, never by what OpenSSL accepts here
        List<String> hybrids = new ArrayList<>(2);
        if (Capability.HYBRID_TLS.isAvailable()) {
            hybrids.add(TlsSettings.HYBRID);
        }
        if (Capability.HYBRID_TLS_ML_KEM_1024.isAvailable()) {
            hybrids.add(TlsSettings.HYBRID_1024);
        }
        TlsSettings.Groups groups;
        switch (keyExchange) {
            case REQUIRE_HYBRID -> {
                // On purpose even where SecP384r1MLKEM1024 alone is available: this mode promises X25519MLKEM768, the
                // hybrid servers take most, and a platform with only the other one asks for REQUIRE_ML_KEM_1024
                Capability.require(Capability.TLS, Capability.HYBRID_TLS);
                groups = TlsSettings.Groups.HYBRID_ONLY;
            }
            case REQUIRE_ML_KEM_1024 -> {
                Capability.require(Capability.TLS, Capability.HYBRID_TLS_ML_KEM_1024);
                groups = TlsSettings.Groups.ML_KEM_1024_ONLY;
            }
            default -> {
                Capability.require(Capability.TLS);
                groups = hybrids.isEmpty() ? TlsSettings.Groups.CURVES : TlsSettings.Groups.HYBRID_FIRST;
            }
        }
        List<String> required = switch (groups) {
            case HYBRID_ONLY -> hybrids;
            case ML_KEM_1024_ONLY -> List.of(TlsSettings.HYBRID_1024);
            default -> List.of();
        };
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment method = call(() -> (MemorySegment) ssl.tlsClientMethod.invokeExact());
        MemorySegment ctx = call(() -> (MemorySegment) ssl.ctxNew.invokeExact(method));
        if (ctx.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("Cannot create a TLS context: " + ssl.errors());
        }
        TlsContext context = new TlsContext(ssl, ctx, required);
        try (Arena arena = Arena.ofConfined()) {
            long oldest = minimum == Version.TLS_1_3 ? OpenSsl.TLS1_3_VERSION : OpenSsl.TLS1_2_VERSION;
            context.check(ctrl(ssl, ctx, OpenSsl.SSL_CTRL_SET_MIN_PROTO_VERSION, oldest) == 1,
                    "the minimum TLS version");
            context.check(ctrl(ssl, ctx, OpenSsl.SSL_CTRL_SET_MAX_PROTO_VERSION, OpenSsl.TLS1_3_VERSION) == 1,
                    "the maximum TLS version");
            // The same floor on every platform, whatever OpenSSL's build or configuration; never lowered.
            int level = call(() -> (int) ssl.ctxGetSecurityLevel.invokeExact(ctx));
            if (level < MIN_SECURITY_LEVEL) {
                call(() -> {
                    ssl.ctxSetSecurityLevel.invokeExact(ctx, MIN_SECURITY_LEVEL);
                    return null;
                });
            }
            long options = OpenSsl.SSL_OP_CLEANSE_PLAINTEXT | OpenSsl.SSL_OP_NO_COMPRESSION
                    | OpenSsl.SSL_OP_NO_RENEGOTIATION;
            call(() -> (long) ssl.ctxSetOptions.invokeExact(ctx, options));
            TlsSettings.apply(ssl, ctx, groups, hybrids);
            call(() -> {
                ssl.ctxSetVerify.invokeExact(ctx, OpenSsl.SSL_VERIFY_PEER, MemorySegment.NULL);
                return null;
            });
            if (caFile == null) {
                context.check(call(() -> (int) ssl.ctxSetDefaultVerifyPaths.invokeExact(ctx)) == 1,
                        "the system's trusted certificates");
            } else {
                MemorySegment file = arena.allocateFrom(caFile.toAbsolutePath().toString());
                context.check(call(() -> (int) ssl.ctxLoadVerifyLocations.invokeExact(ctx, file, MemorySegment.NULL))
                        == 1, "the CA file " + caFile);
            }
            return context;
        } catch (RuntimeException e) {
            context.close();
            throw e;
        }
    }

    private static long ctrl(OpenSsl ssl, MemorySegment ctx, int command, long argument) {
        return call(() -> (long) ssl.ctxCtrl.invokeExact(ctx, command, argument, MemorySegment.NULL));
    }

    private void check(boolean ok, String what) {
        if (!ok) {
            throw new SafeBuffersException("Cannot set " + what + " for TLS: " + ssl.errors());
        }
    }

    /**
     * Starts a client session with {@code host}, a host name or an IP literal (without brackets), whose certificate
     * must match it. The session is used only by the thread that calls this.
     *
     * @param host the server's name or IP address
     * @return the session, to close when the connection closes
     * @throws IllegalStateException  if this context is closed
     * @throws SafeBuffersException if OpenSSL cannot create the session
     */
    public TlsSession open(String host) {
        Objects.requireNonNull(host, "host");
        lock.readLock().lock();
        try {
            if (free.explicit.get()) {
                throw new IllegalStateException("TLS context is closed");
            }
            return newSession(host);
        } finally {
            lock.readLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    /** A session the caller owns and closes. */
    private TlsSession newSession(String host) {
        return new TlsSession(ssl, ctx, host, required);
    }

    /** Frees the context; sessions already open keep their own reference to it. Idempotent. */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            if (free.explicit.compareAndSet(false, true)) {
                cleanable.clean();
            }
        } finally {
            lock.writeLock().unlock();
        }
    }
}
