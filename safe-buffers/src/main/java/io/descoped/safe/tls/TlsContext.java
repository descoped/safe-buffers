package io.descoped.safe.tls;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;

import static io.descoped.safe.internal.OpenSsl.call;

/**
 * The TLS settings of one client, for {@link TlsSession}s through the system's OpenSSL 3, so that what is sent and
 * received is never on the Java heap: the JDK's {@code SSLEngine} copies plaintext through heap arrays.
 *
 * <ul>
 *     <li>TLS 1.3, and TLS 1.2 unless the context is created for {@link Version#TLS_1_3} only, with AES-GCM or
 *     ChaCha20-Poly1305 only, 256-bit keys first and AES-128-GCM last; no renegotiation, no compression. The key
 *     exchange is ECDHE (X25519, P-256, X448, P-521, P-384) and, on OpenSSL 3.5 or later, the
 *     hybrid post-quantum X25519MLKEM768, in OpenSSL's own order; no finite-field DHE. The library sets these, so
 *     they are the same on every platform, whatever the system's OpenSSL configuration says.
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
        /** TLS 1.3 only: a server that speaks only TLS 1.2 is refused, and the hybrid key exchange is always offered. */
        TLS_1_3
    }

    // 256-bit keys first, for a margin against a quantum computer; AES-128-GCM last, since every TLS 1.3 server must
    // support it and some take nothing else.
    private static final String TLS13_SUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
            + ":TLS_AES_128_GCM_SHA256";
    private static final String TLS12_CIPHERS = "ECDHE+AESGCM+AES256:ECDHE+CHACHA20:ECDHE+AESGCM+AES128";
    /**
     * The key exchange from OpenSSL 3.5: its own default groups, order and key shares (the hybrid X25519MLKEM768
     * among them, each entry skipped if a provider lacks it), less finite-field DHE. Every TLS 1.3 server can do
     * without it, since RFC 8446 requires secp256r1, and in tests some TLS 1.3 handshakes over it with the JDK's
     * server failed, up to 8 in 1,000, while none over an elliptic curve did.
     */
    private static final String GROUPS_3_5 = "DEFAULT:-ffdhe2048:-ffdhe3072:-ffdhe4096:-ffdhe6144:-ffdhe8192";
    /** Before 3.5, which has no such syntax: its default elliptic curves, in their default order. */
    private static final String GROUPS_3_0 = "X25519:P-256:X448:P-521:P-384";
    private static final long OPENSSL_3_5 = 0x30500000L;
    /** OpenSSL's level 2: 112 bits of security. */
    private static final int MIN_SECURITY_LEVEL = 2;
    private static final System.Logger LOG = System.getLogger(TlsContext.class.getName());
    private static final Cleaner CLEANER = Cleaner.create();

    private final OpenSsl ssl;
    private final MemorySegment ctx;
    private final Free free;
    private final Cleaner.Cleanable cleanable;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    private TlsContext(OpenSsl ssl, MemorySegment ctx) {
        this.ssl = ssl;
        this.ctx = ctx;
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
     * Creates a context for TLS 1.2 and 1.3.
     *
     * @param caFile a PEM file of the only certificates to trust, or {@code null} for the system's
     * @return the context, to close when no more sessions are opened from it
     * @throws SafeBuffersException if OpenSSL 3 is not found, or the settings or the CA file cannot be applied
     */
    public static TlsContext create(@Nullable Path caFile) {
        return create(caFile, Version.TLS_1_2);
    }

    /**
     * Creates a context that allows TLS from {@code minimum} to 1.3.
     *
     * @param caFile  a PEM file of the only certificates to trust, or {@code null} for the system's
     * @param minimum the oldest TLS version to allow
     * @return the context, to close when no more sessions are opened from it
     * @throws SafeBuffersException if OpenSSL 3 is not found, or the settings or the CA file cannot be applied
     * @throws NullPointerException if {@code minimum} is {@code null}
     */
    public static TlsContext create(@Nullable Path caFile, Version minimum) {
        Objects.requireNonNull(minimum, "minimum");
        OpenSsl ssl = OpenSsl.get();
        ssl.clearErrors();
        MemorySegment method = call(() -> (MemorySegment) ssl.tlsClientMethod.invokeExact());
        MemorySegment ctx = call(() -> (MemorySegment) ssl.ctxNew.invokeExact(method));
        if (ctx.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("Cannot create a TLS context: " + ssl.errors());
        }
        TlsContext context = new TlsContext(ssl, ctx);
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
            MemorySegment suites = arena.allocateFrom(TLS13_SUITES);
            context.check(call(() -> (int) ssl.ctxSetCiphersuites.invokeExact(ctx, suites)) == 1,
                    "the TLS 1.3 cipher suites");
            MemorySegment ciphers = arena.allocateFrom(TLS12_CIPHERS);
            context.check(call(() -> (int) ssl.ctxSetCipherList.invokeExact(ctx, ciphers)) == 1,
                    "the TLS 1.2 ciphers");
            context.groups(arena);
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

    /**
     * Sets the key exchange groups. Before OpenSSL 3.5 one curve the loaded providers lack fails the whole list;
     * then the curves they have are kept, in the same order.
     */
    private void groups(Arena arena) {
        if (Long.compareUnsigned(ssl.version, OPENSSL_3_5) >= 0) {
            check(setGroups(arena, GROUPS_3_5), "the key exchange groups");
        } else if (!setGroups(arena, GROUPS_3_0)) {
            String available = Arrays.stream(GROUPS_3_0.split(":"))
                    .filter(group -> setGroups(arena, group))
                    .collect(Collectors.joining(":"));
            check(!available.isEmpty() && setGroups(arena, available), "the key exchange groups");
        }
    }

    private boolean setGroups(Arena arena, String list) {
        MemorySegment groups = arena.allocateFrom(list);
        ssl.clearErrors();
        return call(() -> (long) ssl.ctxCtrl.invokeExact(ctx, OpenSsl.SSL_CTRL_SET_GROUPS_LIST, 0L, groups)) == 1;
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
        return new TlsSession(ssl, ctx, host);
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
