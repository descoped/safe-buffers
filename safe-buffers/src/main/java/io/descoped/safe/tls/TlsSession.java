package io.descoped.safe.tls;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;
import io.descoped.safe.internal.TlsSettings;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static io.descoped.safe.internal.OpenSsl.call;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * One TLS client connection on memory buffers: the caller moves ciphertext between the network and the session
 * ({@link #feed}, {@link #drain}), and plaintext in and out of it ({@link #write}, {@link #read}). Plaintext goes
 * straight between the caller's buffer and OpenSSL, never through the Java heap: pass buffers of guarded memory.
 *
 * <p>Every buffer must be direct, and a buffer the session writes into ({@link #read}, {@link #drain}) writable.
 * Not thread-safe, and confined: a session is used only by the thread that opened it, and every method, {@link #close}
 * included, throws {@link WrongThreadException} in any other. A session that becomes unreachable without being closed
 * is freed when the garbage collector finds it, with what OpenSSL holds of the connection, and that is logged.
 */
@SuppressWarnings("restricted")
public final class TlsSession implements AutoCloseable {

    /** What {@link #handshake()} needs next. */
    public enum Handshake {
        /** Done: the server is verified and data can be sent. */
        DONE,
        /** More data from the server is needed: {@link #drain} what is to be sent, then {@link #feed} the reply. */
        WANT_READ
    }

    private static final System.Logger LOG = System.getLogger(TlsSession.class.getName());
    private static final Cleaner CLEANER = Cleaner.create();

    private final OpenSsl ssl;
    private final Thread owner = Thread.currentThread();
    /** Freed by the garbage collector with the session, so the cleaner never needs to close it. */
    private final Arena arena = Arena.ofAuto();
    private final MemorySegment session;
    private final MemorySegment rbio;
    private final MemorySegment wbio;
    private final MemorySegment size;
    /**
     * {@link TlsContext.KeyExchange#REQUIRE_HYBRID} and {@link TlsContext.KeyExchange#REQUIRE_ML_KEM_1024}: the hybrids
     * the handshake must have negotiated one of; empty if any group will do.
     */
    private final List<String> required;
    private final Free free;
    private final Cleaner.Cleanable cleanable;

    TlsSession(OpenSsl ssl, MemorySegment ctx, String host, List<String> required) {
        this.ssl = ssl;
        this.required = required;
        this.size = arena.allocate(JAVA_LONG);
        ssl.clearErrors();
        session = call(() -> (MemorySegment) ssl.sslNew.invokeExact(ctx));
        if (session.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("Cannot create a TLS session: " + ssl.errors());
        }
        free = new Free(ssl, session, new AtomicBoolean());
        cleanable = CLEANER.register(this, free);
        try {
            MemorySegment memoryBio = call(() -> (MemorySegment) ssl.bioSMem.invokeExact());
            rbio = call(() -> (MemorySegment) ssl.bioNew.invokeExact(memoryBio));
            wbio = call(() -> (MemorySegment) ssl.bioNew.invokeExact(memoryBio));
            if (rbio.equals(MemorySegment.NULL) || wbio.equals(MemorySegment.NULL)) {
                freeBio(rbio);
                freeBio(wbio);
                throw new SafeBuffersException("Cannot create TLS buffers: " + ssl.errors());
            }
            // The session owns the buffers from here, and frees them with itself.
            call(() -> {
                ssl.sslSetBio.invokeExact(session, rbio, wbio);
                return null;
            });
            // Free the record buffers while idle, so plaintext does not stay in them longer than needed.
            call(() -> (long) ssl.sslCtrl.invokeExact(session, OpenSsl.SSL_CTRL_MODE,
                    OpenSsl.SSL_MODE_RELEASE_BUFFERS, MemorySegment.NULL));
            MemorySegment name = arena.allocateFrom(host);
            if (isIpLiteral(host)) {
                MemorySegment param = call(() -> (MemorySegment) ssl.sslGet0Param.invokeExact(session));
                check(call(() -> (int) ssl.paramSet1IpAsc.invokeExact(param, name)) == 1, "the IP address " + host);
            } else {
                check(call(() -> (int) ssl.sslSet1Host.invokeExact(session, name)) == 1, "the host name " + host);
                check(call(() -> (long) ssl.sslCtrl.invokeExact(session, OpenSsl.SSL_CTRL_SET_TLSEXT_HOSTNAME,
                        OpenSsl.TLSEXT_NAMETYPE_HOST_NAME, name)) == 1, "the server name " + host);
            }
            call(() -> {
                ssl.sslSetConnectState.invokeExact(session);
                return null;
            });
        } catch (RuntimeException e) {
            close();
            throw e;
        }
    }

    /** Frees the session; for one that was never closed, logs it. Holds no reference to the session object. */
    private record Free(OpenSsl ssl, MemorySegment session, AtomicBoolean explicit) implements Runnable {
        @Override
        public void run() {
            if (!explicit.get()) {
                LOG.log(System.Logger.Level.WARNING, "A TLS session was not closed; it is freed now that it is"
                        + " unreachable");
            }
            call(() -> {
                ssl.sslFree.invokeExact(session);
                return null;
            });
        }
    }

    /** Frees a buffer the session does not own yet. */
    private void freeBio(MemorySegment bio) {
        if (!bio.equals(MemorySegment.NULL)) {
            call(() -> (int) ssl.bioFree.invokeExact(bio));
        }
    }

    private void check(boolean ok, String what) {
        if (!ok) {
            throw new SafeBuffersException("Cannot set " + what + " for TLS: " + ssl.errors());
        }
    }

    /** Whether {@code host} is an IP address: IPv6 has a colon, IPv4 is digits and dots only. */
    static boolean isIpLiteral(String host) {
        return host.indexOf(':') >= 0
                || !host.isEmpty() && host.chars().allMatch(c -> c == '.' || c >= '0' && c <= '9');
    }

    /**
     * Advances the handshake as far as the data fed so far allows. When it is done, the server's certificate has
     * been verified against the trusted roots and the host, and in a context that requires a hybrid key exchange
     * ({@link TlsContext.KeyExchange#REQUIRE_HYBRID}, {@link TlsContext.KeyExchange#REQUIRE_ML_KEM_1024}), a hybrid it
     * takes was negotiated.
     *
     * @return {@link Handshake#DONE}, or {@link Handshake#WANT_READ} for more data from the server
     * @throws SSLHandshakeException if the handshake fails, the certificate or a server without a hybrid the context
     *                               requires among the reasons
     */
    public Handshake handshake() throws SSLHandshakeException {
        checkOpen();
        try {
            ssl.clearErrors();
            int result = call(() -> (int) ssl.sslDoHandshake.invokeExact(session));
            if (result == 1) {
                verified();
                return Handshake.DONE;
            }
            int error = error(result);
            if (error == OpenSsl.SSL_ERROR_WANT_READ || error == OpenSsl.SSL_ERROR_WANT_WRITE) {
                return Handshake.WANT_READ;
            }
            long verify = call(() -> (long) ssl.sslGetVerifyResult.invokeExact(session));
            if (verify != OpenSsl.X509_V_OK) {
                throw new SSLHandshakeException("The server's certificate is not accepted: " + verifyError(verify));
            }
            throw new SSLHandshakeException("The TLS handshake failed: " + ssl.errors() + requiredHint());
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** Checks, once more, what OpenSSL checked during the handshake: a certificate, verified. */
    private void verified() throws SSLHandshakeException {
        MemorySegment certificate = call(() -> (MemorySegment) ssl.sslGet0PeerCertificate.invokeExact(session));
        if (certificate.equals(MemorySegment.NULL)) {
            throw new SSLHandshakeException("The server sent no certificate");
        }
        long verify = call(() -> (long) ssl.sslGetVerifyResult.invokeExact(session));
        if (verify != OpenSsl.X509_V_OK) {
            throw new SSLHandshakeException("The server's certificate is not accepted: " + verifyError(verify));
        }
        if (!required.isEmpty()) {
            String group = TlsSettings.negotiatedGroup(ssl, session);
            if (!required.contains(group)) {
                throw new SSLHandshakeException("The key exchange is " + group + ", not the hybrid " + hybrids()
                        + " this context requires");
            }
        }
    }

    /** The required hybrids, for a message: {@code X25519MLKEM768}, or {@code X25519MLKEM768 or SecP384r1MLKEM1024}. */
    private String hybrids() {
        return String.join(" or ", required);
    }

    /** For a failed handshake in a context that requires a hybrid, that requirement as a possible cause; else empty. */
    private String requiredHint() {
        if (required.isEmpty()) {
            return "";
        }
        String refused = required.size() == 1 ? "a server that does not take it is refused"
                : "a server that takes neither is refused";
        return "; one possible cause: this context takes only the hybrid key exchange " + hybrids() + ", and "
                + refused;
    }

    private String verifyError(long code) {
        MemorySegment text = call(() -> (MemorySegment) ssl.verifyErrorString.invokeExact(code));
        return text.equals(MemorySegment.NULL) ? "error " + code : text.reinterpret(1024).getString(0);
    }

    private int error(int result) {
        return call(() -> (int) ssl.sslGetError.invokeExact(session, result));
    }

    /**
     * Gives the session what arrived from the server, all of {@code src}'s remaining bytes.
     *
     * @param src ciphertext, in a direct buffer
     * @throws SSLException if OpenSSL cannot buffer it
     */
    public void feed(ByteBuffer src) throws SSLException {
        checkOpen();
        try {
            while (src.hasRemaining()) {
                MemorySegment from = segment(src);
                int length = src.remaining();
                int n = call(() -> (int) ssl.bioWrite.invokeExact(rbio, from, length));
                if (n <= 0) {
                    throw new SSLException("Cannot buffer TLS data: " + ssl.errors());
                }
                src.position(src.position() + n);
            }
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Whether the session has data to send to the server.
     *
     * @return {@code true} if {@link #drain} gives something
     */
    public boolean hasOutput() {
        checkOpen();
        try {
            return call(() -> (long) ssl.bioCtrlPending.invokeExact(wbio)) > 0;
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Moves what is to be sent to the server into {@code dst}, as much as fits.
     *
     * @param dst a direct, writable buffer for ciphertext
     * @return the number of bytes moved
     * @throws IllegalArgumentException if {@code dst} is not direct, or is read-only
     */
    public int drain(ByteBuffer dst) {
        checkOpen();
        MemorySegment to = writable(dst);
        try {
            long pending = call(() -> (long) ssl.bioCtrlPending.invokeExact(wbio));
            if (pending <= 0 || !dst.hasRemaining()) {
                return 0;
            }
            int length = (int) Math.min(dst.remaining(), pending);
            int n = call(() -> (int) ssl.bioRead.invokeExact(wbio, to, length));
            if (n <= 0) {
                return 0;
            }
            dst.position(dst.position() + n);
            return n;
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Encrypts all of {@code src}'s remaining bytes for the server; {@link #drain} gives the ciphertext.
     *
     * @param src plaintext, in a direct buffer (guarded memory)
     * @throws SSLException if OpenSSL refuses
     */
    public void write(ByteBuffer src) throws SSLException {
        checkOpen();
        try {
            while (src.hasRemaining()) {
                MemorySegment from = segment(src);
                long length = src.remaining();
                ssl.clearErrors();
                int result = call(() -> (int) ssl.sslWriteEx.invokeExact(session, from, length, size));
                if (result != 1) {
                    throw new SSLException("TLS write failed: " + ssl.errors());
                }
                src.position(src.position() + (int) size.get(JAVA_LONG, 0));
            }
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Decrypts what has been fed into {@code dst}, as much as fits.
     *
     * @param dst a direct, writable buffer for plaintext, typically over a secret's segment inside
     *            {@code SecretMemory.allocate}
     * @return the number of bytes, 0 if more data from the server is needed, or -1 once the server closed TLS
     * @throws SSLException             if the data is not valid TLS
     * @throws IllegalArgumentException if {@code dst} is not direct, or is read-only
     */
    public int read(ByteBuffer dst) throws SSLException {
        checkOpen();
        MemorySegment to = writable(dst);
        if (!dst.hasRemaining()) {
            return 0;
        }
        try {
            long length = dst.remaining();
            ssl.clearErrors();
            int result = call(() -> (int) ssl.sslReadEx.invokeExact(session, to, length, size));
            if (result == 1) {
                int n = (int) size.get(JAVA_LONG, 0);
                dst.position(dst.position() + n);
                return n;
            }
            int error = error(result);
            if (error == OpenSsl.SSL_ERROR_WANT_READ || error == OpenSsl.SSL_ERROR_WANT_WRITE) {
                return 0;
            }
            if (error == OpenSsl.SSL_ERROR_ZERO_RETURN) {
                return -1;
            }
            throw new SSLException("TLS read failed: " + ssl.errors());
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Whether {@link #read} may give something without more data from the server: decrypted bytes that did not fit
     * the last buffer, or records fed and not yet decrypted.
     *
     * @return {@code true} if there is something to read before waiting for the server
     */
    public boolean hasBuffered() {
        checkOpen();
        try {
            return call(() -> (int) ssl.sslPending.invokeExact(session)) > 0
                    || call(() -> (long) ssl.bioCtrlPending.invokeExact(rbio)) > 0;
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** Queues a close_notify for the server, which {@link #drain} gives; failures are of no consequence. */
    public void shutdown() {
        checkOwner();
        if (free.explicit.get()) {
            return;
        }
        try {
            ssl.clearErrors();
            call(() -> (int) ssl.sslShutdown.invokeExact(session));
            ssl.clearErrors();
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** Frees the session, its buffers and what OpenSSL holds of the connection. Idempotent. */
    @Override
    public void close() {
        checkOwner();
        if (free.explicit.compareAndSet(false, true)) {
            cleanable.clean();
        }
    }

    private void checkOpen() {
        checkOwner();
        if (free.explicit.get()) {
            throw new IllegalStateException("TLS session is closed");
        }
    }

    /** OpenSSL's session is not thread-safe: every call comes from the thread that opened it. */
    private void checkOwner() {
        if (Thread.currentThread() != owner) {
            throw new WrongThreadException("A TLS session is used only by the thread that opened it");
        }
    }

    private static MemorySegment segment(ByteBuffer buffer) {
        if (!buffer.isDirect()) {
            throw new IllegalArgumentException("TLS buffers must be direct");
        }
        return MemorySegment.ofBuffer(buffer);
    }

    /** A buffer OpenSSL writes into: direct, and writable, since a read-only one may be on read-only pages. */
    private static MemorySegment writable(ByteBuffer buffer) {
        if (buffer.isReadOnly()) {
            throw new IllegalArgumentException("A TLS buffer to write into must not be read-only");
        }
        return segment(buffer);
    }
}
