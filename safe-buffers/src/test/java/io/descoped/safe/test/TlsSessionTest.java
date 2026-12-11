package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.crypto.Capability;
import io.descoped.safe.test.TlsPeers.Pair;
import io.descoped.safe.tls.TlsContext;
import io.descoped.safe.tls.TlsSession;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Locale;
import java.util.Random;

import static io.descoped.safe.test.TlsPeers.direct;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link TlsSession} (OpenSSL) as a client against the JDK's {@link SSLEngine} as a server ({@link TlsPeers}).
 */
class TlsSessionTest {

    @TempDir
    static Path keys;

    /** A server for 127.0.0.1 and localhost, trusted. */
    private static SSLContext server;
    /** A server whose certificate is not in the CA file. */
    private static SSLContext untrusted;
    private static Path trusted;

    @BeforeAll
    static void certificates() throws IOException, InterruptedException, GeneralSecurityException {
        trusted = keys.resolve("trusted.pem");
        server = TlsPeers.server(keys, trusted, "server", "SAN=ip:127.0.0.1,dns:localhost", true, EC_P256);
        untrusted = TlsPeers.server(keys, trusted, "untrusted", "SAN=ip:127.0.0.1", false, EC_P256);
    }

    private static final String[] EC_P256 = {"-keyalg", "EC", "-groupname", "secp256r1"};

    @Test
    void aClientHandshakesAndExchangesDataWithAnIpAddress() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            pair.handshake();

            client.write(direct("hello".getBytes(StandardCharsets.US_ASCII)));
            pair.toServer();
            pair.serverApp.flip();
            assertEquals("hello", StandardCharsets.US_ASCII.decode(pair.serverApp).toString());

            pair.toClient(ByteBuffer.wrap("world".getBytes(StandardCharsets.US_ASCII)));
            assertTrue(client.hasBuffered(), "records fed, not yet read");
            assertArrayEquals("world".getBytes(StandardCharsets.US_ASCII), pair.readAll(1024));
            assertFalse(client.hasBuffered());
        }
    }

    @Test
    void aHostNameIsVerified() {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("localhost")) {
            assertDoesNotThrow(new Pair(client, server)::handshake);
        }
    }

    /** More than fits a record or the buffer: the rest stays buffered in the session until it is read. */
    @Test
    void aLargeResponseIsReadInPieces() throws IOException {
        byte[] large = new byte[100_000];
        new Random(42).nextBytes(large);
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            pair.handshake();
            pair.toClient(ByteBuffer.wrap(large));
            assertArrayEquals(large, pair.readAll(1000));
        }
    }

    @Test
    void theServersCloseNotifyEndsTheStream() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            pair.handshake();
            pair.engine.closeOutbound();
            pair.toClient(ByteBuffer.allocate(0));
            ByteBuffer out = ByteBuffer.allocateDirect(100);
            int n;
            do {
                n = client.read(out);
            } while (n == 0 && client.hasBuffered());
            assertEquals(-1, n);
        }
    }

    @Test
    void shutdownSendsCloseNotify() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            pair.handshake();
            client.shutdown();
            assertTrue(client.hasOutput());
            pair.toServer();
            assertTrue(pair.engine.isInboundDone(), "the server saw close_notify");
        }
    }

    /**
     * Post-quantum key exchange: where {@link Capability#HYBRID_TLS} is available (OpenSSL 3.5 and later), the client
     * offers the hybrid group X25519MLKEM768 (X25519 with ML-KEM-768), and a server that accepts only that group
     * proves it. Elsewhere, such a server refuses the handshake. Which of the two a CI job sees is fixed by
     * {@link CapabilityTest}.
     */
    @Test
    void theKeyExchangeIsHybridPostQuantumWhereTheCapabilityIsAvailable() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            SSLParameters parameters = pair.engine.getSSLParameters();
            parameters.setNamedGroups(new String[]{"X25519MLKEM768"});
            pair.engine.setSSLParameters(parameters);
            if (Capability.HYBRID_TLS.isAvailable()) {
                pair.handshake();
            } else {
                SSLException refused = assertThrows(SSLException.class, pair::handshake);
                assertTrue(refused.getMessage().toLowerCase(Locale.ROOT).contains("no common named group"),
                        refused.getMessage());
            }
        }
    }

    /**
     * {@link TlsContext.KeyExchange#REQUIRE_HYBRID}: a server with the hybrid among its groups is reached, whether it
     * takes only the hybrid or prefers it, as the JDK does by default.
     */
    @ParameterizedTest
    @CsvSource({"X25519MLKEM768", "X25519MLKEM768:x25519:secp256r1"})
    void aContextThatRequiresTheHybridReachesAServerWithIt(String groups) throws IOException {
        assumeHybrid();
        try (TlsContext context = requireHybrid(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, groups.split(":"));
            pair.handshake();
            client.write(direct("hello".getBytes(StandardCharsets.US_ASCII)));
            pair.toServer();
            pair.serverApp.flip();
            assertEquals("hello", StandardCharsets.US_ASCII.decode(pair.serverApp).toString());
        }
    }

    /** A server whose groups are all classical is refused, and the message says why. */
    @ParameterizedTest
    @CsvSource({"x25519", "secp256r1:secp384r1:x25519"})
    void aContextThatRequiresTheHybridRefusesAServerWithout(String groups) {
        assumeHybrid();
        try (TlsContext context = requireHybrid(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, groups.split(":"));
            SSLException refused = assertThrows(SSLException.class, pair::handshake);
            assertTrue(refused.getMessage().toLowerCase(Locale.ROOT).contains("no common named group")
                    || refused.getMessage().contains("takes only the hybrid key exchange X25519MLKEM768"),
                    refused.getMessage());
        }
    }

    /** The client's own side of that refusal: what it reports when its handshake fails. */
    @Test
    void theClientSaysWhyAServerWithoutTheHybridIsRefused() throws IOException {
        assumeHybrid();
        try (TlsContext context = requireHybrid(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, "x25519");
            assertEquals(TlsSession.Handshake.WANT_READ, client.handshake());
            // The server refuses the client hello (the JDK throws at its next wrap), then sends its alert to the
            // client.
            pair.toServer();
            ByteBuffer none = ByteBuffer.allocate(0);
            assertThrows(SSLException.class, () -> pair.toClient(none));
            pair.toClient(none);
            SSLHandshakeException refused = assertThrows(SSLHandshakeException.class, client::handshake);
            String expected = Capability.HYBRID_TLS_ML_KEM_1024.isAvailable()
                    ? "X25519MLKEM768 or SecP384r1MLKEM1024, and a server that takes neither is refused"
                    : "X25519MLKEM768, and a server that does not take it is refused";
            assertTrue(refused.getMessage().contains("this context takes only the hybrid key exchange " + expected),
                    refused.getMessage());
        }
    }

    @ParameterizedTest
    @CsvSource({"REQUIRE_HYBRID", "REQUIRE_ML_KEM_1024"})
    void aContextThatRequiresAHybridIsTls13Only(TlsContext.KeyExchange keyExchange) {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> TlsContext.create(trusted,
                TlsContext.Version.TLS_1_2, keyExchange));
        assertTrue(refused.getMessage().contains("TLS 1.3 only"), refused.getMessage());
        assertThrows(NullPointerException.class, () -> TlsContext.create(trusted, TlsContext.Version.TLS_1_3, null));
    }

    /**
     * {@link TlsContext.KeyExchange#REQUIRE_HYBRID} offers SecP384r1MLKEM1024 too, where the platform has it: a server
     * that takes only that hybrid is reached, after it asks for that key share.
     */
    @Test
    void aContextThatRequiresTheHybridReachesAServerWithOnlyMlKem1024() throws IOException {
        assumeHybrid();
        assumeMlKem1024();
        try (TlsContext context = requireHybrid(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, "SecP384r1MLKEM1024");
            pair.handshake();
            assertRoundTrip(pair, client);
        }
    }

    /** A message the client writes after the handshake reaches the server. */
    private static void assertRoundTrip(Pair pair, TlsSession client) throws IOException {
        client.write(direct("hello".getBytes(StandardCharsets.US_ASCII)));
        pair.toServer();
        pair.serverApp.flip();
        assertEquals("hello", StandardCharsets.US_ASCII.decode(pair.serverApp).toString());
    }

    /**
     * The default context offers SecP384r1MLKEM1024 too, where the platform has it: a server that takes only that
     * hybrid is reached. Elsewhere, such a server refuses the handshake.
     */
    @Test
    void theDefaultContextReachesAServerWithOnlyMlKem1024WhereTheCapabilityIsAvailable() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, "SecP384r1MLKEM1024");
            if (Capability.HYBRID_TLS_ML_KEM_1024.isAvailable()) {
                pair.handshake();
                assertRoundTrip(pair, client);
            } else {
                SSLException refused = assertThrows(SSLException.class, pair::handshake);
                assertTrue(refused.getMessage().toLowerCase(Locale.ROOT).contains("no common named group"),
                        refused.getMessage());
            }
        }
    }

    /**
     * {@link TlsContext.KeyExchange#REQUIRE_ML_KEM_1024}: a server with SecP384r1MLKEM1024 among its groups is reached,
     * whether it takes only that hybrid or prefers another one.
     */
    @ParameterizedTest
    @CsvSource({"SecP384r1MLKEM1024", "X25519MLKEM768:SecP384r1MLKEM1024:x25519:secp384r1"})
    void aContextThatRequiresMlKem1024ReachesAServerWithIt(String groups) throws IOException {
        assumeMlKem1024();
        try (TlsContext context = requireMlKem1024(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, groups.split(":"));
            pair.handshake();
            assertRoundTrip(pair, client);
        }
    }

    /** A server without SecP384r1MLKEM1024 is refused, even one with the other hybrid. */
    @ParameterizedTest
    @CsvSource({"X25519MLKEM768", "secp384r1", "X25519MLKEM768:x25519:secp256r1:secp384r1"})
    void aContextThatRequiresMlKem1024RefusesAServerWithout(String groups) {
        assumeMlKem1024();
        try (TlsContext context = requireMlKem1024(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, groups.split(":"));
            SSLException refused = assertThrows(SSLException.class, pair::handshake);
            assertTrue(refused.getMessage().toLowerCase(Locale.ROOT).contains("no common named group")
                    || refused.getMessage().contains("takes only the hybrid key exchange SecP384r1MLKEM1024"),
                    refused.getMessage());
        }
    }

    /** The client's own side of that refusal: what it reports when its handshake fails. */
    @Test
    void theClientSaysWhyAServerWithoutMlKem1024IsRefused() throws IOException {
        assumeMlKem1024();
        try (TlsContext context = requireMlKem1024(); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            serverGroups(pair, "X25519MLKEM768");
            assertEquals(TlsSession.Handshake.WANT_READ, client.handshake());
            pair.toServer();
            ByteBuffer none = ByteBuffer.allocate(0);
            assertThrows(SSLException.class, () -> pair.toClient(none));
            pair.toClient(none);
            SSLHandshakeException refused = assertThrows(SSLHandshakeException.class, client::handshake);
            assertTrue(refused.getMessage().contains("this context takes only the hybrid key exchange"
                    + " SecP384r1MLKEM1024, and a server that does not take it is refused"), refused.getMessage());
        }
    }

    /** Where the platform lacks SecP384r1MLKEM1024, such a context is refused when it is created, with the reason. */
    @Test
    void aContextThatRequiresMlKem1024IsRefusedWhereThePlatformLacksIt() {
        Assumptions.assumeFalse(Capability.HYBRID_TLS_ML_KEM_1024.isAvailable(), "the platform has the hybrid");
        String reason = assertThrows(SafeBuffersException.class,
                () -> Capability.require(Capability.HYBRID_TLS_ML_KEM_1024)).getMessage();
        SafeBuffersException refused = assertThrows(SafeBuffersException.class, this::requireMlKem1024);
        assertEquals(reason, refused.getMessage());
    }

    private TlsContext requireMlKem1024() {
        return TlsContext.create(trusted, TlsContext.Version.TLS_1_3, TlsContext.KeyExchange.REQUIRE_ML_KEM_1024);
    }

    private static void assumeMlKem1024() {
        Assumptions.assumeTrue(Capability.HYBRID_TLS_ML_KEM_1024.isAvailable(),
                "the platform lacks SecP384r1MLKEM1024");
    }

    /** Where the platform lacks the hybrid, such a context is refused when it is created, with the reason. */
    @Test
    void aContextThatRequiresTheHybridIsRefusedWhereThePlatformLacksIt() {
        Assumptions.assumeFalse(Capability.HYBRID_TLS.isAvailable(), "the platform has the hybrid");
        String reason = assertThrows(SafeBuffersException.class, () -> Capability.require(Capability.HYBRID_TLS))
                .getMessage();
        SafeBuffersException refused = assertThrows(SafeBuffersException.class, this::requireHybrid);
        assertEquals(reason, refused.getMessage());
    }

    private TlsContext requireHybrid() {
        return TlsContext.create(trusted, TlsContext.Version.TLS_1_3, TlsContext.KeyExchange.REQUIRE_HYBRID);
    }

    private static void assumeHybrid() {
        Assumptions.assumeTrue(Capability.HYBRID_TLS.isAvailable(), "the platform lacks the hybrid");
    }

    private static void serverGroups(Pair pair, String... groups) {
        SSLParameters parameters = pair.engine.getSSLParameters();
        parameters.setNamedGroups(groups);
        pair.engine.setSSLParameters(parameters);
    }

    /**
     * The client prefers 256-bit keys: a server that follows the client's order takes AES-256-GCM, in TLS 1.3 and in
     * TLS 1.2. AES-128-GCM is still offered, last, since TLS 1.3 requires every server to support it.
     */
    @ParameterizedTest
    @CsvSource({"TLSv1.3, TLS_AES_256_GCM_SHA384", "TLSv1.2, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"})
    void theClientPrefers256BitKeys(String protocol, String suite) throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            SSLParameters parameters = pair.engine.getSSLParameters();
            parameters.setProtocols(new String[]{protocol});
            parameters.setUseCipherSuitesOrder(false);
            pair.engine.setSSLParameters(parameters);
            pair.handshake();
            assertEquals(suite, pair.engine.getSession().getCipherSuite());
        }
    }

    /** AES-128-GCM stays offered: a server that takes nothing else is reached, in TLS 1.3 and in TLS 1.2. */
    @ParameterizedTest
    @CsvSource({"TLSv1.3, TLS_AES_128_GCM_SHA256", "TLSv1.2, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"})
    void aServerWithOnlyAes128IsReached(String protocol, String suite) throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            SSLParameters parameters = pair.engine.getSSLParameters();
            parameters.setProtocols(new String[]{protocol});
            parameters.setCipherSuites(new String[]{suite});
            pair.engine.setSSLParameters(parameters);
            pair.handshake();
            assertEquals(suite, pair.engine.getSession().getCipherSuite());
        }
    }

    @Test
    void anotherNameIsRefused() {
        refused("elsewhere.example", server, "hostname mismatch");
    }

    @Test
    void anotherIpAddressIsRefused() {
        refused("127.0.0.2", server, "ip address mismatch");
    }

    @Test
    void anUntrustedCertificateIsRefused() {
        refused("127.0.0.1", untrusted, "self");
    }

    private static void refused(String host, SSLContext serverContext, String reason) {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open(host)) {
            Pair pair = new Pair(client, serverContext);
            SSLHandshakeException e = assertThrows(SSLHandshakeException.class, pair::handshake);
            assertTrue(e.getMessage().toLowerCase(Locale.ROOT).contains(reason), e.getMessage());
        }
    }

    @Test
    void anInvalidIpAddressIsRefusedWhenTheSessionOpens() {
        try (TlsContext context = TlsContext.create(trusted)) {
            SafeBuffersException e = assertThrows(SafeBuffersException.class, () -> context.open("1.2.3.999"));
            assertTrue(e.getMessage().contains("1.2.3.999"), e.getMessage());
        }
    }

    @Test
    void anIpv6AddressIsVerifiedAsAnAddress() {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("::1")) {
            Pair pair = new Pair(client, server);
            SSLHandshakeException e = assertThrows(SSLHandshakeException.class, pair::handshake);
            assertTrue(e.getMessage().toLowerCase(Locale.ROOT).contains("ip address mismatch"), e.getMessage());
        }
    }

    @Test
    void garbageInsteadOfAHandshakeIsRefused() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            assertEquals(TlsSession.Handshake.WANT_READ, client.handshake());
            client.feed(direct("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
            SSLHandshakeException e = assertThrows(SSLHandshakeException.class, client::handshake);
            assertTrue(e.getMessage().startsWith("The TLS handshake failed"), e.getMessage());
        }
    }

    @Test
    void garbageAfterTheHandshakeFailsTheRead() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            pair.handshake();
            byte[] corrupt = {23, 3, 3, 0, 32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
            client.feed(direct(corrupt));
            ByteBuffer out = ByteBuffer.allocateDirect(100);
            javax.net.ssl.SSLException e = assertThrows(javax.net.ssl.SSLException.class, () -> client.read(out));
            assertTrue(e.getMessage().startsWith("TLS read failed"), e.getMessage());
        }
    }

    @Test
    void emptyBuffersAndAnEarlyWrite() throws IOException {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            assertEquals(0, client.read(ByteBuffer.allocateDirect(0)), "no room, nothing read");
            client.handshake();
            assertTrue(client.hasOutput(), "the client hello");
            assertEquals(0, client.drain(ByteBuffer.allocateDirect(0)), "no room, nothing drained");
            ByteBuffer early = direct("too early".getBytes(StandardCharsets.US_ASCII));
            assertThrows(javax.net.ssl.SSLException.class, () -> client.write(early),
                    "no write before the handshake is done");
        }
    }

    @Test
    void theSystemsTrustedCertificatesLoad() {
        try (TlsContext context = TlsContext.create(null); TlsSession session = context.open("example.com")) {
            assertFalse(session.hasBuffered());
        }
    }

    /** A session is confined to the thread that opened it; another thread is refused, even one at a time. */
    @Test
    void aSessionIsUsedOnlyByTheThreadThatOpenedIt() throws Exception {
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            ByteBuffer out = ByteBuffer.allocateDirect(10);
            ByteBuffer one = direct(new byte[]{1});
            Thread other = Thread.ofPlatform().unstarted(() -> {
                assertThrows(WrongThreadException.class, client::handshake);
                assertThrows(WrongThreadException.class, client::hasOutput);
                assertThrows(WrongThreadException.class, client::hasBuffered);
                assertThrows(WrongThreadException.class, () -> client.drain(out));
                assertThrows(WrongThreadException.class, () -> client.feed(one));
                assertThrows(WrongThreadException.class, () -> client.write(one));
                assertThrows(WrongThreadException.class, () -> client.read(out));
                assertThrows(WrongThreadException.class, client::shutdown);
                assertThrows(WrongThreadException.class, client::close);
            });
            Throwable[] failure = new Throwable[1];
            other.setUncaughtExceptionHandler((thread, e) -> failure[0] = e);
            other.start();
            other.join();
            assertNull(failure[0]);
            assertEquals(TlsSession.Handshake.WANT_READ, client.handshake(), "still usable by its own thread");
            assertTrue(client.hasOutput(), "the client hello");
        }
    }

    @Test
    void misuseIsReported() {
        Path absent = keys.resolve("missing.pem");
        SafeBuffersException missing = assertThrows(SafeBuffersException.class, () -> TlsContext.create(absent));
        assertTrue(missing.getMessage().contains("missing.pem"), missing.getMessage());

        TlsContext context = TlsContext.create(trusted);
        TlsSession session = context.open("127.0.0.1");
        ByteBuffer heap = ByteBuffer.allocate(10);
        assertThrows(IllegalArgumentException.class, () -> session.read(heap));
        ByteBuffer readOnly = ByteBuffer.allocateDirect(10).asReadOnlyBuffer();
        assertThrows(IllegalArgumentException.class, () -> session.read(readOnly));
        assertThrows(IllegalArgumentException.class, () -> session.drain(readOnly));
        assertEquals(0, session.drain(ByteBuffer.allocateDirect(10)), "nothing to send before the handshake");
        session.close();
        session.close();
        assertThrows(IllegalStateException.class, session::handshake);
        context.close();
        context.close();
        assertThrows(IllegalStateException.class, () -> context.open("127.0.0.1"));
    }
}
