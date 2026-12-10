package io.descoped.safe.test;

import io.descoped.safe.test.TlsPeers.Pair;
import io.descoped.safe.tls.TlsContext;
import io.descoped.safe.tls.TlsSession;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link TlsSession} against the JDK's own TLS server, as CI runs it: on JDK 25 and the newest JDK, with OpenSSL 3.0
 * and 3.5, and with OpenSSL's FIPS provider ({@link #FIPS}). Every cipher suite, key exchange group and kind of server
 * certificate the client offers reaches a JDK server that takes only that one; what the client does not offer, or what
 * is too weak, is refused.
 */
class TlsInteropTest {

    private static final byte[] REQUEST = "request".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] REPLY = "reply".getBytes(StandardCharsets.US_ASCII);
    /**
     * Set to {@code true} where OpenSSL's FIPS provider is its only one, as in CI's job of that name: it has no X25519,
     * X448 or ChaCha20-Poly1305, so the client cannot offer them, and a server that takes only one of them is refused.
     */
    private static final String FIPS = "SAFE_BUFFERS_FIPS";

    /** Whether the client cannot offer {@code name}, a cipher suite or group, because the FIPS provider lacks it. */
    private static boolean outsideFips(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return "true".equals(System.getenv(FIPS))
                && (lower.contains("chacha20") || lower.equals("x25519") || lower.equals("x448"));
    }

    /** The server refuses because the client offers nothing it takes, and not for another reason. */
    private static void assertNothingInCommon(TlsContext context, String server, Consumer<SSLParameters> only) {
        String why = assertThrows(SSLException.class, () -> connect(context, server, only)).getMessage();
        String lower = String.valueOf(why).toLowerCase(Locale.ROOT);
        assertTrue(lower.contains("no cipher suites in common") || lower.contains("no common named group"), why);
    }

    @TempDir
    static Path keys;

    private static Path trusted;
    private static Map<String, SSLContext> servers;

    @BeforeAll
    static void certificates() throws Exception {
        trusted = keys.resolve("trusted.pem");
        String san = "SAN=ip:127.0.0.1";
        servers = Map.of(
                "ec256", TlsPeers.server(keys, trusted, "ec256", san, true, "-keyalg", "EC", "-groupname", "secp256r1"),
                "ec384", TlsPeers.server(keys, trusted, "ec384", san, true, "-keyalg", "EC", "-groupname", "secp384r1"),
                "rsa2048", TlsPeers.server(keys, trusted, "rsa2048", san, true, "-keyalg", "RSA", "-keysize", "2048"),
                "ed25519", TlsPeers.server(keys, trusted, "ed25519", san, true, "-keyalg", "Ed25519"),
                "rsa1024", TlsPeers.server(keys, trusted, "rsa1024", san, true, "-keyalg", "RSA", "-keysize", "1024"));
    }

    /** A handshake and a round trip with a server that the {@code configure}d parameters restrict. */
    private static Pair connect(TlsContext context, String server, Consumer<SSLParameters> configure)
            throws Exception {
        TlsSession client = context.open("127.0.0.1");
        Pair pair = new Pair(client, servers.get(server));
        SSLParameters parameters = pair.engine.getSSLParameters();
        configure.accept(parameters);
        pair.engine.setSSLParameters(parameters);
        try {
            pair.handshake();
            pair.exchange(REQUEST, REPLY);
            return pair;
        } catch (Exception | AssertionError e) {
            client.close();
            throw e;
        }
    }

    @ParameterizedTest
    @CsvSource({
            "TLSv1.3, ec256, TLS_AES_256_GCM_SHA384",
            "TLSv1.3, ec256, TLS_CHACHA20_POLY1305_SHA256",
            "TLSv1.3, ec256, TLS_AES_128_GCM_SHA256",
            "TLSv1.2, ec256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLSv1.2, ec256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLSv1.2, ec256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLSv1.2, rsa2048, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLSv1.2, rsa2048, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLSv1.2, rsa2048, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"})
    void everyCipherSuiteOfferedReachesTheJdk(String protocol, String server, String suite) throws Exception {
        Consumer<SSLParameters> only = p -> {
            p.setProtocols(new String[]{protocol});
            p.setCipherSuites(new String[]{suite});
        };
        try (TlsContext context = TlsContext.create(trusted)) {
            if (outsideFips(suite)) {
                assertNothingInCommon(context, server, only);
                return;
            }
            Pair pair = connect(context, server, only);
            try (var _ = pair.client) {
                assertEquals(suite, pair.engine.getSession().getCipherSuite());
                assertEquals(protocol, pair.engine.getSession().getProtocol());
            }
        }
    }

    /** The JDK enables these by default; the client offers none of them: no CBC, no finite-field DHE in TLS 1.2. */
    @ParameterizedTest
    @CsvSource({
            "ec256, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            "rsa2048, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            "rsa2048, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "rsa2048, TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "rsa2048, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"})
    void aLegacyCipherSuiteIsNotOffered(String server, String suite) {
        try (TlsContext context = TlsContext.create(trusted)) {
            assertThrows(SSLException.class, () -> connect(context, server, p -> {
                p.setProtocols(new String[]{"TLSv1.2"});
                p.setCipherSuites(new String[]{suite});
            }));
        }
    }

    /**
     * Each group the client offers that the JDK supports too; the hybrid has its own test. In TLS 1.2 the server is
     * RSA: the JDK's server signs with an EC key only on a curve among the groups it takes.
     */
    @ParameterizedTest
    @CsvSource({
            "TLSv1.3, ec256, x25519", "TLSv1.3, ec256, secp256r1", "TLSv1.3, ec256, secp384r1",
            "TLSv1.3, ec256, secp521r1", "TLSv1.3, ec256, x448",
            "TLSv1.2, rsa2048, x25519", "TLSv1.2, rsa2048, secp256r1", "TLSv1.2, rsa2048, secp384r1"})
    void everyKeyExchangeGroupReachesTheJdk(String protocol, String server, String group) throws Exception {
        Consumer<SSLParameters> only = p -> {
            p.setProtocols(new String[]{protocol});
            p.setNamedGroups(new String[]{group});
        };
        try (TlsContext context = TlsContext.create(trusted)) {
            if (outsideFips(group)) {
                assertNothingInCommon(context, server, only);
                return;
            }
            Pair pair = connect(context, server, only);
            try (var _ = pair.client) {
                assertEquals(protocol, pair.engine.getSession().getProtocol());
            }
        }
    }

    /**
     * Finite-field DHE is not offered: the JDK enables it, and OpenSSL by default, but some TLS 1.3 handshakes over
     * it between the two failed (up to 8 in 1,000, none over an elliptic curve), and every TLS 1.3 server has an
     * elliptic curve instead.
     */
    @ParameterizedTest
    @CsvSource({"ffdhe2048", "ffdhe3072", "ffdhe4096"})
    void finiteFieldDheIsNotOffered(String group) {
        try (TlsContext context = TlsContext.create(trusted)) {
            assertThrows(SSLException.class, () -> connect(context, "ec256", p -> {
                p.setProtocols(new String[]{"TLSv1.3"});
                p.setNamedGroups(new String[]{group});
            }));
        }
    }

    @ParameterizedTest
    @CsvSource({
            "TLSv1.3, ec256", "TLSv1.3, ec384", "TLSv1.3, rsa2048", "TLSv1.3, ed25519",
            "TLSv1.2, ec256", "TLSv1.2, ec384", "TLSv1.2, rsa2048", "TLSv1.2, ed25519"})
    void everyKindOfServerCertificateIsVerified(String protocol, String server) throws Exception {
        try (TlsContext context = TlsContext.create(trusted)) {
            Pair pair = connect(context, server, p -> p.setProtocols(new String[]{protocol}));
            try (var _ = pair.client) {
                assertEquals(protocol, pair.engine.getSession().getProtocol());
                assertEquals(server.startsWith("rsa") ? "RSA" : server.startsWith("ec") ? "EC" : "EdDSA",
                        pair.engine.getSession().getLocalCertificates()[0].getPublicKey().getAlgorithm());
            }
        }
    }

    /** OpenSSL's security level 2 on every platform: an RSA key of 1024 bits is refused, even if it is trusted. */
    @ParameterizedTest
    @CsvSource({"TLSv1.3", "TLSv1.2"})
    void aWeakServerKeyIsRefused(String protocol) {
        try (TlsContext context = TlsContext.create(trusted)) {
            SSLException e = assertThrows(SSLException.class,
                    () -> connect(context, "rsa1024", p -> p.setProtocols(new String[]{protocol})));
            assertTrue(e.getMessage().toLowerCase(Locale.ROOT).contains("too weak")
                    || e.getMessage().toLowerCase(Locale.ROOT).contains("too small"), e.getMessage());
        }
    }

    @Test
    void aTls13ContextRefusesATls12Server() throws Exception {
        try (TlsContext context = TlsContext.create(trusted, TlsContext.Version.TLS_1_3)) {
            assertThrows(SSLException.class,
                    () -> connect(context, "ec256", p -> p.setProtocols(new String[]{"TLSv1.2"})));
            Pair pair = connect(context, "ec256", p -> { });
            try (var _ = pair.client) {
                assertEquals("TLSv1.3", pair.engine.getSession().getProtocol());
            }
        }
    }

    @Test
    void theDefaultContextReachesATls12Server() throws Exception {
        try (TlsContext context = TlsContext.create(trusted, TlsContext.Version.TLS_1_2)) {
            Pair pair = connect(context, "ec256", p -> p.setProtocols(new String[]{"TLSv1.2"}));
            try (var _ = pair.client) {
                assertEquals("TLSv1.2", pair.engine.getSession().getProtocol());
            }
        }
    }
}
