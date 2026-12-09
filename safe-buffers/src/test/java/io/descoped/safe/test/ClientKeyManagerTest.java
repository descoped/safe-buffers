package io.descoped.safe.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.SigningKey;
import io.descoped.safe.tls.ClientKeyManager;
import io.descoped.safe.tls.SigningKeyProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Mutual TLS in the JDK's TLS with a client key that stays in OpenSSL: {@link ClientKeyManager} and
 * {@link SigningKeyProvider}, against the JDK's own TLS server. The certificates are made here, with the JDK's
 * keytool.
 */
class ClientKeyManagerTest {

    private static final char[] PASSWORD = "password".toCharArray();
    private static final String ECDSA = "ecdsa_secp256r1_sha256";
    private static final String PSS_256 = "rsa_pss_rsae_sha256";
    private static final String PSS_384 = "rsa_pss_rsae_sha384";
    private static final String PKCS1 = "rsa_pkcs1_sha256";
    private static final byte[] MESSAGE = "the handshake".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    static Path dir;

    private static KeyStore server;
    private static KeyStore client;
    private static PrivateKey clientKey;
    private static X509Certificate clientCertificate;
    private static X509Certificate serverCertificate;

    private SecretMemory memory;

    @BeforeAll
    static void certificates() throws Exception {
        server = keytool("server", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA");
        client = keytool("client", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA");
        clientKey = (PrivateKey) client.getKey("client", PASSWORD);
        clientCertificate = (X509Certificate) client.getCertificate("client");
        serverCertificate = (X509Certificate) server.getCertificate("server");
        SigningKeyProvider.install();
    }

    private static KeyStore keytool(String name, String algorithm, String... options) throws Exception {
        Path store = dir.resolve(name + ".p12");
        List<String> command = new java.util.ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(), "-genkeypair", "-alias", name,
                "-keyalg", algorithm, "-dname", "CN=" + name, "-validity", "2", "-keystore", store.toString(),
                "-storetype", "PKCS12", "-storepass", new String(PASSWORD)));
        command.addAll(List.of(options));
        Process keytool = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(keytool.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, keytool.exitValue(), output);
        return KeyStore.getInstance(store.toFile(), PASSWORD);
    }

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
    }

    @AfterEach
    void close() {
        memory.close();
    }

    private SigningKey signingKey(PrivateKey key) {
        try (Secret pkcs8 = memory.fromBytes(key.getEncoded())) {
            return SigningKey.fromPkcs8(pkcs8);
        }
    }

    private ClientKeyManager keyManager() {
        return ClientKeyManager.of(signingKey(clientKey), List.of(clientCertificate));
    }

    // ------------------------------------------------------------------------------------------------ Handshakes

    /** The JDK's TLS server, needing a client certificate; what it saw of the client, once the handshake is done. */
    private static String handshake(ClientKeyManager keys, String protocol, String... serverSchemes) throws Exception {
        return handshake(keys, protocol, List.of(), serverSchemes);
    }

    /** {@link #handshake(ClientKeyManager, String, String...)}, with the server taking only {@code serverGroups}. */
    private static String handshake(ClientKeyManager keys, String protocol, List<String> serverGroups,
                                    String... serverSchemes) throws Exception {
        SSLContext serverContext = SSLContext.getInstance("TLS");
        KeyManagerFactory serverKeys = KeyManagerFactory.getInstance("PKIX");
        serverKeys.init(server, PASSWORD);
        serverContext.init(serverKeys.getKeyManagers(), trusting(clientCertificate), null);
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(new KeyManager[]{keys}, trusting(serverCertificate), null);
        try (SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            SSLParameters parameters = listener.getSSLParameters();
            parameters.setNeedClientAuth(true);
            parameters.setProtocols(new String[]{protocol});
            if (serverSchemes.length > 0) {
                parameters.setSignatureSchemes(serverSchemes);
            }
            if (!serverGroups.isEmpty()) {
                parameters.setNamedGroups(serverGroups.toArray(String[]::new));
            }
            listener.setSSLParameters(parameters);
            CompletableFuture<String> peer = CompletableFuture.supplyAsync(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.startHandshake();
                    String name = socket.getSession().getPeerPrincipal().getName();
                    socket.getOutputStream().write(1);
                    return name;
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                socket.setSoTimeout(30_000);
                socket.startHandshake();
                assertEquals(1, socket.getInputStream().read());
                assertEquals(protocol, socket.getSession().getProtocol());
                assertArrayEquals(new X509Certificate[]{clientCertificate}, socket.getSession().getLocalCertificates());
            }
            return peer.get(30, TimeUnit.SECONDS);
        }
    }

    private static javax.net.ssl.TrustManager[] trusting(X509Certificate certificate) throws Exception {
        KeyStore trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null, null);
        trusted.setCertificateEntry("trusted", certificate);
        TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
        factory.init(trusted);
        return factory.getTrustManagers();
    }

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.3", "TLSv1.2"})
    void aClientAuthenticatesWithAKeyInOpenSsl(String protocol) throws Exception {
        try (ClientKeyManager keys = keyManager()) {
            assertEquals("CN=client", handshake(keys, protocol));
        }
    }

    /**
     * The JDK's own key exchange, with its defaults, is hybrid post-quantum: a server that takes only X25519MLKEM768
     * is reached, with the client authenticated by the key in OpenSSL.
     */
    @Test
    void theJdksKeyExchangeIsHybridPostQuantumByDefault() throws Exception {
        try (ClientKeyManager keys = keyManager()) {
            assertEquals("CN=client", handshake(keys, "TLSv1.3", List.of("X25519MLKEM768")));
        }
    }

    /** TLS 1.2's rsa_pkcs1_sha256, which is RS256. */
    @Test
    void tls12SignsWithPkcs1WhereTheServerAsks() throws Exception {
        try (ClientKeyManager keys = keyManager()) {
            assertEquals("CN=client", handshake(keys, "TLSv1.2", ECDSA, PKCS1));
        }
    }

    /** SHA-384 is refused in setParameter, every time, so JSSE takes the next scheme the server lists. */
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.3", "TLSv1.2"})
    void aServerThatPrefersSha384GetsSha256(String protocol) throws Exception {
        try (ClientKeyManager keys = keyManager()) {
            assertEquals("CN=client", handshake(keys, protocol, ECDSA, PSS_384, PSS_256, PKCS1));
        }
    }

    @Test
    void aServerWithoutASha256RsaSchemeIsNotReached() {
        try (ClientKeyManager keys = keyManager()) {
            Exception e = assertThrows(Exception.class, () -> handshake(keys, "TLSv1.3", ECDSA, PSS_384, PKCS1));
            // The client fails its handshake, or the server does and the client sees the connection end
            Throwable cause = e instanceof ExecutionException ? e.getCause().getCause() : e;
            assertTrue(cause instanceof SSLException, e.toString());
        }
    }

    // ------------------------------------------------------------------------------------------------ The provider

    @Test
    void theProviderTakesOnlyItsOwnKeys() throws Exception {
        Provider provider = SigningKeyProvider.get();
        for (String algorithm : List.of("RSASSA-PSS", "SHA256withRSA")) {
            Signature signature = Signature.getInstance(algorithm, provider);
            assertThrows(InvalidKeyException.class, () -> signature.initSign(clientKey), algorithm);
        }
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        PrivateKey ecKey = ec.generateKeyPair().getPrivate();
        Signature pkcs1 = Signature.getInstance("SHA256withRSA", provider);
        assertThrows(InvalidKeyException.class, () -> pkcs1.initSign(ecKey));
        // Installed, it changes nothing for a key of the JDK's own
        Signature jdk = Signature.getInstance("SHA256withRSA");
        jdk.initSign(clientKey);
        assertNotEquals(SigningKeyProvider.NAME, jdk.getProvider().getName());
        jdk.update(MESSAGE);
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(clientCertificate.getPublicKey());
        verifier.update(MESSAGE);
        assertTrue(verifier.verify(jdk.sign()));
    }

    @Test
    void installingTwiceInstallsOnce() {
        assertFalse(SigningKeyProvider.install());
        assertEquals(SigningKeyProvider.get(), Security.getProvider(SigningKeyProvider.NAME));
        assertEquals(1, Arrays.stream(Security.getProviders())
                .filter(p -> p.getName().equals(SigningKeyProvider.NAME)).count());
    }

    @Test
    void pssTakesOnlySha256WithA32ByteSalt() throws Exception {
        try (ClientKeyManager keys = keyManager()) {
            PrivateKey key = keys.getPrivateKey(keys.chooseClientAlias(new String[]{"RSA"}, null, null));
            Signature pss = Signature.getInstance("RSASSA-PSS", SigningKeyProvider.get());
            for (PSSParameterSpec refused : List.of(
                    new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1),
                    new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 20, 1),
                    new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA384, 32, 1))) {
                assertThrows(InvalidAlgorithmParameterException.class, () -> pss.setParameter(refused));
            }
            pss.initSign(key);
            pss.update(MESSAGE);
            assertThrows(SignatureException.class, pss::sign, "PSS without its parameters");
            PSSParameterSpec ps256 = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
            pss.setParameter(ps256);
            pss.initSign(key);
            pss.update(MESSAGE);
            byte[] signature = pss.sign();
            Signature verifier = Signature.getInstance("RSASSA-PSS");
            verifier.setParameter(ps256);
            verifier.initVerify(clientCertificate.getPublicKey());
            verifier.update(MESSAGE);
            assertTrue(verifier.verify(signature));

            Signature pkcs1 = Signature.getInstance("SHA256withRSA", SigningKeyProvider.get());
            assertThrows(InvalidAlgorithmParameterException.class, () -> pkcs1.setParameter(ps256));
            pkcs1.initSign(key);
            pkcs1.update(MESSAGE);
            Signature jdk = Signature.getInstance("SHA256withRSA");
            jdk.initSign(clientKey);
            jdk.update(MESSAGE);
            assertArrayEquals(jdk.sign(), pkcs1.sign());
            assertThrows(InvalidKeyException.class, () -> pkcs1.initVerify(clientCertificate.getPublicKey()));
        }
    }

    // ------------------------------------------------------------------------------------------------ The key manager

    @Test
    void theChainGoesOnlyWhereItsIssuerIsAskedFor() {
        try (ClientKeyManager keys = keyManager()) {
            String[] rsa = {"EC", "RSA"};
            String alias = keys.chooseClientAlias(rsa, null, null);
            assertEquals(alias, keys.chooseEngineClientAlias(rsa, new Principal[0], null));
            assertEquals(alias, keys.chooseClientAlias(rsa,
                    new Principal[]{new X500Principal("CN=other"), clientCertificate.getIssuerX500Principal()}, null));
            assertNull(keys.chooseClientAlias(rsa, new Principal[]{new X500Principal("CN=other")}, null));
            assertNull(keys.chooseEngineClientAlias(new String[]{"EC", "RSASSA-PSS"}, null, null));
            assertArrayEquals(new String[]{alias}, keys.getClientAliases("RSA", null));
            assertNull(keys.getClientAliases("EC", null));
            assertNull(keys.getServerAliases("RSA", null));
            assertNull(keys.chooseServerAlias("RSA", null, null));
            assertNull(keys.chooseEngineServerAlias("RSA", null, null));
            assertNull(keys.getPrivateKey("other"));
            assertNull(keys.getCertificateChain("other"));
            assertArrayEquals(new X509Certificate[]{clientCertificate}, keys.getCertificateChain(alias));
        }
    }

    @Test
    void theKeyIsNotReadOutOfIt() {
        try (ClientKeyManager keys = keyManager()) {
            PrivateKey key = keys.getPrivateKey(keys.chooseClientAlias(new String[]{"RSA"}, null, null));
            assertEquals("RSA", key.getAlgorithm());
            assertNull(key.getEncoded());
            assertNull(key.getFormat());
            assertFalse(key.toString().contains(clientKey.toString()));
            assertThrows(NotSerializableException.class,
                    () -> new ObjectOutputStream(new ByteArrayOutputStream()).writeObject(key));
        }
    }

    @Test
    void closingEndsTheKeyBothWays() throws Exception {
        SigningKey signingKey = signingKey(clientKey);
        ClientKeyManager keys = ClientKeyManager.of(signingKey, List.of(clientCertificate));
        String alias = keys.chooseClientAlias(new String[]{"RSA"}, null, null);
        PrivateKey key = keys.getPrivateKey(alias);
        keys.close();
        assertTrue(signingKey.isClosed());
        assertTrue(keys.isClosed());
        assertTrue(key.isDestroyed());
        assertNull(keys.chooseClientAlias(new String[]{"RSA"}, null, null), "no certificate once closed");

        try (ClientKeyManager other = keyManager()) {
            PrivateKey otherKey = other.getPrivateKey(alias);
            assertNotEquals(key, otherKey);
            otherKey.destroy();
            assertTrue(other.isClosed());
            Signature pkcs1 = Signature.getInstance("SHA256withRSA", SigningKeyProvider.get());
            assertThrows(InvalidKeyException.class, () -> pkcs1.initSign(otherKey));
        }
    }

    @Test
    void aKeyManagerIsRefusedWhatDoesNotFit() {
        List<X509Certificate> chain = List.of(clientCertificate);
        List<X509Certificate> empty = List.of();
        List<X509Certificate> serverChain = List.of(serverCertificate);
        try (SigningKey ec = SigningKey.generate(SigningKey.Type.EC_P256)) {
            assertThrows(IllegalArgumentException.class, () -> ClientKeyManager.of(ec, chain));
        }
        try (SigningKey key = signingKey(clientKey)) {
            assertEquals("The chain is empty",
                    assertThrows(IllegalArgumentException.class, () -> ClientKeyManager.of(key, empty)).getMessage());
            assertEquals("The chain's first certificate is not the key's",
                    assertThrows(IllegalArgumentException.class, () -> ClientKeyManager.of(key, serverChain))
                            .getMessage());
        }
        SigningKey closed = signingKey(clientKey);
        closed.close();
        assertThrows(IllegalStateException.class, () -> ClientKeyManager.of(closed, chain));
    }
}
