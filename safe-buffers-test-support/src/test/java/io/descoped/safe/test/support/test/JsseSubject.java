package io.descoped.safe.test.support.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.SigningKey;
import io.descoped.safe.tls.ClientKeyManager;
import io.descoped.safe.tls.SigningKeyProvider;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * The mutual TLS subject: the test's RSA client key, read from a file into guarded memory only, signs a JSSE
 * handshake through {@link ClientKeyManager}, in TLS 1.3 and in TLS 1.2 (PKCS#1 v1.5), against the JDK's TLS server
 * in this JVM. The server's own key, in {@code server.p12}, is not the subject.
 */
final class JsseSubject {

    private static final char[] PASSWORD = "password".toCharArray();

    private JsseSubject() {
    }

    /** Whether both handshakes completed, the server seeing the client's certificate. */
    static boolean handshakes(SecretMemory memory, Path dir) throws IOException, GeneralSecurityException {
        SigningKeyProvider.install();
        X509Certificate certificate;
        try (InputStream in = Files.newInputStream(dir.resolve("client.crt"))) {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        KeyStore server = KeyStore.getInstance(dir.resolve("server.p12").toFile(), PASSWORD);
        SigningKey key;
        try (Secret pkcs8 = CryptoSubject.readGuarded(memory, dir.resolve("client.der"))) {
            key = SigningKey.fromPkcs8(pkcs8);
        }
        try (ClientKeyManager keys = ClientKeyManager.of(key, List.of(certificate))) {
            return handshake(keys, certificate, server, "TLSv1.3")
                    && handshake(keys, certificate, server, "TLSv1.2", "ecdsa_secp256r1_sha256", "rsa_pkcs1_sha256");
        }
    }

    private static boolean handshake(ClientKeyManager keys, X509Certificate certificate, KeyStore server,
                                     String protocol, String... serverSchemes) throws IOException,
            GeneralSecurityException {
        KeyManagerFactory serverKeys = KeyManagerFactory.getInstance("PKIX");
        serverKeys.init(server, PASSWORD);
        SSLContext serverContext = SSLContext.getInstance("TLS");
        serverContext.init(serverKeys.getKeyManagers(), trusting(certificate), null);
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(new KeyManager[]{keys},
                trusting((X509Certificate) server.getCertificate("server")), null);
        try (SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            SSLParameters parameters = listener.getSSLParameters();
            parameters.setNeedClientAuth(true);
            parameters.setProtocols(new String[]{protocol});
            if (serverSchemes.length > 0) {
                parameters.setSignatureSchemes(serverSchemes);
            }
            listener.setSSLParameters(parameters);
            CompletableFuture<Boolean> peer = CompletableFuture.supplyAsync(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.startHandshake();
                    socket.getOutputStream().write(1);
                    return socket.getSession().getPeerCertificates()[0].equals(certificate);
                } catch (IOException _) {
                    return false;
                }
            });
            try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                socket.setSoTimeout(30_000);
                socket.startHandshake();
                boolean read = socket.getInputStream().read() == 1;
                return read && peer.get(30, TimeUnit.SECONDS);
            } catch (InterruptedException _) {
                Thread.currentThread().interrupt();
                return false;
            } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException _) {
                return false;
            }
        }
    }

    private static TrustManager[] trusting(X509Certificate certificate) throws IOException, GeneralSecurityException {
        KeyStore trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null, null);
        trusted.setCertificateEntry("trusted", certificate);
        TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
        factory.init(trusted);
        return factory.getTrustManagers();
    }
}
