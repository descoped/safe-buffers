package io.descoped.safe.test.support.test;

import io.descoped.safe.test.support.HeapCanary;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The canary gate for TLS: plaintext sent and received through {@link io.descoped.safe.tls.TlsSession} stays off the
 * subject's heap. The server is the JDK's, in this JVM, which holds the canary anyway; only the subject's heap is
 * searched.
 */
class TlsCanaryTest {

    private static final String SUBJECT = "io.descoped.safe.test.support.test/"
            + "io.descoped.safe.test.support.test.TlsSubject";
    private static final String PASSWORD = "changeit";

    @TempDir
    static Path keys;

    private static SSLContext server;
    private static Path trusted;

    @TempDir
    Path dir;

    @BeforeAll
    static void certificate() throws IOException, InterruptedException, GeneralSecurityException {
        Path store = keys.resolve("server.p12");
        trusted = keys.resolve("server.pem");
        keytool("-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=server",
                "-ext", "SAN=ip:127.0.0.1", "-validity", "2", "-keystore", store.toString(), "-storetype", "PKCS12",
                "-storepass", PASSWORD);
        keytool("-exportcert", "-rfc", "-alias", "server", "-keystore", store.toString(), "-storepass", PASSWORD,
                "-file", trusted.toString());
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(KeyStore.getInstance(store.toFile(), PASSWORD.toCharArray()), PASSWORD.toCharArray());
        server = SSLContext.getInstance("TLS");
        server.init(keyManagers.getKeyManagers(), null, null);
    }

    private static void keytool(String... arguments) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "keytool finishes");
        assertEquals(0, process.exitValue(), output);
    }

    @Test
    void plaintextBothWaysStaysOffTheHeap() throws Exception {
        HeapCanary canary = HeapCanary.create(dir);
        byte[] expected = Files.readAllBytes(canary.file());
        try (SSLServerSocket socket = (SSLServerSocket) server.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<byte[]> received = CompletableFuture.supplyAsync(() -> echo(socket, expected.length));
            HeapCanary.Run run = canary.run(SUBJECT, String.valueOf(socket.getLocalPort()), trusted.toString())
                    .assertClean();
            assertTrue(run.output().contains("ECHOED true"), run.output());
            assertArrayEquals(expected, received.get(30, TimeUnit.SECONDS), "the server got the canary");
        }
    }

    /** Accepts one connection, reads {@code length} bytes and sends them back. */
    private static byte[] echo(SSLServerSocket socket, int length) {
        try (SSLSocket connection = (SSLSocket) socket.accept()) {
            InputStream in = connection.getInputStream();
            byte[] data = in.readNBytes(length);
            OutputStream out = connection.getOutputStream();
            out.write(data);
            out.flush();
            in.read();
            return data;
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
