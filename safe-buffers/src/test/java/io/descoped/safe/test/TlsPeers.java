package io.descoped.safe.test;

import io.descoped.safe.tls.TlsSession;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The JDK's {@link SSLEngine} as a TLS server for {@link TlsSession} (OpenSSL) as the client, in memory: the tests
 * move the records between them. Certificates are made by keytool; the client trusts them through a CA file.
 */
final class TlsPeers {

    private static final String PASSWORD = "changeit";

    private TlsPeers() {
    }

    /**
     * A server context with a new key and self-signed certificate.
     *
     * @param dir        where the key store goes
     * @param trusted    the CA file the certificate is appended to, if {@code trust}
     * @param alias      the certificate's name
     * @param san        keytool's subject alternative name extension
     * @param trust      whether the client trusts it
     * @param keyOptions keytool's options for the key, such as {@code -keyalg EC -groupname secp256r1}
     */
    static SSLContext server(Path dir, Path trusted, String alias, String san, boolean trust, String... keyOptions)
            throws IOException, InterruptedException, GeneralSecurityException {
        Path store = dir.resolve(alias + ".p12");
        Path certificate = dir.resolve(alias + ".pem");
        List<String> generate = new ArrayList<>(List.of("-genkeypair", "-alias", alias, "-dname", "CN=" + alias,
                "-ext", san, "-validity", "2", "-keystore", store.toString(), "-storetype", "PKCS12",
                "-storepass", PASSWORD));
        generate.addAll(List.of(keyOptions));
        keytool(generate.toArray(String[]::new));
        keytool("-exportcert", "-rfc", "-alias", alias, "-keystore", store.toString(), "-storepass", PASSWORD,
                "-file", certificate.toString());
        if (trust) {
            Files.writeString(trusted, Files.readString(certificate, StandardCharsets.US_ASCII),
                    StandardCharsets.US_ASCII, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        }
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(KeyStore.getInstance(store.toFile(), PASSWORD.toCharArray()), PASSWORD.toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers.getKeyManagers(), null, null);
        return context;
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

    static ByteBuffer direct(byte[] bytes) {
        return ByteBuffer.allocateDirect(bytes.length).put(bytes).flip();
    }

    /** A connected pair: an OpenSSL client and a JDK server. */
    static final class Pair {
        final TlsSession client;
        final SSLEngine engine;
        final ByteBuffer serverApp = ByteBuffer.allocate(256 * 1024);

        Pair(TlsSession client, SSLContext serverContext) {
            this.client = client;
            this.engine = serverContext.createSSLEngine();
            engine.setUseClientMode(false);
        }

        /** Moves what the client has to send into the server. */
        void toServer() throws IOException {
            ByteBuffer records = ByteBuffer.allocateDirect(256 * 1024);
            while (client.hasOutput()) {
                client.drain(records);
            }
            records.flip();
            while (records.hasRemaining()) {
                SSLEngineResult result = engine.unwrap(records, serverApp);
                tasks();
                if (result.getStatus() != SSLEngineResult.Status.OK) {
                    break;
                }
            }
        }

        /** Moves what the server has to send (handshake messages, then {@code data}) into the client. */
        void toClient(ByteBuffer data) throws IOException {
            ByteBuffer records = ByteBuffer.allocateDirect(512 * 1024);
            do {
                engine.wrap(data, records);
                tasks();
            } while (data.hasRemaining()
                    || engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_WRAP);
            records.flip();
            client.feed(records);
        }

        private void tasks() {
            Runnable task;
            while ((task = engine.getDelegatedTask()) != null) {
                task.run();
            }
        }

        /** Runs the handshake to its end on both sides. */
        void handshake() throws IOException {
            for (int round = 0; round < 10; round++) {
                TlsSession.Handshake state = client.handshake();
                toServer();
                toClient(ByteBuffer.allocate(0));
                if (state == TlsSession.Handshake.DONE
                        && engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING) {
                    return;
                }
            }
            throw new AssertionError("The handshake did not finish");
        }

        /** Reads everything the client has into a heap array, through a direct buffer of {@code chunk} bytes. */
        byte[] readAll(int chunk) throws IOException {
            ByteBuffer out = ByteBuffer.allocateDirect(chunk);
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            int n;
            do {
                out.clear();
                n = client.read(out);
                out.flip();
                byte[] part = new byte[out.remaining()];
                out.get(part);
                all.writeBytes(part);
            } while (n > 0 || client.hasBuffered());
            return all.toByteArray();
        }

        /** A round trip after the handshake: the client sends {@code request}, the server answers {@code reply}. */
        void exchange(byte[] request, byte[] reply) throws IOException {
            client.write(direct(request));
            toServer();
            serverApp.flip();
            byte[] received = new byte[serverApp.remaining()];
            serverApp.get(received);
            serverApp.clear();
            assertEquals(new String(request, StandardCharsets.ISO_8859_1),
                    new String(received, StandardCharsets.ISO_8859_1));
            toClient(ByteBuffer.wrap(reply));
            assertEquals(new String(reply, StandardCharsets.ISO_8859_1),
                    new String(readAll(1024), StandardCharsets.ISO_8859_1));
        }
    }
}
