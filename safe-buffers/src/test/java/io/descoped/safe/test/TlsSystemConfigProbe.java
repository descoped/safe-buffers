package io.descoped.safe.test;

import io.descoped.safe.test.TlsPeers.Pair;
import io.descoped.safe.tls.TlsContext;
import io.descoped.safe.tls.TlsSession;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.nio.file.Path;

/**
 * Run in a child JVM by {@link TlsSystemConfigTest}, whose environment points OpenSSL at a configuration of its own
 * ({@code OPENSSL_CONF}), read once per process. Arguments: a directory, the server's kind ({@code rsa1024},
 * {@code rsa2048} or {@code ec256}), and optionally the one key exchange group the server takes. It prints
 * {@code CONNECTED}, or {@code REFUSED} and the reason.
 */
public final class TlsSystemConfigProbe {

    private TlsSystemConfigProbe() {
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        String kind = args[1];
        Path trusted = dir.resolve("trusted.pem");
        String[] key = kind.startsWith("rsa")
                ? new String[]{"-keyalg", "RSA", "-keysize", kind.substring(3)}
                : new String[]{"-keyalg", "EC", "-groupname", "secp256r1"};
        SSLContext server = TlsPeers.server(dir, trusted, kind, "SAN=ip:127.0.0.1", true, key);
        try (TlsContext context = TlsContext.create(trusted); TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            if (args.length > 2) {
                SSLParameters parameters = pair.engine.getSSLParameters();
                parameters.setNamedGroups(new String[]{args[2]});
                pair.engine.setSSLParameters(parameters);
            }
            pair.handshake();
            System.out.println("CONNECTED");
        } catch (javax.net.ssl.SSLException e) {
            System.out.println("REFUSED " + e.getMessage());
        }
    }
}
