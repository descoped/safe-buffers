package io.descoped.safe.tls;

import io.descoped.safe.crypto.SigningKey;
import org.jspecify.annotations.NullUnmarked;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.security.auth.x500.X500Principal;
import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The client side of mutual TLS in the JDK's TLS (JSSE), with a {@link SigningKey} whose private key stays in
 * OpenSSL: a key manager for {@code SSLContext.init}, which offers one certificate chain and signs the handshake
 * through {@link SigningKeyProvider}, which must be installed ({@link SigningKeyProvider#install()}).
 * <pre>{@code
 * SigningKeyProvider.install();
 * try (SigningKey key = SigningKey.fromPkcs8(pem);
 *      ClientKeyManager keys = ClientKeyManager.of(key, chain)) {
 *     SSLContext context = SSLContext.getInstance("TLS");
 *     context.init(new KeyManager[]{keys}, trustManagers, null);
 *     HttpClient client = HttpClient.newBuilder().sslContext(context).build();
 * }
 * }</pre>
 *
 * <p>The chain is offered only to a server whose certificate request names an issuer of one of its certificates, or
 * names none, and only for an RSA key type: the key is RSA (other kinds may follow). It takes the key over: closing
 * the key manager, or destroying the private key JSSE is given, closes the key. A key manager is for client
 * connections only; it chooses no server alias.
 *
 * <p>Only the private key stays off the heap: JSSE's handshake and traffic secrets are on the Java heap. For TLS whose
 * secrets stay in native memory too, use {@link TlsSession}.
 *
 * <p>The methods JSSE calls are as {@link X509ExtendedKeyManager} has them, where {@code null} is part of the
 * contract: they take {@code null} arguments and return {@code null} for "none".
 */
// JSpecify is a compile-time dependency only (requires static), on purpose: users need not have it
@SuppressWarnings("exports")
@NullUnmarked
public final class ClientKeyManager extends X509ExtendedKeyManager implements AutoCloseable {

    private static final String ALIAS = "safe-buffers";
    private static final String KEY_TYPE = "RSA";

    private final OpenSslRsaKey key;
    private final X509Certificate[] chain;

    private ClientKeyManager(OpenSslRsaKey key, X509Certificate[] chain) {
        this.key = key;
        this.chain = chain;
    }

    /**
     * A key manager for {@code key} and its certificate chain, the key's own certificate first.
     *
     * @param key   an RSA key, which the key manager takes over
     * @param chain the key's certificate, then the certificates that issued it, up to (or short of) the root
     * @return the key manager, to close when it is no longer needed
     * @throws IllegalArgumentException if the key is not RSA, or the chain is empty or its first certificate is not
     *                                  the key's
     * @throws IllegalStateException    if the key is closed
     */
    public static ClientKeyManager of(SigningKey key, List<X509Certificate> chain) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(chain, "chain");
        if (key.isClosed()) {
            throw new IllegalStateException("The key is closed");
        }
        if (key.type() != SigningKey.Type.RSA) {
            throw new IllegalArgumentException("Only an RSA key signs in the JDK's TLS here, not " + key.type());
        }
        X509Certificate[] certificates = chain.toArray(X509Certificate[]::new);
        if (certificates.length == 0) {
            throw new IllegalArgumentException("The chain is empty");
        }
        for (X509Certificate certificate : certificates) {
            Objects.requireNonNull(certificate, "a certificate in the chain");
        }
        if (!certificates[0].getPublicKey().equals(key.publicKey())) {
            throw new IllegalArgumentException("The chain's first certificate is not the key's");
        }
        return new ClientKeyManager(new OpenSslRsaKey(key), certificates);
    }

    /** Whether the chain goes to a server that asks for {@code keyTypes} from {@code issuers}. */
    private boolean offered(String[] keyTypes, Principal[] issuers) {
        if (key.isDestroyed() || keyTypes == null || !Arrays.asList(keyTypes).contains(KEY_TYPE)) {
            return false;
        }
        if (issuers == null || issuers.length == 0) {
            return true;
        }
        Set<X500Principal> wanted = new HashSet<>();
        for (Principal issuer : issuers) {
            X500Principal name = x500(issuer);
            if (name != null) {
                wanted.add(name);
            }
        }
        for (X509Certificate certificate : chain) {
            if (wanted.contains(certificate.getIssuerX500Principal())) {
                return true;
            }
        }
        return false;
    }

    /** The issuer as an X.500 name, which compares by its canonical form, or {@code null} if it is not one. */
    private static X500Principal x500(Principal principal) {
        if (principal == null || principal instanceof X500Principal) {
            return (X500Principal) principal;
        }
        try {
            return new X500Principal(principal.getName());
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
        return offered(new String[]{keyType}, issuers) ? new String[]{ALIAS} : null;
    }

    @Override
    public String chooseClientAlias(String[] keyTypes, Principal[] issuers,
                                              Socket socket) {
        return offered(keyTypes, issuers) ? ALIAS : null;
    }

    @Override
    public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers,
                                                    SSLEngine engine) {
        return offered(keyTypes, issuers) ? ALIAS : null;
    }

    /** {@return {@code null}: a client's key manager has no server alias} */
    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
        return null;
    }

    /** {@return {@code null}: a client's key manager has no server alias} */
    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
        return null;
    }

    /** {@return {@code null}: a client's key manager has no server alias} */
    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers,
                                                    SSLEngine engine) {
        return null;
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
        return ALIAS.equals(alias) ? chain.clone() : null;
    }

    /**
     * The private key for JSSE: a handle on the key in OpenSSL, with no encoding.
     *
     * @param alias the alias this key manager chose
     * @return the key, or {@code null} for another alias
     */
    @Override
    public PrivateKey getPrivateKey(String alias) {
        return ALIAS.equals(alias) ? key : null;
    }

    /**
     * Whether the key is closed, by {@link #close()} or by destroying the private key.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return key.isDestroyed();
    }

    /**
     * Closes the key. A connection whose handshake is done keeps working, a handshake that starts after this gets no
     * certificate, and one that had already chosen it fails.
     */
    @Override
    public void close() {
        key.destroy();
    }

    @Override
    public String toString() {
        return "ClientKeyManager[" + chain[0].getSubjectX500Principal().getName() + (isClosed() ? ", closed]" : "]");
    }
}
