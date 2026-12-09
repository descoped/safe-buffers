package io.descoped.safe.tls;

import io.descoped.safe.crypto.SigningKey;
import org.jspecify.annotations.NullUnmarked;

import java.io.NotSerializableException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serial;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;

/**
 * The private key JSSE is given: a handle on a {@link SigningKey}, with no encoding, so that no one can read the key
 * out of it. Its modulus, which is public, tells JSSE the key's size. Destroying it (every {@code PrivateKey} is a
 * {@link javax.security.auth.Destroyable}) closes the signing key. It is not serializable.
 */
@NullUnmarked
final class OpenSslRsaKey implements PrivateKey, RSAKey {

    @Serial
    private static final long serialVersionUID = 1L;

    private final transient SigningKey key;
    private final transient BigInteger modulus;

    OpenSslRsaKey(SigningKey key) {
        this.key = key;
        this.modulus = ((RSAPublicKey) key.publicKey()).getModulus();
    }

    SigningKey signingKey() {
        return key;
    }

    @Override
    public String getAlgorithm() {
        return "RSA";
    }

    /** {@return {@code null}: the key has no encoding outside OpenSSL} */
    @Override
    public String getFormat() {
        return null;
    }

    /** {@return {@code null}: the key is never encoded outside OpenSSL} */
    @Override
    public byte[] getEncoded() {
        return null;
    }

    @Override
    public BigInteger getModulus() {
        return modulus;
    }

    @Override
    public AlgorithmParameterSpec getParams() {
        return null;
    }

    /** Closes the signing key. */
    @Override
    public void destroy() {
        key.close();
    }

    @Override
    public boolean isDestroyed() {
        return key.isClosed();
    }

    @Override
    public String toString() {
        return "OpenSslRsaKey[" + modulus.bitLength() + " bits" + (isDestroyed() ? ", destroyed]" : "]");
    }

    @Serial
    private void writeObject(ObjectOutputStream out) throws NotSerializableException {
        throw new NotSerializableException("A key in OpenSSL is not serialized");
    }

    @Serial
    private void readObject(ObjectInputStream in) throws NotSerializableException {
        throw new NotSerializableException("A key in OpenSSL is not serialized");
    }
}
