package io.descoped.safe.tls;

import io.descoped.safe.crypto.SignatureAlgorithm;
import org.jspecify.annotations.Nullable;

import java.io.ByteArrayOutputStream;
import java.io.Serial;
import java.lang.foreign.MemorySegment;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.List;
import java.util.Map;

/**
 * The JCA provider through which the JDK's TLS (JSSE: {@code SSLSocket}, {@code SSLEngine}, {@code HttpClient}) signs
 * with a {@link io.descoped.safe.crypto.SigningKey} for mutual TLS, so that the client's private key stays in
 * OpenSSL. JSSE looks a signature up by name, in the providers installed in the process: {@link #install()} adds this
 * one, once; the library never installs it on its own.
 *
 * <p>It signs with the private keys of a {@link ClientKeyManager} only, and refuses every other key, so installing it
 * changes nothing for any other signature in the process. It offers {@code RSASSA-PSS} with SHA-256, MGF1 with
 * SHA-256 and a 32-byte salt (TLS's {@code rsa_pss_rsae_sha256}, as {@link SignatureAlgorithm#PS256}), and
 * {@code SHA256withRSA} (TLS 1.2's {@code rsa_pkcs1_sha256}, as {@link SignatureAlgorithm#RS256}). Other PSS
 * parameters, such as SHA-384, are refused in {@code setParameter}; JSSE then takes the next scheme the server lists.
 * A server that offers none of these two schemes for RSA cannot be reached with such a key.
 *
 * <p>What stays off the heap is the private key only: the handshake and traffic secrets of a JSSE session are JSSE's,
 * on the Java heap. For TLS whose secrets stay in native memory too, use {@link TlsSession}.
 */
public final class SigningKeyProvider extends Provider {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The provider's name, as {@link Security#getProvider(String)} takes it. */
    public static final String NAME = "SafeBuffers";

    private static final SigningKeyProvider INSTANCE = new SigningKeyProvider();
    private static final String PSS = "RSASSA-PSS";
    private static final String PKCS1 = "SHA256withRSA";
    private static final String SHA_256 = "SHA-256";
    private static final int SALT = 32;

    private SigningKeyProvider() {
        super(NAME, "1", "Signatures with keys held in OpenSSL, for the JDK's TLS");
        Map<String, String> attributes = Map.of("SupportedKeyClasses", OpenSslRsaKey.class.getName());
        putService(new SignatureService(this, PSS, List.of("PSS", "1.2.840.113549.1.1.10"), attributes,
                SignatureAlgorithm.PS256));
        putService(new SignatureService(this, PKCS1, List.of("SHA256WithRSA", "1.2.840.113549.1.1.11"), attributes,
                SignatureAlgorithm.RS256));
    }

    /**
     * The provider, one per process.
     *
     * @return the provider
     */
    public static SigningKeyProvider get() {
        return INSTANCE;
    }

    /**
     * Installs the provider, at the end of the list, unless it is installed already. Safe to call any number of times
     * from any thread.
     *
     * @return whether this call installed it
     */
    public static synchronized boolean install() {
        return Security.getProvider(NAME) == null && Security.addProvider(INSTANCE) != -1;
    }

    /** A service that makes its signature itself, and takes only this library's keys. */
    private static final class SignatureService extends Service {

        private final SignatureAlgorithm algorithm;

        SignatureService(Provider provider, String name, List<String> aliases, Map<String, String> attributes,
                         SignatureAlgorithm algorithm) {
            super(provider, "Signature", name, Spi.class.getName(), aliases, attributes);
            this.algorithm = algorithm;
        }

        @Override
        public Object newInstance(@Nullable Object constructorParameter) throws NoSuchAlgorithmException {
            if (constructorParameter != null) {
                throw new InvalidParameterException("A signature takes no constructor parameter");
            }
            return new Spi(algorithm);
        }

        @Override
        public boolean supportsParameter(@Nullable Object parameter) {
            return parameter instanceof OpenSslRsaKey;
        }
    }

    /**
     * One signature: the data is gathered (in TLS it is the handshake's, not secret) and signed in one call, by the
     * key in OpenSSL.
     */
    private static final class Spi extends SignatureSpi {

        private final SignatureAlgorithm algorithm;
        private final ByteArrayOutputStream data = new ByteArrayOutputStream();
        private @Nullable OpenSslRsaKey key;
        private boolean parameters;

        Spi(SignatureAlgorithm algorithm) {
            this.algorithm = algorithm;
        }

        @Override
        protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
            if (!(privateKey instanceof OpenSslRsaKey opaque)) {
                throw new InvalidKeyException("Only a ClientKeyManager's key signs here");
            }
            if (opaque.isDestroyed()) {
                throw new InvalidKeyException("The key is closed");
            }
            if (!opaque.signingKey().algorithms().contains(algorithm)) {
                throw new InvalidKeyException("The key does not sign with " + algorithm);
            }
            key = opaque;
            data.reset();
        }

        @Override
        protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
            throw new InvalidKeyException("This provider signs only; the JDK's verifies");
        }

        @Override
        protected void engineSetParameter(AlgorithmParameterSpec spec) throws InvalidAlgorithmParameterException {
            if (algorithm != SignatureAlgorithm.PS256) {
                throw new InvalidAlgorithmParameterException(PKCS1 + " takes no parameters");
            }
            if (!(spec instanceof PSSParameterSpec pss) || !SHA_256.equals(pss.getDigestAlgorithm())
                    || !"MGF1".equalsIgnoreCase(pss.getMGFAlgorithm())
                    || !(pss.getMGFParameters() instanceof MGF1ParameterSpec mgf)
                    || !SHA_256.equals(mgf.getDigestAlgorithm())
                    || pss.getSaltLength() != SALT || pss.getTrailerField() != PSSParameterSpec.TRAILER_FIELD_BC) {
                throw new InvalidAlgorithmParameterException("Only RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a"
                        + " 32-byte salt signs here");
            }
            parameters = true;
        }

        @Override
        protected void engineUpdate(byte b) {
            data.write(b);
        }

        @Override
        protected void engineUpdate(byte[] b, int off, int len) {
            data.write(b, off, len);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            OpenSslRsaKey signer = key;
            if (signer == null) {
                throw new SignatureException("Not initialised for signing");
            }
            if (algorithm == SignatureAlgorithm.PS256 && !parameters) {
                throw new SignatureException("RSASSA-PSS needs its parameters set first");
            }
            byte[] message = data.toByteArray();
            data.reset();
            try {
                return signer.signingKey().sign(algorithm, MemorySegment.ofArray(message));
            } catch (IllegalStateException e) {
                throw new SignatureException("The key is closed", e);
            } catch (RuntimeException e) {
                // OpenSSL failed (SafeBuffersException); its message holds no key bytes
                throw new SignatureException("The key in OpenSSL did not sign: " + e.getMessage(), e);
            }
        }

        @Override
        protected boolean engineVerify(byte[] signature) throws SignatureException {
            throw new SignatureException("This provider signs only");
        }

        /**
         * Refuses: there are no such parameters.
         *
         * @deprecated as {@link SignatureSpi}'s own, which every provider still implements
         */
        @Override
        @Deprecated(since = "1.2")
        @SuppressWarnings("java:S1133") // SignatureSpi's abstract method, to implement while the JDK has it
        protected void engineSetParameter(String param, Object value) {
            throw new InvalidParameterException("No such parameter");
        }

        /**
         * Refuses: there are no such parameters.
         *
         * @deprecated as {@link SignatureSpi}'s own, which every provider still implements
         */
        @Override
        @Deprecated(since = "1.2")
        @SuppressWarnings("java:S1133") // SignatureSpi's abstract method, to implement while the JDK has it
        protected Object engineGetParameter(String param) {
            throw new InvalidParameterException("No such parameter");
        }
    }
}
