package io.descoped.safe.test.support.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.SignatureAlgorithm;
import io.descoped.safe.crypto.SigningKey;

import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * {@link CryptoSubject}'s signing modes: the canary's first 32 bytes become an Ed25519 seed, a P-256 scalar or an
 * ML-DSA-65 seed, and the whole canary a P-384 scalar, written into guarded memory as PKCS#8 DER, PEM or a JWK, read
 * by {@link SigningKey} and used to sign. The key bytes are only ever in guarded memory, written there from the
 * canary's own segment; what is on the heap is public: the public key, the message and the signature, which the JDK
 * verifies.
 */
final class SigningSubject {

    private static final int KEY = 32;
    private static final byte[] MESSAGE = "header.payload".getBytes(StandardCharsets.US_ASCII);
    private static final HexFormat HEX = HexFormat.of();
    /** PrivateKeyInfo of an Ed25519 seed, before the seed. */
    private static final byte[] ED25519 = HEX.parseHex("302e020100300506032b657004220420");
    /** PrivateKeyInfo of a P-256 scalar without its public point (OpenSSL derives it), before the scalar. */
    private static final byte[] EC = HEX.parseHex("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420");
    /** PrivateKeyInfo of a P-384 scalar without its public point, before the scalar. */
    private static final byte[] EC_P384 = HEX.parseHex(
            "304e020100301006072a8648ce3d020106052b81040022043730350201010430");
    private static final int P384_KEY = 48;
    /** PrivateKeyInfo of an ML-DSA-65 seed (RFC 9881's seed form), before the seed. */
    private static final byte[] ML_DSA_65 = HEX.parseHex("3034020100300b060960864801650304031204228020");
    private static final int ML_DSA_65_PUBLIC_KEY = 1952;
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private SigningSubject() {
    }

    static boolean sign(SecretMemory memory, Secret canary, String mode) throws GeneralSecurityException {
        if (mode.endsWith("ml-dsa")) {
            return mlDsa(memory, canary, mode.equals("sign-jwk-ml-dsa"));
        }
        if (mode.endsWith("ec384")) {
            return ecP384(memory, canary, mode.equals("sign-jwk-ec384"));
        }
        boolean ed25519 = mode.equals("sign-ed25519") || mode.equals("sign-jwk-ed25519");
        byte[] prefix = ed25519 ? ED25519 : EC;
        try (Secret pkcs8 = memory.allocate(prefix.length + KEY, out -> {
            MemorySegment.copy(MemorySegment.ofArray(prefix), 0, out, 0, prefix.length);
            copyKey(canary, out, prefix.length, KEY);
        })) {
            return switch (mode) {
                case "sign-ed25519" -> signWith(pkcs8, SignatureAlgorithm.EDDSA);
                case "sign-ec" -> signWith(pkcs8, SignatureAlgorithm.ES256);
                case "sign-pem" -> {
                    try (Secret pem = pem(memory, pkcs8)) {
                        yield signWith(pem, SignatureAlgorithm.ES256);
                    }
                }
                default -> {
                    PublicKey publicKey;
                    try (SigningKey key = SigningKey.fromPkcs8(pkcs8)) {
                        publicKey = key.publicKey();
                    }
                    String head = ed25519
                            ? "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + ed25519X(publicKey) + "\",\"d\":\""
                            : ecHead("P-256", publicKey, KEY);
                    try (Secret jwk = jwk(memory, canary, head, KEY)) {
                        yield signWith(jwk, ed25519 ? SignatureAlgorithm.EDDSA : SignatureAlgorithm.ES256);
                    }
                }
            };
        }
    }

    /**
     * The canary's first 32 bytes as an ML-DSA-65 seed, in RFC 9881's PKCS#8 or in RFC 9964's AKP JWK, whose public
     * {@code pub} is the key's own.
     */
    private static boolean mlDsa(SecretMemory memory, Secret canary, boolean jwk) throws GeneralSecurityException {
        try (Secret pkcs8 = memory.allocate(ML_DSA_65.length + KEY, out -> {
            MemorySegment.copy(MemorySegment.ofArray(ML_DSA_65), 0, out, 0, ML_DSA_65.length);
            copyKey(canary, out, ML_DSA_65.length, KEY);
        })) {
            if (!jwk) {
                return signWith(pkcs8, SignatureAlgorithm.ML_DSA_65);
            }
            byte[] encoded;
            try (SigningKey key = SigningKey.fromPkcs8(pkcs8)) {
                encoded = key.publicKey().getEncoded();
            }
            String pub = B64URL.encodeToString(Arrays.copyOfRange(encoded, encoded.length - ML_DSA_65_PUBLIC_KEY,
                    encoded.length));
            try (Secret text = jwk(memory, canary, "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + pub
                    + "\",\"priv\":\"", KEY)) {
                return signWith(text, SignatureAlgorithm.ML_DSA_65);
            }
        }
    }

    /**
     * The whole canary, 48 ASCII bytes, as a P-384 scalar (below the curve's order, since its top byte is below 0x80),
     * in PKCS#8 or in a JWK whose public {@code x} and {@code y} are the key's own.
     */
    private static boolean ecP384(SecretMemory memory, Secret canary, boolean jwk) throws GeneralSecurityException {
        try (Secret pkcs8 = memory.allocate(EC_P384.length + P384_KEY, out -> {
            MemorySegment.copy(MemorySegment.ofArray(EC_P384), 0, out, 0, EC_P384.length);
            copyKey(canary, out, EC_P384.length, P384_KEY);
        })) {
            if (!jwk) {
                return signWith(pkcs8, SignatureAlgorithm.ES384);
            }
            PublicKey publicKey;
            try (SigningKey key = SigningKey.fromPkcs8(pkcs8)) {
                publicKey = key.publicKey();
            }
            try (Secret text = jwk(memory, canary, ecHead("P-384", publicKey, P384_KEY), P384_KEY)) {
                return signWith(text, SignatureAlgorithm.ES384);
            }
        }
    }

    /** Reads {@code text} as {@link SigningKey} does for {@code algorithm}, signs, and verifies with the JDK. */
    static boolean signWith(Secret text, SignatureAlgorithm algorithm) throws GeneralSecurityException {
        boolean jwk = text.withSegment(s -> s.get(JAVA_BYTE, 0) == '{');
        try (SigningKey key = jwk ? SigningKey.fromJwk(text) : SigningKey.fromPkcs8(text)) {
            byte[] signature = key.sign(algorithm, MemorySegment.ofArray(MESSAGE));
            Signature verifier = switch (algorithm) {
                case PS256 -> {
                    Signature pss = Signature.getInstance("RSASSA-PSS");
                    pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    yield pss;
                }
                case RS256 -> Signature.getInstance("SHA256withRSA");
                case ES256 -> Signature.getInstance("SHA256withECDSAinP1363Format");
                case ES384 -> Signature.getInstance("SHA384withECDSAinP1363Format");
                case EDDSA -> Signature.getInstance("Ed25519");
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> Signature.getInstance("ML-DSA");
            };
            verifier.initVerify(key.publicKey());
            verifier.update(MESSAGE);
            return verifier.verify(signature);
        }
    }

    private static void copyKey(Secret canary, MemorySegment out, long at, int length) {
        canary.withSegment(s -> {
            MemorySegment.copy(s, 0, out, at, length);
            return null;
        });
    }

    /** The PKCS#8 as PEM, encoded native to native, in lines of 64. */
    private static Secret pem(SecretMemory memory, Secret pkcs8) {
        byte[] begin = "-----BEGIN PRIVATE KEY-----\n".getBytes(StandardCharsets.US_ASCII);
        byte[] end = "\n-----END PRIVATE KEY-----\n".getBytes(StandardCharsets.US_ASCII);
        long encoded = (pkcs8.length() + 2) / 3 * 4;
        long breaks = (encoded - 1) / 64;
        return memory.allocate(begin.length + encoded + breaks + end.length, out -> pkcs8.withSegment(der -> {
            MemorySegment.copy(MemorySegment.ofArray(begin), 0, out, 0, begin.length);
            MemorySegment body = out.asSlice(begin.length, encoded + breaks);
            long written = 0;
            long line = 0;
            for (long i = 0; i < der.byteSize(); i += 3) {
                long n = Math.min(3, der.byteSize() - i);
                for (int k = 0; k < 4; k++) {
                    if (line == 64) {
                        body.set(JAVA_BYTE, written++, (byte) '\n');
                        line = 0;
                    }
                    body.set(JAVA_BYTE, written++, k <= n ? sextet(der, i, n, k, false) : (byte) '=');
                    line++;
                }
            }
            MemorySegment.copy(MemorySegment.ofArray(end), 0, out, begin.length + encoded + breaks, end.length);
            return null;
        }));
    }

    /**
     * {@code head} (public), the canary's first {@code length} bytes, the key, as unpadded Base64url (native to
     * native), and {@code "}}.
     */
    private static Secret jwk(SecretMemory memory, Secret canary, String head, int length) {
        byte[] start = head.getBytes(StandardCharsets.US_ASCII);
        byte[] close = "\"}".getBytes(StandardCharsets.US_ASCII);
        long encoded = (length * 4L + 2) / 3;
        return memory.allocate(start.length + encoded + close.length, out -> canary.withSegment(s -> {
            MemorySegment.copy(MemorySegment.ofArray(start), 0, out, 0, start.length);
            MemorySegment key = s.asSlice(0, length);
            long written = start.length;
            for (long i = 0; i < length; i += 3) {
                long n = Math.min(3, length - i);
                for (int k = 0; k <= n; k++) {
                    out.set(JAVA_BYTE, written++, sextet(key, i, n, k, true));
                }
            }
            MemorySegment.copy(MemorySegment.ofArray(close), 0, out, written, close.length);
            return null;
        }));
    }

    /** Character {@code k} of the group of {@code n} bytes at {@code i}: test code, so a table is fine. */
    private static byte sextet(MemorySegment in, long i, long n, int k, boolean urlSafe) {
        String table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" + (urlSafe ? "-_" : "+/");
        int bits = 0;
        for (int j = 0; j < 3; j++) {
            bits = bits << 8 | (j < n ? in.get(JAVA_BYTE, i + j) & 0xFF : 0);
        }
        return (byte) table.charAt(bits >>> 18 - 6 * k & 0x3F);
    }

    private static String ed25519X(PublicKey publicKey) {
        byte[] encoded = publicKey.getEncoded();
        return B64URL.encodeToString(Arrays.copyOfRange(encoded, encoded.length - KEY, encoded.length));
    }

    /** A coordinate as JOSE writes it: {@code size} bytes, big-endian, unpadded Base64url. Public. */
    private static String fixed(BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        byte[] out = new byte[size];
        int length = Math.min(bytes.length, size);
        System.arraycopy(bytes, bytes.length - length, out, size - length, length);
        return B64URL.encodeToString(out);
    }

    /** An EC JWK's public members, before {@code d}: {@code crv}, and {@code x} and {@code y} of {@code size} bytes. */
    private static String ecHead(String crv, PublicKey publicKey, int size) {
        ECPublicKey ec = (ECPublicKey) publicKey;
        return "{\"kty\":\"EC\",\"crv\":\"" + crv + "\",\"x\":\"" + fixed(ec.getW().getAffineX(), size) + "\",\"y\":\""
                + fixed(ec.getW().getAffineY(), size) + "\",\"d\":\"";
    }
}
