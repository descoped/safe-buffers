package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Capability;
import io.descoped.safe.crypto.SignatureAlgorithm;
import io.descoped.safe.crypto.SigningKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ML-DSA {@link SigningKey}s (FIPS 204): the keys of RFC 9881 in each of its three forms and RFC 9964's AKP JWKs,
 * every signature verified by the JDK, and every refusal. Where the platform lacks {@link Capability#ML_DSA} (OpenSSL
 * before 3.5), what is tested is that every way to an ML-DSA key is refused, with the capability's reason.
 */
class MlDsaTest {

    private static final byte[] MESSAGE = "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJ0ZXN0In0"
            .getBytes(StandardCharsets.US_ASCII);
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final HexFormat HEX = HexFormat.of();
    /** RFC 9881's ML-DSA-PrivateKey in the seed form, before the seed; the OID's last byte is formatted in. */
    private static final String SEED_PKCS8 = "3034020100300b06096086480165030403%02x04228020";

    private SecretMemory memory;

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
    }

    @AfterEach
    void close() {
        memory.close();
    }

    private static void assumeMlDsa() {
        Assumptions.assumeTrue(Capability.ML_DSA.isAvailable(), "the platform has no ML-DSA (OpenSSL 3.5 or later)");
    }

    private static int oidLast(SigningKey.Type type) {
        return switch (type) {
            case ML_DSA_44 -> 0x11;
            case ML_DSA_65 -> 0x12;
            case ML_DSA_87 -> 0x13;
            default -> throw new IllegalArgumentException(type.name());
        };
    }

    private static int publicKeyLength(SigningKey.Type type) {
        return switch (type) {
            case ML_DSA_44 -> 1312;
            case ML_DSA_65 -> 1952;
            case ML_DSA_87 -> 2592;
            default -> throw new IllegalArgumentException(type.name());
        };
    }

    private static int signatureLength(SigningKey.Type type) {
        return switch (type) {
            case ML_DSA_44 -> 2420;
            case ML_DSA_65 -> 3309;
            case ML_DSA_87 -> 4627;
            default -> throw new IllegalArgumentException(type.name());
        };
    }

    private static SignatureAlgorithm algorithm(SigningKey.Type type) {
        return type.algorithms().getFirst();
    }

    /** RFC 9881's key in the seed form, for {@code seed}. */
    private static byte[] seedPkcs8(SigningKey.Type type, byte[] seed) {
        byte[] prefix = HEX.parseHex(SEED_PKCS8.formatted(oidLast(type)));
        byte[] out = Arrays.copyOf(prefix, prefix.length + seed.length);
        System.arraycopy(seed, 0, out, prefix.length, seed.length);
        return out;
    }

    private SigningKey pkcs8(byte[] encoded) {
        try (Secret secret = memory.fromBytes(encoded)) {
            return SigningKey.fromPkcs8(secret);
        }
    }

    private SigningKey jwk(String json) {
        try (Secret secret = memory.fromBytes(json.getBytes(StandardCharsets.UTF_8))) {
            return SigningKey.fromJwk(secret);
        }
    }

    /** An RFC 9881 example key (Appendix C), as PEM, from the test's resources. */
    private SigningKey rfc9881(String name) throws IOException {
        try (InputStream in = MlDsaTest.class.getResourceAsStream("rfc9881/" + name + ".pem")) {
            if (in == null) {
                throw new IOException("no resource " + name);
            }
            return pkcs8(in.readAllBytes());
        }
    }

    /** Reads and closes a key, for a test that expects the reading to be refused. */
    private void readPkcs8(byte[] encoded) {
        pkcs8(encoded).close();
    }

    private void readJwk(String json) {
        jwk(json).close();
    }

    private void readRfc9881(String name) throws IOException {
        rfc9881(name).close();
    }

    private static boolean verify(PublicKey key, byte[] message, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
    }

    /** The raw public key (FIPS 204's pkEncode), the end of the SubjectPublicKeyInfo. */
    private static byte[] raw(PublicKey key, SigningKey.Type type) {
        byte[] spki = key.getEncoded();
        return Arrays.copyOfRange(spki, spki.length - publicKeyLength(type), spki.length);
    }

    // ------------------------------------------------------------------------------------------------ Known answers

    /**
     * RFC 9964, Appendix A.1: the all-zero seed's public key, by its SHA-256, read as PKCS#8 and as the RFC's AKP JWK,
     * which signs with its {@code alg} only.
     */
    @ParameterizedTest
    @EnumSource(value = SigningKey.Type.class, names = {"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void theAllZeroSeedGivesRfc9964sPublicKey(SigningKey.Type type) throws GeneralSecurityException {
        assumeMlDsa();
        String expected = switch (type) {
            case ML_DSA_44 -> "eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1";
            case ML_DSA_65 -> "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911";
            default -> "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa";
        };
        byte[] pub;
        try (SigningKey key = pkcs8(seedPkcs8(type, new byte[32]))) {
            assertEquals(type, key.type());
            assertEquals("ML-DSA", key.publicKey().getAlgorithm());
            pub = raw(key.publicKey(), type);
            assertEquals(expected, HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(pub)));
        }
        String alg = algorithm(type).joseName();
        try (SigningKey key = jwk("{\"kty\":\"AKP\",\"alg\":\"" + alg + "\",\"pub\":\"" + B64URL.encodeToString(pub)
                + "\",\"priv\":\"" + B64URL.encodeToString(new byte[32]) + "\"}")) {
            assertEquals(type, key.type());
            assertEquals(List.of(algorithm(type)), key.algorithms());
            assertArrayEquals(pub, raw(key.publicKey(), type));
            assertTrue(verify(key.publicKey(), MESSAGE, key.sign(algorithm(type), MemorySegment.ofArray(MESSAGE))));
        }
    }

    /** RFC 9881, Appendix C.1: each key in its seed, expanded and both forms is the same key, and signs. */
    @ParameterizedTest
    @ValueSource(strings = {"44", "65", "87"})
    void everyRfc9881FormIsReadAsTheSameKey(String set) throws Exception {
        assumeMlDsa();
        PublicKey first = null;
        for (String form : List.of("seed", "expanded", "both")) {
            try (SigningKey key = rfc9881("ml-dsa-" + set + "-" + form)) {
                assertEquals("ML_DSA_" + set, key.type().name());
                if (first == null) {
                    first = key.publicKey();
                } else {
                    assertEquals(first, key.publicKey(), form);
                }
                byte[] signature = key.sign(algorithm(key.type()), MemorySegment.ofArray(MESSAGE));
                assertTrue(verify(key.publicKey(), MESSAGE, signature), form);
            }
        }
    }

    /** RFC 9881, Appendix C.4: keys whose seed and expanded key, or whose parts, do not agree are refused. */
    @ParameterizedTest
    @ValueSource(strings = {"inconsistent-1", "inconsistent-2", "inconsistent-3"})
    void inconsistentKeysAreRefused(String name) {
        assumeMlDsa();
        assertThrows(IllegalArgumentException.class, () -> readRfc9881(name));
    }

    // ------------------------------------------------------------------------------------------------ Signing

    /**
     * A generated key signs with its own parameter set; the signature is the set's size, the JDK verifies it, a
     * changed message or signature does not, and two signatures differ (ML-DSA's hedged signing).
     */
    @ParameterizedTest
    @EnumSource(value = SigningKey.Type.class, names = {"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void generatedKeysSignAndVerify(SigningKey.Type type) throws GeneralSecurityException {
        assumeMlDsa();
        try (SigningKey key = SigningKey.generate(type); SigningKey other = SigningKey.generate(type);
             Arena arena = Arena.ofConfined()) {
            assertEquals(type, key.type());
            assertNotEquals(key.publicKey(), other.publicKey());
            byte[] signature = key.sign(algorithm(type), MemorySegment.ofArray(MESSAGE));
            assertEquals(signatureLength(type), signature.length);
            assertTrue(verify(key.publicKey(), MESSAGE, signature));
            byte[] again = key.sign(algorithm(type), arena.allocateFrom(ValueLayout.JAVA_BYTE, MESSAGE));
            assertFalse(Arrays.equals(signature, again));
            assertTrue(verify(key.publicKey(), MESSAGE, again));
            assertFalse(verify(other.publicKey(), MESSAGE, signature));
            byte[] changed = MESSAGE.clone();
            changed[0] ^= 1;
            assertFalse(verify(key.publicKey(), changed, signature));
            signature[100] ^= 1;
            assertFalse(verify(key.publicKey(), MESSAGE, signature));
            byte[] empty = key.sign(algorithm(type), MemorySegment.ofArray(new byte[0]));
            assertTrue(verify(key.publicKey(), new byte[0], empty));
        }
    }

    /** A key the JDK generated, as the JDK writes it (PKCS#8, RFC 9881's seed form), is the JDK's key. */
    @ParameterizedTest
    @EnumSource(value = SigningKey.Type.class, names = {"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void aJdkKeyIsRead(SigningKey.Type type) throws GeneralSecurityException {
        assumeMlDsa();
        KeyPair pair = KeyPairGenerator.getInstance(algorithm(type).joseName()).generateKeyPair();
        try (SigningKey key = pkcs8(pair.getPrivate().getEncoded())) {
            assertEquals(type, key.type());
            assertEquals(pair.getPublic(), key.publicKey());
            assertTrue(verify(pair.getPublic(), MESSAGE, key.sign(algorithm(type), MemorySegment.ofArray(MESSAGE))));
        }
    }

    @Test
    void aKeySignsOnlyWithItsParameterSet() {
        assumeMlDsa();
        MemorySegment message = MemorySegment.ofArray(MESSAGE);
        try (SigningKey key = SigningKey.generate(SigningKey.Type.ML_DSA_65)) {
            assertEquals(List.of(SignatureAlgorithm.ML_DSA_65), key.algorithms());
            assertEquals("This ML_DSA_65 key signs with [ML_DSA_65], not ML_DSA_44",
                    assertThrows(IllegalArgumentException.class,
                            () -> key.sign(SignatureAlgorithm.ML_DSA_44, message)).getMessage());
            assertThrows(IllegalArgumentException.class, () -> key.sign(SignatureAlgorithm.EDDSA, message));
        }
    }

    @Test
    void joseNamesAreRfc9964s() {
        assertEquals("ML-DSA-44", SignatureAlgorithm.ML_DSA_44.joseName());
        assertEquals("ML-DSA-65", SignatureAlgorithm.ML_DSA_65.joseName());
        assertEquals("ML-DSA-87", SignatureAlgorithm.ML_DSA_87.joseName());
        assertEquals(SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.fromJose("ML-DSA-65").orElseThrow());
    }

    // ------------------------------------------------------------------------------------------------ AKP JWK

    private Map<String, String> akp(SigningKey.Type type, byte[] seed) {
        byte[] pub;
        try (SigningKey key = pkcs8(seedPkcs8(type, seed))) {
            pub = raw(key.publicKey(), type);
        }
        Map<String, String> members = new LinkedHashMap<>();
        members.put("kty", "AKP");
        members.put("alg", algorithm(type).joseName());
        members.put("pub", B64URL.encodeToString(pub));
        members.put("priv", B64URL.encodeToString(seed));
        return members;
    }

    private static String json(Map<String, String> members) {
        StringBuilder json = new StringBuilder("{");
        members.forEach((name, value) -> json.append(json.length() > 1 ? "," : "").append('"').append(name)
                .append("\":\"").append(value).append('"'));
        return json.append('}').toString();
    }

    private static Map<String, String> with(Map<String, String> members, String name, String value) {
        Map<String, String> changed = new LinkedHashMap<>(members);
        changed.put(name, value);
        return changed;
    }

    private static Map<String, String> without(Map<String, String> members, String name) {
        Map<String, String> changed = new LinkedHashMap<>(members);
        changed.remove(name);
        return changed;
    }

    /** The refusal's message, which must hold no piece of the JWK's {@code priv}. */
    private String refusal(Map<String, String> members) {
        String json = json(members);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> readJwk(json));
        String priv = members.get("priv");
        if (priv != null && priv.length() >= 12) {
            assertFalse(e.getMessage().contains(priv.substring(0, 12)), e.getMessage());
        }
        return e.getMessage();
    }

    @Test
    void malformedAkpJwksAreRefused() {
        assumeMlDsa();
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 0x5A);
        Map<String, String> good = akp(SigningKey.Type.ML_DSA_44, seed);
        try (SigningKey key = jwk(json(good))) {
            assertEquals(SigningKey.Type.ML_DSA_44, key.type());
        }
        assertEquals("The JWK has no alg", refusal(without(good, "alg")));
        assertEquals("The JWK's alg is not one of [ML-DSA-44, ML-DSA-65, ML-DSA-87]",
                refusal(with(good, "alg", "EdDSA")));
        assertEquals("The JWK has no pub", refusal(without(good, "pub")));
        assertEquals("The JWK has no priv", refusal(without(good, "priv")));
        assertEquals("The JWK's priv is 32 bytes, not 64",
                refusal(with(good, "priv", B64URL.encodeToString(new byte[64]))));
        byte[] otherSeed = seed.clone();
        otherSeed[0] ^= 1;
        String otherPub = akp(SigningKey.Type.ML_DSA_44, otherSeed).get("pub");
        assertEquals("The JWK's pub is not the public key of its priv", refusal(with(good, "pub", otherPub)));
        // The same seed under another parameter set is another key, whose public key is not this pub
        assertEquals("The JWK's pub is not the public key of its priv", refusal(with(good, "alg", "ML-DSA-65")));
        for (String member : List.of("d", "x", "y", "crv", "n", "e")) {
            assertEquals("The JWK's kty is AKP, but it has " + member, refusal(with(good, member, "AAAA")));
        }
    }

    // ------------------------------------------------------------------------------------------------ The platform

    /**
     * Where the platform lacks ML-DSA, every way to a key, generated, PKCS#8 or a JWK, of every parameter set, is
     * refused with the capability's reason, although OpenSSL before 3.5 does not know such a key at all.
     */
    @Test
    void everyWayToAKeyIsRefusedWhereThePlatformLacksIt() {
        Assumptions.assumeFalse(Capability.ML_DSA.isAvailable(), "the platform has ML-DSA");
        String reason = assertThrows(SafeBuffersException.class, () -> Capability.require(Capability.ML_DSA))
                .getMessage();
        assertTrue(reason.startsWith("ML-DSA signing"), reason);
        assertEquals(reason, assertThrows(SafeBuffersException.class,
                () -> SigningKey.generate(SigningKey.Type.ML_DSA_65)).getMessage());
        for (SigningKey.Type type : List.of(SigningKey.Type.ML_DSA_44, SigningKey.Type.ML_DSA_65,
                SigningKey.Type.ML_DSA_87)) {
            // OpenSSL before 3.5 does not know the key at all: the refusal still says why
            byte[] pkcs8 = seedPkcs8(type, new byte[32]);
            assertEquals(reason, assertThrows(SafeBuffersException.class, () -> readPkcs8(pkcs8)).getMessage());
            String jwk = "{\"kty\":\"AKP\",\"alg\":\"" + algorithm(type).joseName() + "\",\"pub\":\"AAAA\",\"priv\":\""
                    + B64URL.encodeToString(new byte[32]) + "\"}";
            assertEquals(reason, assertThrows(SafeBuffersException.class, () -> readJwk(jwk)).getMessage());
        }
    }
}
