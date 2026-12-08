package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.crypto.SignatureAlgorithm;
import io.descoped.safe.crypto.SigningKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link SigningKey}: every signature verified by the JDK, Ed25519's compared byte for byte with the JDK's and RFC
 * 8032's, the forms a key is read in, and every refusal, whose message never holds key bytes.
 */
class SigningKeyTest {

    private static final byte[] MESSAGE = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0".getBytes(StandardCharsets.US_ASCII);
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private static KeyPair rsa;
    private static KeyPair ec;
    private static KeyPair ed25519;

    private SecretMemory memory;

    @BeforeAll
    static void keys() throws GeneralSecurityException {
        KeyPairGenerator r = KeyPairGenerator.getInstance("RSA");
        r.initialize(2048);
        rsa = r.generateKeyPair();
        KeyPairGenerator e = KeyPairGenerator.getInstance("EC");
        e.initialize(new ECGenParameterSpec("secp256r1"));
        ec = e.generateKeyPair();
        ed25519 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
    }

    @AfterEach
    void close() {
        memory.close();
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

    private static String pem(byte[] der, String lineBreak, int width) {
        String body = Base64.getMimeEncoder(width, lineBreak.getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        return "-----BEGIN PRIVATE KEY-----" + lineBreak + body + lineBreak + "-----END PRIVATE KEY-----" + lineBreak;
    }

    private static boolean verify(String algorithm, PublicKey key, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(algorithm);
        if (algorithm.equals("RSASSA-PSS")) {
            verifier.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        }
        verifier.initVerify(key);
        verifier.update(MESSAGE);
        return verifier.verify(signature);
    }

    private static byte[] sign(SigningKey key, SignatureAlgorithm algorithm, boolean nativeMessage) {
        if (!nativeMessage) {
            return key.sign(algorithm, MemorySegment.ofArray(MESSAGE));
        }
        try (Arena arena = Arena.ofConfined()) {
            return key.sign(algorithm, arena.allocateFrom(java.lang.foreign.ValueLayout.JAVA_BYTE, MESSAGE));
        }
    }

    // ------------------------------------------------------------------------------------------------ Known answers

    /** RFC 8032, section 7.1, test 1: the empty message. */
    @Test
    void ed25519MatchesRfc8032() {
        HexFormat hex = HexFormat.of();
        byte[] pkcs8 = hex.parseHex("302e020100300506032b657004220420"
                + "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        try (SigningKey key = pkcs8(pkcs8)) {
            assertEquals(SigningKey.Type.ED25519, key.type());
            assertArrayEquals(hex.parseHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                            + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
                    key.sign(SignatureAlgorithm.EDDSA, MemorySegment.ofArray(new byte[0])));
            byte[] encoded = key.publicKey().getEncoded();
            assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                    hex.formatHex(Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length)));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void ed25519SignsAsTheJdkDoes(boolean nativeMessage) throws GeneralSecurityException {
        Signature jdk = Signature.getInstance("Ed25519");
        jdk.initSign(ed25519.getPrivate());
        jdk.update(MESSAGE);
        try (SigningKey key = pkcs8(ed25519.getPrivate().getEncoded())) {
            assertArrayEquals(jdk.sign(), sign(key, SignatureAlgorithm.EDDSA, nativeMessage));
            assertEquals(ed25519.getPublic(), key.publicKey());
        }
    }

    /** Many signatures, so that r or s with leading zero bytes, and DER's sign byte, are met too. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void es256IsJoseRAndSAndVerifies(boolean nativeMessage) throws GeneralSecurityException {
        try (SigningKey key = pkcs8(ec.getPrivate().getEncoded())) {
            assertEquals(SigningKey.Type.EC_P256, key.type());
            assertEquals(ec.getPublic(), key.publicKey());
            for (int i = 0; i < 300; i++) {
                byte[] signature = sign(key, SignatureAlgorithm.ES256, nativeMessage);
                assertEquals(64, signature.length);
                assertTrue(verify("SHA256withECDSAinP1363Format", ec.getPublic(), signature));
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void ps256Verifies(boolean nativeMessage) throws GeneralSecurityException {
        try (SigningKey key = pkcs8(rsa.getPrivate().getEncoded())) {
            assertEquals(SigningKey.Type.RSA, key.type());
            assertEquals(rsa.getPublic(), key.publicKey());
            byte[] first = sign(key, SignatureAlgorithm.PS256, nativeMessage);
            assertEquals(256, first.length);
            assertTrue(verify("RSASSA-PSS", rsa.getPublic(), first));
            assertFalse(Arrays.equals(first, sign(key, SignatureAlgorithm.PS256, nativeMessage)), "PSS is randomised");
        }
    }

    @Test
    void anEmptyMessageSigns() throws GeneralSecurityException {
        try (SigningKey key = pkcs8(ec.getPrivate().getEncoded())) {
            byte[] signature = key.sign(SignatureAlgorithm.ES256, MemorySegment.ofArray(new byte[0]));
            Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
            verifier.initVerify(ec.getPublic());
            assertTrue(verifier.verify(signature));
        }
    }

    // ------------------------------------------------------------------------------------------------ PEM

    @ParameterizedTest
    @ValueSource(strings = {"\n", "\r\n"})
    void pemIsRead(String lineBreak) throws GeneralSecurityException {
        for (int width : new int[]{64, 76}) {
            String text = "Bag Attributes" + lineBreak + "    localKeyID: 01 02 03" + lineBreak
                    + pem(ec.getPrivate().getEncoded(), lineBreak, width) + "trailing text" + lineBreak;
            try (SigningKey key = pkcs8(text.getBytes(StandardCharsets.US_ASCII))) {
                assertTrue(verify("SHA256withECDSAinP1363Format", ec.getPublic(),
                        key.sign(SignatureAlgorithm.ES256, MemorySegment.ofArray(MESSAGE))));
            }
        }
    }

    @Test
    void otherPemFormsAreRefusedWithTheWayOut() {
        String body = Base64.getMimeEncoder().encodeToString(rsa.getPrivate().getEncoded());
        String encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + body + "\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assertTrue(refusal(encrypted).contains("openssl pkcs8 -in"));
        String legacy = "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----\n";
        assertTrue(refusal(legacy).contains("openssl pkcs8 -topk8 -nocrypt"));
        // A BEGIN line that never ends runs into the key: the message names no label, and no key bytes
        String broken = "-----BEGIN PRIVATE KEY\n" + body + "\n";
        assertFalse(refusal(broken).contains(body.substring(0, 20)));
        assertTrue(refusal("no key here").contains("neither PKCS#8 DER nor PEM"));
        String unended = "-----BEGIN PRIVATE KEY-----\n" + body + "\n";
        assertTrue(refusal(unended).contains("-----END PRIVATE KEY-----"));
        String notBase64 = "-----BEGIN PRIVATE KEY-----\nMII*\n-----END PRIVATE KEY-----\n";
        assertTrue(refusal(notBase64).contains("Base64"));
    }

    private String refusal(String text) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> pkcs8(text.getBytes(StandardCharsets.US_ASCII)).close());
        return e.getMessage();
    }

    // ------------------------------------------------------------------------------------------------ PKCS#8 refusals

    /** A 1024-bit RSA key, PKCS#8, made once with openssl for this test only: a key too small to be read. */
    private static final String RSA_1024 = "MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBAMFO6CYJX5Yj+qYtC2DnoiC4XROX"
            + "/9ZbHUuoiD+vy/2SVKlB272mmGncOcdSZpdosOHri94aQoIiDHEGsnzYp5QVgI/7pyOEI7YL9ciYafButnFD2Bhm1RSSQ/e8dK0iL5Adi"
            + "ZaWhxlJKGJjup9PSsw8VItSU+YegaONtHZcSM3zAgMBAAECgYEAmtMiKGTVhCEo/bOSK3kaZ26CTdEt/XdYjWJcTfX1QhDTcgTnhIxMA"
            + "m16cWRT+uzEzw2jJq6NmkC/Cj+88TVtcUxzIPrpm1zCx94OnYiSukZ4PELt4ixb5yKaB+wLYzfqx6zmeS/73QHfhe+Idm4ZTtPVDzFcHj"
            + "dcy6ugYchU5fECQQD78qdBaUQk2w0cnUVI5Pa3iRP1z6mFsvyasP4IihUfDI8GHpwvj1CoPWyCGGbk9Ay0E1jZKW1ycidu1ak3JfilAkE"
            + "AxGrQ7U1hZPhIKzcE1NRP8mmGacr030oMqNKNDMpmDe9HjsKhGZUYYWpGE1ldu3xTpRG6YIex2CANYO9+ZUbQtwJBAJ1wJ3Ynio6hV5Mu"
            + "79G6SjWscg2kA6HplBIyUbwSVVp+pY1EaYMKwnMvVvQAvaOKobmRcW7ahWsDzIJk/4XXs4UCQHurhcDkZ95bNZWAHtqik3PeXXNfBq9Qw"
            + "IfLimPzTC6Z6kRI54ZkCeXMNDMaoZnavg/BCcidp6ydAc92++5omCECQQCqJp7cafUjYPKnl3cYWFsRhb9hC4dFEmq/TXvhyAbMG3knnP8"
            + "//lYBKkDCSWO+4XV+ako4T9fCCRewfW3Fhc+H";

    @Test
    void keysOutsideTheModernSetAreRefused() throws GeneralSecurityException {
        byte[] small = Base64.getDecoder().decode(RSA_1024);
        assertEquals("An RSA key of 2048 to 16384 bits is read, not 1024", assertThrows(IllegalArgumentException.class,
                () -> pkcs8(small)).getMessage());
        KeyPairGenerator p384 = KeyPairGenerator.getInstance("EC");
        p384.initialize(new ECGenParameterSpec("secp384r1"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> pkcs8(p384.generateKeyPair().getPrivate().getEncoded())).getMessage().contains("P-256 only"));
        byte[] ed448 = KeyPairGenerator.getInstance("Ed448").generateKeyPair().getPrivate().getEncoded();
        assertTrue(assertThrows(IllegalArgumentException.class, () -> pkcs8(ed448)).getMessage()
                .startsWith("An RSA, EC P-256 or Ed25519 key is read"));
    }

    @Test
    void malformedPkcs8IsRefused() {
        byte[] encoded = ec.getPrivate().getEncoded();
        byte[] trailing = Arrays.copyOf(encoded, encoded.length + 1);
        assertEquals("The PKCS#8 key has bytes after it",
                assertThrows(IllegalArgumentException.class, () -> pkcs8(trailing)).getMessage());
        byte[] truncated = Arrays.copyOf(encoded, encoded.length - 1);
        assertEquals("The key is not PKCS#8 (PrivateKeyInfo)",
                assertThrows(IllegalArgumentException.class, () -> pkcs8(truncated)).getMessage());
    }

    // ------------------------------------------------------------------------------------------------ JWK

    private static String unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        int skip = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        return B64URL.encodeToString(Arrays.copyOfRange(bytes, skip, bytes.length));
    }

    private static String fixed(BigInteger value) {
        byte[] bytes = value.toByteArray();
        byte[] out = new byte[32];
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, out, 32 - length, length);
        return B64URL.encodeToString(out);
    }

    private static String rsaJwk(String extra) {
        RSAPrivateCrtKey k = (RSAPrivateCrtKey) rsa.getPrivate();
        return "{\"kty\":\"RSA\",\"n\":\"" + unsigned(k.getModulus()) + "\",\"e\":\"" + unsigned(k.getPublicExponent())
                + "\",\"d\":\"" + unsigned(k.getPrivateExponent()) + "\",\"p\":\"" + unsigned(k.getPrimeP())
                + "\",\"q\":\"" + unsigned(k.getPrimeQ()) + "\",\"dp\":\"" + unsigned(k.getPrimeExponentP())
                + "\",\"dq\":\"" + unsigned(k.getPrimeExponentQ()) + "\",\"qi\":\"" + unsigned(k.getCrtCoefficient())
                + "\"" + extra + "}";
    }

    private static String ecJwk(KeyPair pair, String extra) {
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + fixed(pub.getW().getAffineX()) + "\",\"y\":\""
                + fixed(pub.getW().getAffineY()) + "\",\"d\":\"" + fixed(((ECPrivateKey) pair.getPrivate()).getS())
                + "\"" + extra + "}";
    }

    private static String ed25519Jwk(KeyPair pair, String extra) {
        byte[] priv = pair.getPrivate().getEncoded();
        byte[] pub = pair.getPublic().getEncoded();
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\""
                + B64URL.encodeToString(Arrays.copyOfRange(pub, pub.length - 32, pub.length)) + "\",\"d\":\""
                + B64URL.encodeToString(Arrays.copyOfRange(priv, priv.length - 32, priv.length)) + "\"" + extra + "}";
    }

    @Test
    void jwksOfEachKindAreRead() throws GeneralSecurityException {
        try (SigningKey key = jwk(rsaJwk(""))) {
            assertEquals(rsa.getPublic(), key.publicKey());
            assertTrue(verify("RSASSA-PSS", rsa.getPublic(), key.sign(SignatureAlgorithm.PS256,
                    MemorySegment.ofArray(MESSAGE))));
        }
        try (SigningKey key = jwk(ecJwk(ec, ""))) {
            assertEquals(ec.getPublic(), key.publicKey());
            assertTrue(verify("SHA256withECDSAinP1363Format", ec.getPublic(), key.sign(SignatureAlgorithm.ES256,
                    MemorySegment.ofArray(MESSAGE))));
        }
        try (SigningKey key = jwk(ed25519Jwk(ed25519, ""))) {
            assertEquals(ed25519.getPublic(), key.publicKey());
            assertTrue(verify("Ed25519", ed25519.getPublic(), key.sign(SignatureAlgorithm.EDDSA,
                    MemorySegment.ofArray(MESSAGE))));
        }
    }

    @Test
    void otherMembersAreSkippedWhateverTheyHold() {
        String extra = ",\"kid\":\"a\\\"b\\u00e9\",\"x5c\":[\"MIIB\",\"MIIC\"],\"nested\":{\"a\":[1,-2.5e3,true,"
                + "false,null,{}],\"b\":[]},\"exp\":1700000000 , \"key_ops\" : [ \"sign\" , \"verify\" ] ";
        try (SigningKey key = jwk("  \n" + ecJwk(ec, extra) + "\n")) {
            assertEquals(Set.of(SignatureAlgorithm.ES256), key.algorithms());
        }
    }

    @Test
    void anAlgRestrictsTheKeyAndMustFitIt() {
        try (SigningKey key = jwk(ed25519Jwk(ed25519, ",\"alg\":\"Ed25519\",\"use\":\"sig\""))) {
            assertEquals(Set.of(SignatureAlgorithm.EDDSA), key.algorithms());
        }
        try (SigningKey key = jwk(rsaJwk(",\"alg\":\"PS256\""))) {
            assertEquals(Set.of(SignatureAlgorithm.PS256), key.algorithms());
        }
        assertEquals("The JWK's alg is not one of [PS256]", jwkRefusal(rsaJwk(",\"alg\":\"ES256\"")));
        assertEquals("The JWK's alg is not one of [ES256]", jwkRefusal(ecJwk(ec, ",\"alg\":\"none\"")));
        assertEquals("The JWK's use is not one of [sig]", jwkRefusal(ecJwk(ec, ",\"use\":\"enc\"")));
        assertEquals("The JWK's key_ops do not include sign", jwkRefusal(ecJwk(ec, ",\"key_ops\":[\"verify\"]")));
    }

    @Test
    void malformedJwksAreRefused() throws GeneralSecurityException {
        String good = ecJwk(ec, "");
        assertTrue(jwkRefusal(good.replace("\"d\":\"", "\"d\":\"" + "A").replace("}", "")).contains("not valid JSON"));
        assertTrue(jwkRefusal(good + "x").contains("text after the object"));
        assertTrue(jwkRefusal(ecJwk(ec, ",\"d\":\"AAAA\"")).contains("the member d twice"));
        assertTrue(jwkRefusal(good.replace("\"}", "=\"}")).contains("not unpadded Base64url"));
        assertTrue(jwkRefusal(good.replace("\"d\":\"", "\"d\":\"\\u0041")).contains("an escape"));
        assertEquals("An RSA JWK with more than two primes (oth) is not read", jwkRefusal(rsaJwk(",\"oth\":[]")));
        assertEquals("The JWK's kty is not one of [RSA, EC, OKP]", jwkRefusal("{\"kty\":\"oct\",\"k\":\"AAAA\"}"));
        assertEquals("The JWK has no qi", jwkRefusal(rsaJwk("").replaceAll(",\"qi\":\"[^\"]*\"", "")));
        assertEquals("The JWK's d is 32 bytes, not 31",
                jwkRefusal(good.replaceAll("\"d\":\"[^\"]*\"", "\"d\":\"" + B64URL.encodeToString(new byte[31]) + "\"")));
        KeyPairGenerator e = KeyPairGenerator.getInstance("EC");
        e.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair other = e.generateKeyPair();
        String mixed = ecJwk(ec, "").replaceAll("\"d\":\"[^\"]*\"",
                "\"d\":\"" + fixed(((ECPrivateKey) other.getPrivate()).getS()) + "\"");
        assertEquals("The key's private and public halves do not belong together", jwkRefusal(mixed));
        KeyPair otherEd = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String mixedEd = ed25519Jwk(ed25519, "").replaceAll("\"x\":\"[^\"]*\"",
                ed25519Jwk(otherEd, "").replaceAll(".*(\"x\":\"[^\"]*\").*", "$1"));
        assertEquals("The JWK's x is not the public key of its d", jwkRefusal(mixedEd));
    }

    private String jwkRefusal(String json) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> jwk(json).close());
        String d = json.replaceAll(".*\"d\":\"([^\"]{0,12}).*", "$1");
        if (d.length() >= 8 && !d.equals(json)) {
            assertFalse(e.getMessage().contains(d), e.getMessage());
        }
        return e.getMessage();
    }

    // ------------------------------------------------------------------------------------------------ Generation

    @ParameterizedTest
    @EnumSource(value = SigningKey.Type.class, names = {"EC_P256", "ED25519"})
    void generatedKeysSignAndDiffer(SigningKey.Type type) throws GeneralSecurityException {
        try (SigningKey one = SigningKey.generate(type); SigningKey two = SigningKey.generate(type)) {
            assertEquals(type, one.type());
            assertFalse(one.publicKey().equals(two.publicKey()));
            SignatureAlgorithm algorithm = type.algorithms().iterator().next();
            String jdk = type == SigningKey.Type.EC_P256 ? "SHA256withECDSAinP1363Format" : "Ed25519";
            assertTrue(verify(jdk, one.publicKey(), one.sign(algorithm, MemorySegment.ofArray(MESSAGE))));
        }
    }

    @Test
    void rsaIsNotGenerated() {
        assertThrows(IllegalArgumentException.class, () -> SigningKey.generate(SigningKey.Type.RSA));
    }

    // ------------------------------------------------------------------------------------------------ Life

    @Test
    void aKeySignsOnlyWithItsAlgorithms() {
        try (SigningKey key = SigningKey.generate(SigningKey.Type.EC_P256)) {
            assertEquals("This EC_P256 key signs with [ES256], not PS256", assertThrows(IllegalArgumentException.class,
                    () -> key.sign(SignatureAlgorithm.PS256, MemorySegment.ofArray(MESSAGE))).getMessage());
        }
    }

    @Test
    void aClosedKeyRefuses() {
        SigningKey key = SigningKey.generate(SigningKey.Type.ED25519);
        assertEquals("SigningKey[ED25519]", key.toString());
        key.close();
        key.close();
        assertTrue(key.isClosed());
        assertEquals("SigningKey[ED25519, closed]", key.toString());
        assertThrows(IllegalStateException.class, () -> key.sign(SignatureAlgorithm.EDDSA,
                MemorySegment.ofArray(MESSAGE)));
    }

    @Test
    void threadsSignAtOnce() throws Exception {
        try (SigningKey key = pkcs8(ec.getPrivate().getEncoded());
             ExecutorService threads = Executors.newFixedThreadPool(8)) {
            List<Callable<byte[]>> tasks = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                tasks.add(() -> key.sign(SignatureAlgorithm.ES256, MemorySegment.ofArray(MESSAGE)));
            }
            for (Future<byte[]> signature : threads.invokeAll(tasks)) {
                assertTrue(verify("SHA256withECDSAinP1363Format", ec.getPublic(), signature.get()));
            }
        }
    }

    /**
     * Reading or generating a key changes nothing for the rest of the process: OpenSSL's state is left as it was, so
     * Argon2id, which needs megabytes from OpenSSL, still works (where OpenSSL has it, 3.2 or later).
     */
    @Test
    void aKeyLeavesOpenSslAsItWas() {
        try (SigningKey _ = pkcs8(rsa.getPrivate().getEncoded());
             SigningKey _ = SigningKey.generate(SigningKey.Type.EC_P256);
             Secret password = memory.fromBytes(new byte[]{1, 2, 3});
             Secret key = Argon2id.derive(memory, password, MemorySegment.ofArray(new byte[16]),
                     Argon2id.Parameters.RECOMMENDED, 32)) {
            assertEquals(32, key.length());
        } catch (SafeBuffersException e) {
            assertTrue(e.getMessage().startsWith("Argon2id needs OpenSSL 3.2 or later"), e.getMessage());
        }
    }

    @Test
    void joseNamesRoundTrip() {
        for (SignatureAlgorithm algorithm : SignatureAlgorithm.values()) {
            assertEquals(algorithm, SignatureAlgorithm.fromJose(algorithm.joseName()).orElseThrow());
        }
        assertEquals(SignatureAlgorithm.EDDSA, SignatureAlgorithm.fromJose("Ed25519").orElseThrow());
        assertTrue(SignatureAlgorithm.fromJose("RS256").isEmpty());
    }
}
