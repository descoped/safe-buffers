package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.crypto.Capability;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * {@link SigningKey}: every signature verified by the JDK, Ed25519's compared byte for byte with the JDK's and RFC
 * 8032's, the forms a key is read in, and every refusal, whose message never holds key bytes.
 */
class SigningKeyTest {

    private static final byte[] MESSAGE = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0".getBytes(StandardCharsets.US_ASCII);
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private static KeyPair rsa;
    private static KeyPair ec;
    private static KeyPair ec384;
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
        KeyPairGenerator e384 = KeyPairGenerator.getInstance("EC");
        e384.initialize(new ECGenParameterSpec("secp384r1"));
        ec384 = e384.generateKeyPair();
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

    /** ES384 is r || s of 48 bytes each (RFC 7518 section 3.4), over SHA-384: the JDK verifies it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void es384IsJoseRAndSAndVerifies(boolean nativeMessage) throws GeneralSecurityException {
        try (SigningKey key = pkcs8(ec384.getPrivate().getEncoded())) {
            assertEquals(SigningKey.Type.EC_P384, key.type());
            assertEquals(List.of(SignatureAlgorithm.ES384), key.algorithms());
            assertEquals(ec384.getPublic(), key.publicKey());
            for (int i = 0; i < 300; i++) {
                byte[] signature = sign(key, SignatureAlgorithm.ES384, nativeMessage);
                assertEquals(96, signature.length);
                assertTrue(verify("SHA384withECDSAinP1363Format", ec384.getPublic(), signature));
            }
            MemorySegment message = MemorySegment.ofArray(MESSAGE);
            assertEquals("This EC_P384 key signs with [ES384], not ES256", assertThrows(
                    IllegalArgumentException.class, () -> key.sign(SignatureAlgorithm.ES256, message)).getMessage());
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

    /** PKCS#1 v1.5 is deterministic: the signature is the JDK's, byte for byte. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void rs256SignsAsTheJdkDoes(boolean nativeMessage) throws GeneralSecurityException {
        try (SigningKey key = pkcs8(rsa.getPrivate().getEncoded())) {
            assertEquals(List.of(SignatureAlgorithm.PS256, SignatureAlgorithm.RS256), key.algorithms());
            assertArrayEquals(jdkRs256(), sign(key, SignatureAlgorithm.RS256, nativeMessage));
        }
    }

    /** Each signature chooses its padding: PSS once does not stay for PKCS#1 v1.5, nor the other way. */
    @Test
    void rsaPaddingsDoNotCarryOver() throws GeneralSecurityException {
        byte[] expected = jdkRs256();
        try (SigningKey key = pkcs8(rsa.getPrivate().getEncoded())) {
            for (int i = 0; i < 3; i++) {
                assertTrue(verify("RSASSA-PSS", rsa.getPublic(), sign(key, SignatureAlgorithm.PS256, false)));
                assertArrayEquals(expected, sign(key, SignatureAlgorithm.RS256, false));
            }
            assertTrue(verify("RSASSA-PSS", rsa.getPublic(), sign(key, SignatureAlgorithm.PS256, false)));
        }
    }

    private static byte[] jdkRs256() throws GeneralSecurityException {
        Signature jdk = Signature.getInstance("SHA256withRSA");
        jdk.initSign(rsa.getPrivate());
        jdk.update(MESSAGE);
        return jdk.sign();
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

    /**
     * What {@code openssl pkcs12 -nodes} writes: a certificate block, then the key; and a line with trailing blanks.
     */
    @Test
    void pemSkipsOtherBlocksAndBlanks() throws GeneralSecurityException {
        String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(ec.getPrivate().getEncoded())
                .replace("\n", " \t\n");
        String text = "subject=CN=test\n-----BEGIN CERTIFICATE-----\nMIIBcertificate\n-----END CERTIFICATE-----\n"
                + "Bag Attributes\n-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n";
        try (SigningKey key = pkcs8(text.getBytes(StandardCharsets.US_ASCII))) {
            assertTrue(verify("SHA256withECDSAinP1363Format", ec.getPublic(),
                    key.sign(SignatureAlgorithm.ES256, MemorySegment.ofArray(MESSAGE))));
        }
        String certificateOnly = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        assertEquals("The PEM holds no -----BEGIN PRIVATE KEY----- block", refusal(certificateOnly));
    }

    /** '0' is DER's SEQUENCE byte: a PEM after text that starts with it is still read as PEM. */
    @Test
    void pemAfterTextStartingWithZeroIsRead() {
        String text = "0 comment\n" + pem(ed25519.getPrivate().getEncoded(), "\n", 64);
        try (SigningKey key = pkcs8(text.getBytes(StandardCharsets.US_ASCII))) {
            assertEquals(SigningKey.Type.ED25519, key.type());
        }
        assertEquals("The key is not PKCS#8 (PrivateKeyInfo)", refusal("0 and no PEM"));
    }

    /** Two keys in one PEM, say an old and a new one: which was meant is not guessed, whatever the second's form. */
    @Test
    void aPemWithTwoKeysIsRefused() {
        String first = pem(ec.getPrivate().getEncoded(), "\n", 64);
        String certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        String body = Base64.getMimeEncoder().encodeToString(rsa.getPrivate().getEncoded());
        for (String label : List.of("PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY",
                "OPENSSH PRIVATE KEY")) {
            String second = "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
            assertEquals("The PEM holds more than one private key", refusal(first + certificate + second), label);
        }
        String openssh = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "\n-----END OPENSSH PRIVATE KEY-----\n";
        assertTrue(refusal(openssh).startsWith("Only an unencrypted PKCS#8 key"));
        try (SigningKey key = pkcs8((first + certificate).getBytes(StandardCharsets.US_ASCII))) {
            assertEquals(SigningKey.Type.EC_P256, key.type());
        }
        String unended = first + "-----BEGIN CERTIFICATE-----\nMIIB\n";
        assertTrue(refusal(unended).contains("has no -----END line"));
    }

    private String refusal(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.US_ASCII);
        return assertThrows(IllegalArgumentException.class, () -> readPkcs8(bytes)).getMessage();
    }

    private void readPkcs8(byte[] encoded) {
        try (var _ = pkcs8(encoded)) {
            fail("read");
        }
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
                () -> readPkcs8(small)).getMessage());
        KeyPairGenerator p521 = KeyPairGenerator.getInstance("EC");
        p521.initialize(new ECGenParameterSpec("secp521r1"));
        byte[] onP521 = p521.generateKeyPair().getPrivate().getEncoded();
        assertEquals("An EC key is read on P-256 or P-384 only, not on secp521r1", assertThrows(
                IllegalArgumentException.class, () -> readPkcs8(onP521)).getMessage());
        byte[] ed448 = KeyPairGenerator.getInstance("Ed448").generateKeyPair().getPrivate().getEncoded();
        assertTrue(assertThrows(IllegalArgumentException.class, () -> readPkcs8(ed448)).getMessage()
                .startsWith("An RSA, EC P-256, EC P-384, Ed25519 or ML-DSA key is read"));
        KeyPairGenerator pss = KeyPairGenerator.getInstance("RSASSA-PSS");
        pss.initialize(2048);
        byte[] rsaPss = pss.generateKeyPair().getPrivate().getEncoded();
        assertTrue(assertThrows(IllegalArgumentException.class, () -> readPkcs8(rsaPss)).getMessage()
                .startsWith("An RSA-PSS key (id-RSASSA-PSS) is not read"));
    }

    @Test
    void malformedPkcs8IsRefused() {
        byte[] encoded = ec.getPrivate().getEncoded();
        byte[] trailing = Arrays.copyOf(encoded, encoded.length + 1);
        assertEquals("The PKCS#8 key has bytes after it",
                assertThrows(IllegalArgumentException.class, () -> readPkcs8(trailing)).getMessage());
        byte[] truncated = Arrays.copyOf(encoded, encoded.length - 1);
        assertEquals("The key is not PKCS#8 (PrivateKeyInfo)",
                assertThrows(IllegalArgumentException.class, () -> readPkcs8(truncated)).getMessage());
    }

    // ------------------------------------------------------------------------------------------------ JWK

    private static String unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        int skip = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        return B64URL.encodeToString(Arrays.copyOfRange(bytes, skip, bytes.length));
    }

    private static String fixed(BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        byte[] out = new byte[size];
        int length = Math.min(bytes.length, size);
        System.arraycopy(bytes, bytes.length - length, out, size - length, length);
        return B64URL.encodeToString(out);
    }

    private static Map<String, String> rsaMembers() {
        RSAPrivateCrtKey k = (RSAPrivateCrtKey) rsa.getPrivate();
        Map<String, String> members = new LinkedHashMap<>();
        members.put("kty", "RSA");
        members.put("n", unsigned(k.getModulus()));
        members.put("e", unsigned(k.getPublicExponent()));
        members.put("d", unsigned(k.getPrivateExponent()));
        members.put("p", unsigned(k.getPrimeP()));
        members.put("q", unsigned(k.getPrimeQ()));
        members.put("dp", unsigned(k.getPrimeExponentP()));
        members.put("dq", unsigned(k.getPrimeExponentQ()));
        members.put("qi", unsigned(k.getCrtCoefficient()));
        return members;
    }

    /** An EC key's JWK members, on P-256 or P-384: the values the full size of the curve's coordinates. */
    private static Map<String, String> ecMembers(KeyPair pair) {
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        int bits = pub.getParams().getCurve().getField().getFieldSize();
        int size = (bits + 7) / 8;
        Map<String, String> members = new LinkedHashMap<>();
        members.put("kty", "EC");
        members.put("crv", "P-" + bits);
        members.put("x", fixed(pub.getW().getAffineX(), size));
        members.put("y", fixed(pub.getW().getAffineY(), size));
        members.put("d", fixed(((ECPrivateKey) pair.getPrivate()).getS(), size));
        return members;
    }

    private static Map<String, String> ed25519Members(KeyPair pair) {
        byte[] priv = pair.getPrivate().getEncoded();
        byte[] pub = pair.getPublic().getEncoded();
        Map<String, String> members = new LinkedHashMap<>();
        members.put("kty", "OKP");
        members.put("crv", "Ed25519");
        members.put("x", B64URL.encodeToString(Arrays.copyOfRange(pub, pub.length - 32, pub.length)));
        members.put("d", B64URL.encodeToString(Arrays.copyOfRange(priv, priv.length - 32, priv.length)));
        return members;
    }

    /** The members as a JSON object of strings, then {@code extra}: raw JSON members, each after a comma. */
    private static String json(Map<String, String> members, String extra) {
        StringBuilder json = new StringBuilder("{");
        members.forEach((name, value) -> json.append(json.length() > 1 ? "," : "").append('"').append(name)
                .append("\":\"").append(value).append('"'));
        return json.append(extra).append('}').toString();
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

    @Test
    void jwksOfEachKindAreRead() throws GeneralSecurityException {
        try (SigningKey key = jwk(json(rsaMembers(), ""))) {
            assertEquals(rsa.getPublic(), key.publicKey());
            assertTrue(verify("RSASSA-PSS", rsa.getPublic(), key.sign(SignatureAlgorithm.PS256,
                    MemorySegment.ofArray(MESSAGE))));
        }
        try (SigningKey key = jwk(json(ecMembers(ec), ""))) {
            assertEquals(ec.getPublic(), key.publicKey());
            assertTrue(verify("SHA256withECDSAinP1363Format", ec.getPublic(), key.sign(SignatureAlgorithm.ES256,
                    MemorySegment.ofArray(MESSAGE))));
        }
        try (SigningKey key = jwk(json(ecMembers(ec384), ""))) {
            assertEquals(SigningKey.Type.EC_P384, key.type());
            assertEquals(ec384.getPublic(), key.publicKey());
            assertTrue(verify("SHA384withECDSAinP1363Format", ec384.getPublic(), key.sign(SignatureAlgorithm.ES384,
                    MemorySegment.ofArray(MESSAGE))));
        }
        try (SigningKey key = jwk(json(ed25519Members(ed25519), ""))) {
            assertEquals(ed25519.getPublic(), key.publicKey());
            assertTrue(verify("Ed25519", ed25519.getPublic(), key.sign(SignatureAlgorithm.EDDSA,
                    MemorySegment.ofArray(MESSAGE))));
        }
    }

    @Test
    void otherMembersAreSkippedWhateverTheyHold() {
        String extra = ",\"kid\":\"a\\\"b\\u00e9\",\"x5c\":[\"MIIB\",\"MIIC\"],\"nested\":{\"a\":[1,-2.5e3,true,"
                + "false,null,{}],\"b\":[]},\"exp\":1700000000 , \"key_ops\" : [ \"sign\" , \"verify\" ] ";
        try (SigningKey key = jwk("  \n" + json(ecMembers(ec), extra) + "\n")) {
            assertEquals(List.of(SignatureAlgorithm.ES256), key.algorithms());
        }
    }

    @Test
    void anAlgRestrictsTheKeyAndMustFitIt() {
        try (SigningKey key = jwk(json(ed25519Members(ed25519), ",\"alg\":\"Ed25519\",\"use\":\"sig\""))) {
            assertEquals(List.of(SignatureAlgorithm.EDDSA), key.algorithms());
        }
        try (SigningKey key = jwk(json(rsaMembers(), ",\"alg\":\"PS256\""))) {
            assertEquals(List.of(SignatureAlgorithm.PS256), key.algorithms());
            MemorySegment message = MemorySegment.ofArray(MESSAGE);
            assertThrows(IllegalArgumentException.class, () -> key.sign(SignatureAlgorithm.RS256, message));
        }
        try (SigningKey key = jwk(json(rsaMembers(), ",\"alg\":\"RS256\""))) {
            assertEquals(List.of(SignatureAlgorithm.RS256), key.algorithms());
        }
        assertEquals("The JWK's alg is not one of [PS256, RS256]",
                jwkRefusal(json(rsaMembers(), ",\"alg\":\"ES256\"")));
        assertEquals("The JWK's alg is not one of [PS256, RS256]",
                jwkRefusal(json(rsaMembers(), ",\"alg\":\"RS512\"")));
        assertEquals("The JWK's alg is not one of [ES256]", jwkRefusal(json(ecMembers(ec), ",\"alg\":\"none\"")));
        assertEquals("The JWK's alg is not one of [ES384]", jwkRefusal(json(ecMembers(ec384), ",\"alg\":\"ES256\"")));
        try (SigningKey key = jwk(json(ecMembers(ec384), ",\"alg\":\"ES384\""))) {
            assertEquals(List.of(SignatureAlgorithm.ES384), key.algorithms());
        }
        assertEquals("The JWK's use is not one of [sig]", jwkRefusal(json(ecMembers(ec), ",\"use\":\"enc\"")));
        assertEquals("The JWK's key_ops do not include sign",
                jwkRefusal(json(ecMembers(ec), ",\"key_ops\":[\"verify\"]")));
    }

    @Test
    void malformedJwksAreRefused() throws GeneralSecurityException {
        Map<String, String> good = ecMembers(ec);
        String text = json(good, "");
        assertTrue(jwkRefusal(text.substring(0, text.length() - 1)).contains("not valid JSON"));
        assertTrue(jwkRefusal(text + "x").contains("text after the object"));
        assertTrue(jwkRefusal(json(good, ",\"d\":\"AAAA\"")).contains("the member d twice"));
        assertTrue(jwkRefusal(json(with(good, "d", good.get("d") + "="), "")).contains("not unpadded Base64url"));
        assertTrue(jwkRefusal(json(with(good, "d", "\\u0041" + good.get("d")), "")).contains("an escape"));
        assertEquals("An RSA JWK with more than two primes (oth) is not read",
                jwkRefusal(json(rsaMembers(), ",\"oth\":[]")));
        assertEquals("The JWK's kty is not one of [RSA, EC, OKP, AKP]",
                jwkRefusal("{\"kty\":\"oct\",\"k\":\"AAAA\"}"));
        assertEquals("The JWK has no qi", jwkRefusal(json(without(rsaMembers(), "qi"), "")));
        assertEquals("The JWK's d is 32 bytes, not 31",
                jwkRefusal(json(with(good, "d", B64URL.encodeToString(new byte[31])), "")));
        KeyPairGenerator e = KeyPairGenerator.getInstance("EC");
        e.initialize(new ECGenParameterSpec("secp256r1"));
        Map<String, String> other = ecMembers(e.generateKeyPair());
        assertEquals("The key's private and public halves do not belong together",
                jwkRefusal(json(with(good, "d", other.get("d")), "")));
        Map<String, String> otherEd = ed25519Members(KeyPairGenerator.getInstance("Ed25519").generateKeyPair());
        assertEquals("The JWK's x is not the public key of its d",
                jwkRefusal(json(with(ed25519Members(ed25519), "x", otherEd.get("x")), "")));
    }

    /**
     * A P-384 JWK's values are 48 bytes (RFC 7518): a P-256 key named P-384 is refused, as is a short value, a curve
     * that is not read, and halves that do not belong together.
     */
    @Test
    void p384JwksAreRefusedWhenMalformed() throws GeneralSecurityException {
        assertEquals("The JWK's d is 48 bytes, not 32", jwkRefusal(json(with(ecMembers(ec), "crv", "P-384"), "")));
        Map<String, String> p384 = ecMembers(ec384);
        assertEquals("The JWK's x is 48 bytes, not 47",
                jwkRefusal(json(with(p384, "x", B64URL.encodeToString(new byte[47])), "")));
        assertEquals("An EC JWK is read on P-256 or P-384 only", jwkRefusal(json(with(p384, "crv", "Ed25519"), "")));
        assertEquals("The JWK's crv is not one of [P-256, P-384, Ed25519]",
                jwkRefusal(json(with(p384, "crv", "P-521"), "")));
        KeyPairGenerator e384 = KeyPairGenerator.getInstance("EC");
        e384.initialize(new ECGenParameterSpec("secp384r1"));
        Map<String, String> other = ecMembers(e384.generateKeyPair());
        assertEquals("The key's private and public halves do not belong together",
                jwkRefusal(json(with(p384, "d", other.get("d")), "")));
    }

    /** A JWK that names two kinds of key is a mistake, not one of them. */
    @Test
    void aJwkOfTwoKindsIsRefused() {
        Map<String, String> ecKey = ecMembers(ec);
        Map<String, String> rsaKey = rsaMembers();
        for (String member : List.of("crv", "x", "y")) {
            assertEquals("The JWK's kty is RSA, but it has " + member,
                    jwkRefusal(json(with(rsaKey, member, ecKey.get(member)), "")));
        }
        for (String member : List.of("pub", "priv")) {
            assertEquals("The JWK's kty is RSA, but it has " + member, jwkRefusal(json(with(rsaKey, member, "AAAA"),
                    "")));
            assertEquals("The JWK's kty is EC, but it has " + member, jwkRefusal(json(with(ecKey, member, "AAAA"),
                    "")));
            assertEquals("The JWK's kty is OKP, but it has " + member,
                    jwkRefusal(json(with(ed25519Members(ed25519), member, "AAAA"), "")));
        }
        for (String member : List.of("n", "e", "p", "q", "dp", "dq", "qi")) {
            assertEquals("The JWK's kty is EC, but it has " + member,
                    jwkRefusal(json(with(ecKey, member, rsaKey.get(member)), "")));
            assertEquals("The JWK's kty is OKP, but it has " + member,
                    jwkRefusal(json(with(ed25519Members(ed25519), member, rsaKey.get(member)), "")));
        }
        assertEquals("The JWK's kty is OKP, but it has y",
                jwkRefusal(json(with(ed25519Members(ed25519), "y", ecKey.get("y")), "")));
    }

    /** The refusal's message, which must hold no piece of the JWK's {@code d}. */
    private String jwkRefusal(String json) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> readJwk(json));
        int d = json.indexOf("\"d\":\"");
        if (d >= 0 && json.length() >= d + 5 + 12) {
            assertFalse(e.getMessage().contains(json.substring(d + 5, d + 5 + 12)), e.getMessage());
        }
        return e.getMessage();
    }

    private void readJwk(String json) {
        try (var _ = jwk(json)) {
            fail("read");
        }
    }

    // ------------------------------------------------------------------------------------------------ Generation

    @ParameterizedTest
    @EnumSource(value = SigningKey.Type.class, names = {"EC_P256", "EC_P384", "ED25519"})
    void generatedKeysSignAndDiffer(SigningKey.Type type) throws GeneralSecurityException {
        try (SigningKey one = SigningKey.generate(type); SigningKey two = SigningKey.generate(type)) {
            assertEquals(type, one.type());
            assertNotEquals(one.publicKey(), two.publicKey());
            SignatureAlgorithm algorithm = type.algorithms().iterator().next();
            String jdk = switch (type) {
                case EC_P256 -> "SHA256withECDSAinP1363Format";
                case EC_P384 -> "SHA384withECDSAinP1363Format";
                default -> "Ed25519";
            };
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
        MemorySegment message = MemorySegment.ofArray(MESSAGE);
        try (SigningKey key = SigningKey.generate(SigningKey.Type.EC_P256)) {
            assertEquals("This EC_P256 key signs with [ES256], not PS256", assertThrows(IllegalArgumentException.class,
                    () -> key.sign(SignatureAlgorithm.PS256, message)).getMessage());
        }
    }

    @Test
    void aClosedKeyRefuses() {
        MemorySegment message = MemorySegment.ofArray(MESSAGE);
        SigningKey key = SigningKey.generate(SigningKey.Type.ED25519);
        assertEquals("SigningKey[ED25519]", key.toString());
        key.close();
        key.close();
        assertTrue(key.isClosed());
        assertEquals("SigningKey[ED25519, closed]", key.toString());
        assertThrows(IllegalStateException.class, () -> key.sign(SignatureAlgorithm.EDDSA, message));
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
     * Argon2id, which needs megabytes from OpenSSL, still works where OpenSSL has it: 3.2 or later, and not with the
     * FIPS provider alone, which has no Argon2id.
     */
    @Test
    void aKeyLeavesOpenSslAsItWas() {
        try (var _ = pkcs8(rsa.getPrivate().getEncoded());
             var _ = SigningKey.generate(SigningKey.Type.EC_P256);
             Secret password = memory.fromBytes(new byte[]{1, 2, 3});
             Secret key = Argon2id.derive(memory, password, MemorySegment.ofArray(new byte[16]),
                     Argon2id.Parameters.RECOMMENDED, 32)) {
            assertEquals(32, key.length());
        } catch (SafeBuffersException e) {
            String why = e.getMessage();
            assertFalse(Capability.ARGON2ID.isAvailable(), why);
            assertTrue(why.startsWith("Argon2id needs OpenSSL 3.2 or later")
                    || why.startsWith("Argon2id is not available in OpenSSL 3."), why);
        }
    }

    @Test
    void joseNamesRoundTrip() {
        for (SignatureAlgorithm algorithm : SignatureAlgorithm.values()) {
            assertEquals(algorithm, SignatureAlgorithm.fromJose(algorithm.joseName()).orElseThrow());
        }
        assertEquals(SignatureAlgorithm.EDDSA, SignatureAlgorithm.fromJose("Ed25519").orElseThrow());
        assertEquals(SignatureAlgorithm.RS256, SignatureAlgorithm.fromJose("RS256").orElseThrow());
        for (String legacy : List.of("RS384", "RS512", "HS256", "none", "ES512")) {
            assertTrue(SignatureAlgorithm.fromJose(legacy).isEmpty(), legacy);
        }
    }
}
