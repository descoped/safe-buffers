package io.descoped.safe.test.support.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.test.support.CanaryScan;
import io.descoped.safe.test.support.HeapCanary;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The canary gate for the cryptography: a secret handled only through AES-256-GCM or XAES-256-GCM (as the plaintext,
 * both ways, and as the key), PBKDF2 or Argon2id (as the password) stays off the heap, in a dump taken after the
 * operation. For XAES-256-GCM, so do the values derived from the key: L, K1 and the per-message key.
 */
class CryptoCanaryTest {

    private static final String SUBJECT = "io.descoped.safe.test.support.test/"
            + "io.descoped.safe.test.support.test.CryptoSubject";
    /** Set where OpenSSL 3.2 or later must be found (CI's OpenSSL 3.5 job), so Argon2id cannot pass by default. */
    private static final String REQUIRE_ARGON2 = "SAFE_BUFFERS_REQUIRE_ARGON2";

    @TempDir
    Path dir;

    @Test
    void aesGcmKeepsThePlaintextOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "aes-plaintext").assertClean();
        assertTrue(run.output().contains("AES true"), run.output());
    }

    @Test
    void aesGcmKeepsTheKeyOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "aes-key").assertClean();
        assertTrue(run.output().contains("AES true"), run.output());
    }

    @Test
    void xaesGcmKeepsThePlaintextOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "xaes-plaintext").assertClean();
        assertTrue(run.output().contains("XAES true"), run.output());
    }

    @Test
    void xaesGcmKeepsTheKeyAndWhatItDerivesOffTheHeap() throws Exception {
        assertDerivedValuesStayOffTheHeap("xaes-key");
    }

    /** Decrypting data that is not secret into the heap keeps the key, and what it derives, off it all the same. */
    @Test
    void xaesGcmForDataThatIsNotSecretKeepsTheKeyOffTheHeap() throws Exception {
        assertDerivedValuesStayOffTheHeap("xaes-not-secret");
    }

    private void assertDerivedValuesStayOffTheHeap(String mode) throws Exception {
        HeapCanary canary = HeapCanary.create(dir);
        HeapCanary.Run run = canary.run(SUBJECT, mode).assertClean();
        assertTrue(run.output().contains("XAES true"), run.output());
        byte[] key = Arrays.copyOf(Files.readAllBytes(canary.file()), 32);
        byte[] nonce = HexFormat.of().parseHex(run.output().lines()
                .filter(line -> line.startsWith("NONCE ")).findFirst().orElseThrow().substring(6));
        List<byte[]> derived = derived(key, nonce);
        Path dump;
        try (Stream<Path> files = Files.list(dir)) {
            dump = files.filter(f -> f.getFileName().toString().endsWith(".hprof")).findFirst().orElseThrow();
        }
        byte[] heap = Files.readAllBytes(dump);
        List<String> names = List.of("L", "K1", "Kx");
        for (int i = 0; i < names.size(); i++) {
            assertEquals(-1, indexOf(heap, derived.get(i)), names.get(i) + " is in the heap dump");
        }
        assertEquals(List.of(), CanaryScan.of(derived.get(2)).scan(dump), "Kx, in any encoding");
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            if (Arrays.equals(haystack, i, i + needle.length, needle, 0, needle.length)) {
                return i;
            }
        }
        return -1;
    }

    /** L, K1 and Kx, as C2SP derives them, on the JDK's AES: only here, in the test's JVM. */
    private static List<byte[]> derived(byte[] key, byte[] nonce) throws GeneralSecurityException {
        Cipher ecb = Cipher.getInstance("AES/ECB/NoPadding");
        ecb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] l = ecb.doFinal(new byte[16]);
        byte[] k1 = new byte[16];
        for (int i = 0; i < 16; i++) {
            k1[i] = (byte) (l[i] << 1 | (i < 15 ? (l[i + 1] & 0xFF) >>> 7 : 0));
        }
        if ((l[0] & 0x80) != 0) {
            k1[15] ^= (byte) 0x87;
        }
        byte[] m = new byte[32];
        for (int half = 0; half < 2; half++) {
            m[16 * half + 1] = (byte) (half + 1);
            m[16 * half + 2] = 0x58;
            System.arraycopy(nonce, 0, m, 16 * half + 4, 12);
            for (int i = 0; i < 16; i++) {
                m[16 * half + i] ^= k1[i];
            }
        }
        return List.of(l, k1, ecb.doFinal(m));
    }

    /** A private key read as PKCS#8 DER, PEM or a JWK, and signed with, stays off the heap in every encoding. */
    @ParameterizedTest
    @ValueSource(strings = {"sign-ed25519", "sign-ec", "sign-pem", "sign-jwk-ed25519", "sign-jwk-ec"})
    void signingKeysStayOffTheHeap(String mode) throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, mode).assertClean();
        assertTrue(run.output().contains("SIGNED true"), run.output());
    }

    /**
     * An RSA key's private values, d, p and q, are in no heap dump after it is read, as PKCS#8 DER or as a JWK, and has
     * signed; nor, for the JWK, is the Base64url text of each.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anRsaSigningKeyStaysOffTheHeap(boolean jwk) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        RSAPrivateCrtKey key = (RSAPrivateCrtKey) generator.generateKeyPair().getPrivate();
        Path file = dir.resolve(jwk ? "rsa.jwk" : "rsa.der");
        Files.write(file, jwk ? rsaJwk(key).getBytes(StandardCharsets.US_ASCII) : key.getEncoded());
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "sign-rsa", file.toString()).assertClean();
        assertTrue(run.output().contains("SIGNED true"), run.output());
        Path dump;
        try (Stream<Path> files = Files.list(dir)) {
            dump = files.filter(f -> f.getFileName().toString().endsWith(".hprof")).findFirst().orElseThrow();
        }
        byte[] heap = Files.readAllBytes(dump);
        Map<String, BigInteger> values = Map.of("d", key.getPrivateExponent(), "p", key.getPrimeP(),
                "q", key.getPrimeQ());
        for (Map.Entry<String, BigInteger> value : values.entrySet()) {
            byte[] bytes = value.getValue().toByteArray();
            byte[] middle = Arrays.copyOfRange(bytes, bytes.length / 2, bytes.length / 2 + 32);
            assertEquals(-1, indexOf(heap, middle), value.getKey() + " is in the heap dump");
            assertEquals(List.of(), CanaryScan.of(middle).scan(dump), value.getKey() + ", in any encoding");
            String text = unsigned(value.getValue());
            byte[] textMiddle = text.substring(text.length() / 2, text.length() / 2 + 32)
                    .getBytes(StandardCharsets.US_ASCII);
            assertEquals(-1, indexOf(heap, textMiddle), value.getKey() + "'s Base64url is in the heap dump");
        }
    }

    /** The key as a private JWK, built here in the test's JVM. */
    private static String rsaJwk(RSAPrivateCrtKey key) {
        return "{\"kty\":\"RSA\",\"n\":\"" + unsigned(key.getModulus()) + "\",\"e\":\""
                + unsigned(key.getPublicExponent()) + "\",\"d\":\"" + unsigned(key.getPrivateExponent())
                + "\",\"p\":\"" + unsigned(key.getPrimeP()) + "\",\"q\":\"" + unsigned(key.getPrimeQ())
                + "\",\"dp\":\"" + unsigned(key.getPrimeExponentP()) + "\",\"dq\":\""
                + unsigned(key.getPrimeExponentQ()) + "\",\"qi\":\"" + unsigned(key.getCrtCoefficient()) + "\"}";
    }

    private static String unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        int skip = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOfRange(bytes, skip, bytes.length));
    }

    @Test
    void pbkdf2KeepsThePasswordOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "pbkdf2").assertClean();
        assertTrue(run.output().contains("DERIVED 32"), run.output());
    }

    @Test
    void argon2idKeepsThePasswordOffTheHeap() throws Exception {
        if (!argon2Available()) {
            return;
        }
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "argon2id").assertClean();
        assertTrue(run.output().contains("DERIVED 32"), run.output());
    }

    /** Argon2id needs OpenSSL 3.2: elsewhere this checks the refusal, or fails where Argon2id is required. */
    private static boolean argon2Available() {
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret password = memory.fromBytes(new byte[]{1});
             Secret _ = Argon2id.derive(memory, password, MemorySegment.ofArray(new byte[16]),
                     new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB, 2, 1), 16)) {
            return true;
        } catch (SafeBuffersException e) {
            assertTrue(e.getMessage().startsWith("Argon2id needs OpenSSL 3.2 or later"), e.getMessage());
            if (System.getenv(REQUIRE_ARGON2) != null) {
                fail(REQUIRE_ARGON2 + " is set, but " + e.getMessage());
            }
            return false;
        }
    }
}
