package io.descoped.safe.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.AuthenticationException;
import io.descoped.safe.crypto.RandomBytes;
import io.descoped.safe.crypto.XAes256Gcm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link XAes256Gcm} (OpenSSL) against C2SP's test vectors, its accumulated randomized test, and an independent
 * implementation on the JDK's AES, both ways.
 */
class XAes256GcmTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final Random RANDOM = new Random(7);

    private SecretMemory memory;
    private Secret key;

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
        key = RandomBytes.secret(memory, XAes256Gcm.KEY_LENGTH);
    }

    @AfterEach
    void close() {
        memory.close();
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static MemorySegment heap(byte[] bytes) {
        return MemorySegment.ofArray(bytes);
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** XAES-256-GCM on the JDK's AES, independent of OpenSSL: C2SP's steps, written out. */
    static byte[] reference(int mode, byte[] key, byte[] nonce, byte[] aad, byte[] input)
            throws GeneralSecurityException {
        byte[] kx = derivedKey(key, nonce);
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(mode, new SecretKeySpec(kx, "AES"), new GCMParameterSpec(128, nonce, 12, 12));
        gcm.updateAAD(aad);
        return gcm.doFinal(input);
    }

    static byte[] derivedKey(byte[] key, byte[] nonce) throws GeneralSecurityException {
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
        return ecb.doFinal(m);
    }

    private byte[] keyBytes() {
        return key.withBytes(byte[]::clone);
    }

    /** Encrypts with safe-buffers into a heap array: the ciphertext and then the tag. */
    private byte[] encrypt(XAes256Gcm.Nonce nonce, List<MemorySegment> aad, byte[] plaintext) {
        byte[] out = new byte[plaintext.length + XAes256Gcm.TAG_LENGTH];
        key.withSegment(k -> {
            XAes256Gcm.encrypt(k, nonce, aad, heap(plaintext), heap(out));
            return null;
        });
        return out;
    }

    private static byte[] decrypt(MemorySegment key, byte[] nonce, byte[] aad, byte[] ciphertext) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(Math.max(1, ciphertext.length - XAes256Gcm.TAG_LENGTH));
            XAes256Gcm.decrypt(key, heap(nonce), List.of(heap(aad)), heap(ciphertext), out);
            return out.asSlice(0, ciphertext.length - XAes256Gcm.TAG_LENGTH).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /** C2SP's two vectors: the top bit of L clear, then set. */
    @ParameterizedTest
    @CsvSource({
            "0101010101010101010101010101010101010101010101010101010101010101, '',"
                    + " ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271,"
                    + " c8612c9ed53fe43e8e005b828a1631a0bbcb6ab2f46514ec4f439fcfd0fa969b",
            "0303030303030303030303030303030303030303030303030303030303030303, c2sp.org/XAES-256-GCM,"
                    + " 986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d,"
                    + " e9c621d4cdd9b11b00a6427ad7e559aeedd66b3857646677748f8ca796cb3fd8"})
    void decryptsC2spsTestVectors(String k, String aad, String c, String kx) throws GeneralSecurityException {
        byte[] nonce = ascii("ABCDEFGHIJKLMNOPQRSTUVWX");
        assertEquals(kx, HEX.formatHex(derivedKey(HEX.parseHex(k), nonce)), "the reference's derived key");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment nativeKey = arena.allocateFrom(ValueLayout.JAVA_BYTE, HEX.parseHex(k));
            assertArrayEquals(ascii("XAES-256-GCM"), decrypt(nativeKey, nonce, ascii(aad), HEX.parseHex(c)));
        }
        assertArrayEquals(HEX.parseHex(c),
                reference(Cipher.ENCRYPT_MODE, HEX.parseHex(k), nonce, ascii(aad), ascii("XAES-256-GCM")));
    }

    /**
     * C2SP's accumulated randomized test, 10 000 iterations: each input comes from a SHAKE-128 stream, and the
     * ciphertexts are hashed with another. The reference encrypts (the nonce cannot be given to safe-buffers), and
     * safe-buffers must decrypt every ciphertext back to its plaintext, which its tag allows under no other key.
     */
    @Test
    void passesC2spsAccumulatedTest() throws GeneralSecurityException {
        Shake128 stream = new Shake128();
        assertEquals("7f9c2ba4e88f827d616045507605853e", HEX.formatHex(new Shake128().read(16)),
                "SHAKE-128's own known answer");
        Shake128 hash = new Shake128();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment nativeKey = arena.allocate(32);
            for (int i = 0; i < 10_000; i++) {
                byte[] k = stream.read(32);
                byte[] n = stream.read(24);
                byte[] p = stream.read(stream.read(1)[0] & 0xFF);
                byte[] a = stream.read(stream.read(1)[0] & 0xFF);
                byte[] c = reference(Cipher.ENCRYPT_MODE, k, n, a, p);
                MemorySegment.copy(heap(k), 0, nativeKey, 0, 32);
                assertArrayEquals(p, decrypt(nativeKey, n, a, c), "iteration " + i);
                hash.write(c);
            }
        }
        assertEquals("e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939", HEX.formatHex(hash.read(32)));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 15, 16, 17, 1000, 100_000})
    void theReferenceDecryptsWhatItEncrypts(int length) throws GeneralSecurityException {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] aad = random(length % 50);
        byte[] plaintext = random(length);
        byte[] ciphertext = encrypt(nonce, List.of(heap(aad)), plaintext);
        assertArrayEquals(plaintext, reference(Cipher.DECRYPT_MODE, keyBytes(), nonce.bytes(), aad, ciphertext));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 15, 16, 17, 1000, 100_000})
    void itDecryptsWhatTheReferenceEncrypts(int length) throws GeneralSecurityException {
        byte[] nonce = random(XAes256Gcm.NONCE_LENGTH);
        byte[] aad = random(length % 50);
        byte[] plaintext = random(length);
        byte[] ciphertext = reference(Cipher.ENCRYPT_MODE, keyBytes(), nonce, aad, plaintext);
        try (Secret decrypted = XAes256Gcm.decrypt(memory, key, heap(nonce), List.of(heap(aad)), heap(ciphertext))) {
            assertArrayEquals(plaintext, decrypted.withBytes(byte[]::clone));
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 17, 65_536, 65_537, 3 << 20})
    void decryptsDataThatIsNotSecretIntoTheHeap(int length) throws GeneralSecurityException {
        byte[] nonce = random(XAes256Gcm.NONCE_LENGTH);
        byte[] aad = random(length % 50);
        byte[] plaintext = random(length);
        byte[] ciphertext = reference(Cipher.ENCRYPT_MODE, keyBytes(), nonce, aad, plaintext);
        byte[] document = new byte[length];
        key.withSegment(k -> {
            XAes256Gcm.decryptNotSecret(k, heap(nonce), List.of(heap(aad)), heap(ciphertext), heap(document));
            return null;
        });
        assertArrayEquals(plaintext, document);
    }

    /** A changed byte anywhere, the tag included, and the caller's array holds only zeros. */
    @Test
    void dataThatIsNotSecretIsZeroedUnlessTheTagVerifies() {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(), random(200_000));
        for (int i : new int[]{0, 100_000, ciphertext.length - 16, ciphertext.length - 1}) {
            byte[] changed = ciphertext.clone();
            changed[i] ^= 1;
            byte[] document = new byte[200_000];
            Arrays.fill(document, (byte) 0x55);
            MemorySegment nonceBytes = heap(nonce.bytes());
            List<MemorySegment> none = List.of();
            assertThrows(AuthenticationException.class, () -> key.withSegment(k -> {
                XAes256Gcm.decryptNotSecret(k, nonceBytes, none, heap(changed), heap(document));
                return null;
            }));
            assertArrayEquals(new byte[200_000], document, "byte " + i);
        }
    }

    @Test
    void dataThatIsNotSecretMayNotOverlapTheCiphertext() {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(), random(64));
        byte[] before = ciphertext.clone();
        MemorySegment nonceBytes = heap(nonce.bytes());
        List<MemorySegment> none = List.of();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            XAes256Gcm.decryptNotSecret(k, nonceBytes, none, heap(ciphertext), heap(ciphertext));
            return null;
        }));
        assertEquals("The output overlaps the memory the call reads", e.getMessage());
        assertArrayEquals(before, ciphertext);
    }

    @Test
    void associatedDataInPartsIsTheSameAsInOne() throws GeneralSecurityException {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] aad = random(40);
        byte[] plaintext = random(64);
        byte[] ciphertext = encrypt(nonce, List.of(heap(aad).asSlice(0, 13), heap(aad).asSlice(13)), plaintext);
        assertArrayEquals(plaintext, reference(Cipher.DECRYPT_MODE, keyBytes(), nonce.bytes(), aad, ciphertext));
    }

    @Test
    void changingAnyByteFailsAndLeavesNoPlaintext() {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] aad = random(8);
        byte[] ciphertext = encrypt(nonce, List.of(heap(aad)), random(20));
        for (int i = 0; i < ciphertext.length; i++) {
            byte[] changed = ciphertext.clone();
            changed[i] ^= 1;
            assertFailsAndZeroes(nonce.bytes(), aad, changed);
        }
        for (int i = 0; i < XAes256Gcm.NONCE_LENGTH; i++) {
            byte[] changed = nonce.bytes();
            changed[i] ^= 1;
            assertFailsAndZeroes(changed, aad, ciphertext);
        }
        byte[] changedAad = aad.clone();
        changedAad[3] ^= 1;
        assertFailsAndZeroes(nonce.bytes(), changedAad, ciphertext);
        assertFailsAndZeroes(nonce.bytes(), new byte[0], ciphertext);
    }

    private void assertFailsAndZeroes(byte[] nonce, byte[] aad, byte[] ciphertext) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ciphertext.length - XAes256Gcm.TAG_LENGTH);
            out.fill((byte) 0x55);
            assertThrows(AuthenticationException.class, () -> key.withSegment(k -> {
                XAes256Gcm.decrypt(k, heap(nonce), List.of(heap(aad)), heap(ciphertext), out);
                return null;
            }));
            assertArrayEquals(new byte[(int) out.byteSize()], out.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void theWrongKeyFailsAuthentication() {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(), random(10));
        MemorySegment nonceBytes = heap(nonce.bytes());
        MemorySegment input = heap(ciphertext);
        List<MemorySegment> none = List.of();
        try (Secret other = RandomBytes.secret(memory, XAes256Gcm.KEY_LENGTH)) {
            assertThrows(AuthenticationException.class,
                    () -> XAes256Gcm.decrypt(memory, other, nonceBytes, none, input));
        }
    }

    @Test
    void aNonceIsUsedOnceAndIsRandom() {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        encrypt(nonce, List.of(), random(4));
        assertTrue(nonce.isSpent());
        List<MemorySegment> none = List.of();
        byte[] plaintext = random(4);
        IllegalStateException again = assertThrows(IllegalStateException.class,
                () -> encrypt(nonce, none, plaintext));
        assertEquals("This nonce was used already: an XAES-256-GCM nonce is used once", again.getMessage());
        XAes256Gcm.Nonce other = XAes256Gcm.nonce();
        assertEquals(XAes256Gcm.NONCE_LENGTH, other.bytes().length);
        assertFalse(Arrays.equals(nonce.bytes(), other.bytes()));
        byte[] header = new byte[25];
        other.copyTo(heap(header).asSlice(1));
        assertArrayEquals(other.bytes(), Arrays.copyOfRange(header, 1, 25));
        assertTrue(other.toString().startsWith("Nonce[" + HEX.formatHex(other.bytes())), other.toString());
    }

    @Test
    void aFailedEncryptionSpendsTheNonceAndLeavesNoOutput() {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] out = new byte[19];
        assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            XAes256Gcm.encrypt(k, nonce, List.of(), heap(new byte[4]), heap(out));
            return null;
        }));
        assertTrue(nonce.isSpent());
    }

    @Test
    void malformedInputIsRefused() {
        List<MemorySegment> none = List.of();
        MemorySegment shortNonce = heap(new byte[12]);
        MemorySegment nonce24 = heap(new byte[24]);
        MemorySegment bytes32 = heap(new byte[32]);
        MemorySegment bytes15 = heap(new byte[15]);
        assertThrows(IllegalArgumentException.class,
                () -> XAes256Gcm.decrypt(memory, key, shortNonce, none, bytes32));
        assertThrows(IllegalArgumentException.class, () -> XAes256Gcm.decrypt(memory, key, nonce24, none, bytes15));
        IllegalArgumentException shortOut = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            XAes256Gcm.encrypt(k, XAes256Gcm.nonce(), List.of(), heap(new byte[4]), heap(new byte[19]));
            return null;
        }));
        assertEquals("The output needs 20 bytes, not 19", shortOut.getMessage());
        IllegalArgumentException readOnly = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            XAes256Gcm.encrypt(k, XAes256Gcm.nonce(), List.of(), heap(new byte[4]),
                    heap(new byte[20]).asReadOnly());
            return null;
        }));
        assertEquals("The output is read-only", readOnly.getMessage());
        XAes256Gcm.Nonce fresh = XAes256Gcm.nonce();
        MemorySegment empty = heap(new byte[0]);
        MemorySegment bytes16 = heap(new byte[16]);
        IllegalArgumentException heapKey = assertThrows(IllegalArgumentException.class,
                () -> XAes256Gcm.encrypt(bytes32, fresh, none, empty, bytes16));
        assertTrue(heapKey.getMessage().contains("native memory"), heapKey.getMessage());
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, none, random(10));
        IllegalArgumentException heapOut = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            XAes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(), heap(ciphertext), heap(new byte[10]));
            return null;
        }));
        assertTrue(heapOut.getMessage().contains("native memory"), heapOut.getMessage());
    }

    @Test
    void anOutputThatOverlapsWhatTheCallReadsIsRefused() {
        byte[] buffer = random(64);
        byte[] before = buffer.clone();
        IllegalArgumentException inPlace = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            XAes256Gcm.encrypt(k, XAes256Gcm.nonce(), List.of(), heap(buffer).asSlice(0, 32),
                    heap(buffer).asSlice(0, 48));
            return null;
        }));
        assertEquals("The output overlaps the memory the call reads", inPlace.getMessage());
        assertArrayEquals(before, buffer);
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(), random(32));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, ciphertext);
            MemorySegment aad = arena.allocate(8);
            IllegalArgumentException overInput = assertThrows(IllegalArgumentException.class,
                    () -> key.withSegment(k -> {
                        XAes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(), input, input.asSlice(8, 32));
                        return null;
                    }));
            assertEquals("The output overlaps the memory the call reads", overInput.getMessage());
            assertArrayEquals(ciphertext, input.toArray(ValueLayout.JAVA_BYTE));
            MemorySegment rawKey = arena.allocateFrom(ValueLayout.JAVA_BYTE, keyBytes());
            MemorySegment nonceBytes = heap(nonce.bytes());
            MemorySegment heapInput = heap(ciphertext);
            List<MemorySegment> none = List.of();
            assertThrows(IllegalArgumentException.class,
                    () -> XAes256Gcm.decrypt(rawKey, nonceBytes, none, heapInput, rawKey));
            assertArrayEquals(keyBytes(), rawKey.toArray(ValueLayout.JAVA_BYTE));
            assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
                XAes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(aad), heap(ciphertext), aad);
                return null;
            }));
        }
    }
}
