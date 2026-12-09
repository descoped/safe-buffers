package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Aes256Gcm;
import io.descoped.safe.crypto.AuthenticationException;
import io.descoped.safe.crypto.RandomBytes;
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
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link Aes256Gcm} (OpenSSL) against NIST's test cases and against the JDK, both ways. */
class Aes256GcmTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final Random RANDOM = new Random(42);

    private SecretMemory memory;
    private Secret key;

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
        key = RandomBytes.secret(memory, Aes256Gcm.KEY_LENGTH);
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

    private byte[] keyBytes() {
        return key.withBytes(byte[]::clone);
    }

    /** Encrypts with safe-buffers into a heap array: the ciphertext and then the tag. */
    private byte[] encrypt(Aes256Gcm.Nonce nonce, List<MemorySegment> aad, byte[] plaintext) {
        byte[] out = new byte[plaintext.length + Aes256Gcm.TAG_LENGTH];
        key.withSegment(k -> {
            Aes256Gcm.encrypt(k, nonce, aad, heap(plaintext), heap(out));
            return null;
        });
        return out;
    }

    private static byte[] jceEncrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(plaintext);
    }

    private static byte[] jceDecrypt(byte[] key, byte[] nonce, List<byte[]> aad, byte[] ciphertext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        aad.forEach(cipher::updateAAD);
        return cipher.doFinal(ciphertext);
    }

    /**
     * The AES-256 test cases 13 to 16 of the GCM specification (McGrew and Viega, also in NIST's validation suite):
     * key, nonce, associated data, plaintext, ciphertext and tag. Decryption only: encryption never takes a nonce.
     */
    @ParameterizedTest
    @CsvSource({
            "0000000000000000000000000000000000000000000000000000000000000000, 000000000000000000000000, '', '', '',"
                    + " 530f8afbc74536b9a963b4f1c4cb738b",
            "0000000000000000000000000000000000000000000000000000000000000000, 000000000000000000000000, '',"
                    + " 00000000000000000000000000000000, cea7403d4d606b6e074ec5d3baf39d18,"
                    + " d0d1c8a799996bf0265b98b5d48ab919",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308, cafebabefacedbaddecaf888, '',"
                    + " d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                    + "b16aedf5aa0de657ba637b391aafd255,"
                    + " 522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838"
                    + "c5f61e6393ba7a0abcc9f662898015ad, b094dac5d93471bdec1a502270e3cc6c",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308, cafebabefacedbaddecaf888,"
                    + " feedfacedeadbeeffeedfacedeadbeefabaddad2,"
                    + " d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                    + "b16aedf5aa0de657ba637b39,"
                    + " 522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838"
                    + "c5f61e6393ba7a0abcc9f662, 76fc6ece0f4e1768cddf8853bb2d551b"})
    void decryptsTheGcmSpecificationsTestCases(String k, String n, String a, String p, String c, String t)
            throws GeneralSecurityException {
        byte[] ciphertext = HEX.parseHex(c + t);
        // The vectors themselves, checked against the JDK.
        assertArrayEquals(ciphertext, jceEncrypt(HEX.parseHex(k), HEX.parseHex(n), HEX.parseHex(a), HEX.parseHex(p)));
        try (Secret vectorKey = memory.fromBytes(HEX.parseHex(k));
             Secret plaintext = Aes256Gcm.decrypt(memory, vectorKey, heap(HEX.parseHex(n)),
                     List.of(heap(HEX.parseHex(a))), heap(ciphertext))) {
            assertEquals(p, HEX.formatHex(plaintext.withBytes(byte[]::clone)));
        }
    }

    /** Lengths around a block, and one past the 1 MiB steps a heap segment is processed in. */
    @ParameterizedTest
    @ValueSource(ints = {0, 1, 15, 16, 17, 1000, (1 << 20) + 3})
    void theJdkDecryptsWhatItEncrypts(int length) throws GeneralSecurityException {
        byte[] plaintext = random(length);
        byte[] header = random(13);
        byte[] aad = random(7);
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(heap(header), heap(aad)), plaintext);
        assertArrayEquals(plaintext, jceDecrypt(keyBytes(), nonce.bytes(), List.of(header, aad), ciphertext));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 16, 1000, (1 << 20) + 3})
    void itDecryptsWhatTheJdkEncrypts(int length) throws GeneralSecurityException {
        byte[] plaintext = random(length);
        byte[] nonce = random(Aes256Gcm.NONCE_LENGTH);
        byte[] aad = random(20);
        byte[] ciphertext = jceEncrypt(keyBytes(), nonce, aad, plaintext);
        try (Secret decrypted = Aes256Gcm.decrypt(memory, key, heap(nonce), List.of(heap(aad)), heap(ciphertext))) {
            assertArrayEquals(plaintext, decrypted.withBytes(byte[]::clone));
        }
    }

    /** Guarded memory in and out, as a caller keeps a secret plaintext. */
    @Test
    void aSecretPlaintextRoundTripsThroughGuardedMemory() {
        byte[] value = random(100);
        try (Secret plaintext = memory.fromBytes(value.clone())) {
            Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
            byte[] ciphertext = new byte[100 + Aes256Gcm.TAG_LENGTH];
            key.withSegment(k -> plaintext.withSegment(p -> {
                Aes256Gcm.encrypt(k, nonce, List.of(), p, heap(ciphertext));
                return null;
            }));
            try (Secret decrypted = Aes256Gcm.decrypt(memory, key, heap(nonce.bytes()), List.of(),
                    heap(ciphertext))) {
                assertTrue(decrypted.contentEquals(plaintext));
            }
        }
    }

    @Test
    void associatedDataInPartsIsTheSameAsInOne() {
        byte[] plaintext = random(50);
        byte[] a = random(13);
        byte[] b = random(30);
        byte[] ab = new byte[43];
        System.arraycopy(a, 0, ab, 0, 13);
        System.arraycopy(b, 0, ab, 13, 30);
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(heap(a), heap(b)), plaintext);
        try (Secret decrypted = Aes256Gcm.decrypt(memory, key, heap(nonce.bytes()), List.of(heap(ab)),
                heap(ciphertext))) {
            assertArrayEquals(plaintext, decrypted.withBytes(byte[]::clone));
        }
    }

    /** Every byte of the ciphertext, the tag, the nonce and the associated data is authenticated. */
    @Test
    void changingAnyByteFailsAndLeavesNoPlaintext() {
        byte[] plaintext = random(40);
        byte[] aad = random(13);
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(heap(aad)), plaintext);
        byte[] n = nonce.bytes();
        List<byte[]> parts = List.of(ciphertext, n, aad);
        for (byte[] part : parts) {
            for (int i = 0; i < part.length; i++) {
                part[i] ^= 0x01;
                assertFailsAndZeroes(n, aad, ciphertext);
                part[i] ^= 0x01;
            }
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(plaintext.length);
            key.withSegment(k -> {
                Aes256Gcm.decrypt(k, heap(n), List.of(heap(aad)), heap(ciphertext), out);
                return null;
            });
            assertArrayEquals(plaintext, out.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    private void assertFailsAndZeroes(byte[] nonce, byte[] aad, byte[] ciphertext) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ciphertext.length - Aes256Gcm.TAG_LENGTH);
            out.fill((byte) 0x5A);
            AuthenticationException e = assertThrows(AuthenticationException.class, () -> key.withSegment(k -> {
                Aes256Gcm.decrypt(k, heap(nonce), List.of(heap(aad)), heap(ciphertext), out);
                return null;
            }));
            assertTrue(e.getMessage().startsWith("Authentication failed"), e.getMessage());
            assertArrayEquals(new byte[(int) out.byteSize()], out.toArray(ValueLayout.JAVA_BYTE));
        }
        MemorySegment nonceSegment = heap(nonce);
        List<MemorySegment> aadSegments = List.of(heap(aad));
        MemorySegment ciphertextSegment = heap(ciphertext);
        assertThrows(AuthenticationException.class,
                () -> Aes256Gcm.decrypt(memory, key, nonceSegment, aadSegments, ciphertextSegment));
    }

    @Test
    void theWrongKeyFailsAuthentication() {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        MemorySegment ciphertext = heap(encrypt(nonce, List.of(), random(10)));
        MemorySegment nonceBytes = heap(nonce.bytes());
        List<MemorySegment> noAad = List.of();
        try (Secret other = RandomBytes.secret(memory, Aes256Gcm.KEY_LENGTH)) {
            assertThrows(AuthenticationException.class,
                    () -> Aes256Gcm.decrypt(memory, other, nonceBytes, noAad, ciphertext));
        }
    }

    @Test
    void aNonceIsUsedOnce() {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        assertFalse(nonce.isSpent());
        encrypt(nonce, List.of(), random(5));
        assertTrue(nonce.isSpent());
        List<MemorySegment> noAad = List.of();
        byte[] plaintext = random(5);
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> encrypt(nonce, noAad, plaintext));
        assertEquals("This nonce was used already: a GCM nonce is used once", e.getMessage());
    }

    /** Spent when the call starts: a call that then fails does not give it back. */
    @Test
    void aFailedEncryptionSpendsTheNonce() {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        assertThrows(IllegalArgumentException.class,
                () -> key.withSegment(k -> {
                    Aes256Gcm.encrypt(k, nonce, List.of(), heap(new byte[10]), heap(new byte[10]));
                    return null;
                }));
        assertTrue(nonce.isSpent());
        List<MemorySegment> noAad = List.of();
        byte[] plaintext = random(5);
        assertThrows(IllegalStateException.class, () -> encrypt(nonce, noAad, plaintext));
    }

    @Test
    void racingThreadsCannotShareANonce() throws Exception {
        for (int round = 0; round < 20; round++) {
            Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
            int threads = 8;
            CountDownLatch start = new CountDownLatch(1);
            try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
                List<Future<Boolean>> results = new ArrayList<>();
                for (int i = 0; i < threads; i++) {
                    results.add(pool.submit(() -> {
                        start.await();
                        try {
                            encrypt(nonce, List.of(), random(5));
                            return true;
                        } catch (IllegalStateException _) {
                            return false;
                        }
                    }));
                }
                start.countDown();
                int used = 0;
                for (Future<Boolean> result : results) {
                    used += result.get() ? 1 : 0;
                }
                assertEquals(1, used);
            }
        }
    }

    @Test
    void noncesAreRandomAndTheirBytesAreACopy() {
        Aes256Gcm.Nonce a = Aes256Gcm.nonce();
        Aes256Gcm.Nonce b = Aes256Gcm.nonce();
        assertFalse(Arrays.equals(a.bytes(), b.bytes()));
        byte[] copy = a.bytes();
        copy[0] ^= 1;
        assertFalse(Arrays.equals(copy, a.bytes()));
        byte[] header = new byte[13];
        a.copyTo(heap(header).asSlice(1));
        assertArrayEquals(a.bytes(), Arrays.copyOfRange(header, 1, 13));
    }

    @Test
    void theKeyMustBe32BytesOfNativeMemory() {
        MemorySegment heapKey = heap(new byte[32]);
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        List<MemorySegment> noAad = List.of();
        MemorySegment empty = heap(new byte[0]);
        MemorySegment out = heap(new byte[16]);
        IllegalArgumentException onHeap = assertThrows(IllegalArgumentException.class,
                () -> Aes256Gcm.encrypt(heapKey, nonce, noAad, empty, out));
        assertTrue(onHeap.getMessage().contains("native memory"), onHeap.getMessage());
        try (Secret shortKey = memory.fromBytes(new byte[16])) {
            IllegalArgumentException length = assertThrows(IllegalArgumentException.class,
                    () -> shortKey.withSegment(k -> {
                        Aes256Gcm.encrypt(k, Aes256Gcm.nonce(), List.of(), heap(new byte[0]), heap(new byte[16]));
                        return null;
                    }));
            assertEquals("An AES-256 key is 32 bytes, not 16", length.getMessage());
        }
    }

    @Test
    void decryptionWritesOnlyToNativeMemory() {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(), random(10));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            Aes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(), heap(ciphertext), heap(new byte[10]));
            return null;
        }));
        assertTrue(e.getMessage().contains("native memory"), e.getMessage());
    }

    @Test
    void decryptionWritesToAnyNativeMemoryNotOnlyGuarded() {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] plaintext = random(100_000);
        byte[] ciphertext = encrypt(nonce, List.of(), plaintext);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(plaintext.length);
            key.withSegment(k -> {
                Aes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(), heap(ciphertext), out);
                return null;
            });
            assertArrayEquals(plaintext, out.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void encryptionRefusesAnOutputThatOverlapsWhatItReads() {
        byte[] buffer = random(64);
        byte[] before = buffer.clone();
        MemorySegment plaintext = heap(buffer).asSlice(0, 32);
        IllegalArgumentException inPlace = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            Aes256Gcm.encrypt(k, Aes256Gcm.nonce(), List.of(), plaintext, heap(buffer).asSlice(0, 48));
            return null;
        }));
        assertEquals("The output overlaps the memory the call reads", inPlace.getMessage());
        MemorySegment aad = heap(buffer).asSlice(40, 8);
        IllegalArgumentException overAad = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            Aes256Gcm.encrypt(k, Aes256Gcm.nonce(), List.of(aad), heap(new byte[0]), heap(buffer).asSlice(32, 16));
            return null;
        }));
        assertEquals("The output overlaps the memory the call reads", overAad.getMessage());
        assertArrayEquals(before, buffer);
        key.withSegment(k -> {
            Aes256Gcm.encrypt(k, Aes256Gcm.nonce(), List.of(heap(buffer).asSlice(20, 0)), heap(new byte[0]),
                    heap(buffer).asSlice(0, 16));
            return null;
        });
        key.withSegment(k -> {
            Aes256Gcm.encrypt(k, Aes256Gcm.nonce(), List.of(), heap(buffer).asSlice(0, 16),
                    heap(buffer).asSlice(16, 32));
            return null;
        });
    }

    @Test
    void decryptionRefusesAnOutputThatOverlapsWhatItReads() {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] ciphertext = encrypt(nonce, List.of(), random(32));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buffer = arena.allocate(ciphertext.length + 32);
            MemorySegment.copy(heap(ciphertext), 0, buffer, 0, ciphertext.length);
            MemorySegment input = buffer.asSlice(0, ciphertext.length);
            IllegalArgumentException inPlace = assertThrows(IllegalArgumentException.class,
                    () -> key.withSegment(k -> {
                        Aes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(), input, buffer.asSlice(8, 32));
                        return null;
                    }));
            assertEquals("The output overlaps the memory the call reads", inPlace.getMessage());
            MemorySegment rawKey = arena.allocateFrom(ValueLayout.JAVA_BYTE, keyBytes());
            MemorySegment nonceBytes = heap(nonce.bytes());
            List<MemorySegment> noAad = List.of();
            MemorySegment sealed = heap(ciphertext);
            IllegalArgumentException overKey = assertThrows(IllegalArgumentException.class,
                    () -> Aes256Gcm.decrypt(rawKey, nonceBytes, noAad, sealed, rawKey));
            assertEquals("The output overlaps the memory the call reads", overKey.getMessage());
            assertArrayEquals(keyBytes(), rawKey.toArray(ValueLayout.JAVA_BYTE));
            MemorySegment aad = buffer.asSlice(ciphertext.length, 8);
            IllegalArgumentException overAad = assertThrows(IllegalArgumentException.class,
                    () -> key.withSegment(k -> {
                        Aes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(aad), heap(ciphertext),
                                buffer.asSlice(ciphertext.length, 32));
                        return null;
                    }));
            assertEquals("The output overlaps the memory the call reads", overAad.getMessage());
            assertArrayEquals(ciphertext, input.toArray(ValueLayout.JAVA_BYTE));
            MemorySegment out = buffer.asSlice(ciphertext.length, 32);
            key.withSegment(k -> {
                Aes256Gcm.decrypt(k, heap(nonce.bytes()), List.of(), input, out);
                return null;
            });
        }
    }

    @Test
    void malformedInputIsNotAnAuthenticationFailure() {
        List<MemorySegment> noAad = List.of();
        MemorySegment shortNonce = heap(new byte[12]);
        MemorySegment shorterThanATag = heap(new byte[15]);
        MemorySegment longNonce = heap(new byte[16]);
        MemorySegment ciphertext = heap(new byte[32]);
        assertThrows(IllegalArgumentException.class,
                () -> Aes256Gcm.decrypt(memory, key, shortNonce, noAad, shorterThanATag));
        assertThrows(IllegalArgumentException.class,
                () -> Aes256Gcm.decrypt(memory, key, longNonce, noAad, ciphertext));
        IllegalArgumentException shortOut = assertThrows(IllegalArgumentException.class, () -> key.withSegment(k -> {
            Aes256Gcm.encrypt(k, Aes256Gcm.nonce(), List.of(), heap(new byte[4]), heap(new byte[19]));
            return null;
        }));
        assertEquals("The output needs 20 bytes, not 19", shortOut.getMessage());
        assertTrue(SafeBuffersException.class.isAssignableFrom(AuthenticationException.class));
    }
}
