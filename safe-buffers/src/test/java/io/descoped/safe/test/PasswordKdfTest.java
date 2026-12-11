package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.crypto.Capability;
import io.descoped.safe.crypto.Pbkdf2;
import io.descoped.safe.crypto.RandomBytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link Pbkdf2} against the JDK, and {@link Argon2id} against known answers from the reference implementation
 * (phc-winner-argon2's {@code argon2} command). Argon2id needs {@link Capability#ARGON2ID} (OpenSSL 3.2 or later):
 * where it is not available, these tests check that it refuses clearly. Which of the two a CI job sees is fixed by
 * {@link CapabilityTest}.
 */
class PasswordKdfTest {

    private static final HexFormat HEX = HexFormat.of();

    private SecretMemory memory;

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
    }

    @AfterEach
    void close() {
        memory.close();
    }

    private Secret password(String text) {
        return memory.fromBytes(text.getBytes(StandardCharsets.UTF_8));
    }

    private static MemorySegment heap(byte[] bytes) {
        return MemorySegment.ofArray(bytes);
    }

    private static byte[] jcePbkdf2(String password, byte[] salt, int iterations, int length)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 8 * length);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    @ParameterizedTest
    @CsvSource({
            "password, 16, 600000, 32",
            "'pässwörd, with UTF-8', 32, 600001, 64",
            "x, 17, 650000, 16"})
    void pbkdf2MatchesTheJdk(String text, int saltLength, int iterations, int length)
            throws GeneralSecurityException {
        byte[] salt = new byte[saltLength];
        RandomBytes.fill(heap(salt));
        try (Secret password = password(text);
             Secret key = Pbkdf2.derive(memory, password, heap(salt), iterations, length)) {
            assertEquals(length, key.length());
            assertArrayEquals(jcePbkdf2(text, salt, iterations, length), key.withBytes(byte[]::clone));
        }
    }

    @Test
    void pbkdf2RefusesWeakParameters() {
        MemorySegment salt = heap(new byte[16]);
        MemorySegment shortSalt = heap(new byte[15]);
        try (Secret password = password("password")) {
            assertEquals("PBKDF2 needs at least 600000 iterations, not 599999",
                    assertThrows(IllegalArgumentException.class,
                            () -> Pbkdf2.derive(memory, password, salt, 599_999, 32)).getMessage());
            assertEquals("A salt is at least 16 bytes, not 15", assertThrows(IllegalArgumentException.class,
                    () -> Pbkdf2.derive(memory, password, shortSalt, 600_000, 32)).getMessage());
            assertEquals("The key needs at least 16 bytes, not 15", assertThrows(IllegalArgumentException.class,
                    () -> Pbkdf2.derive(memory, password, salt, 600_000, 15)).getMessage());
        }
        try (Secret empty = memory.fromBytes(new byte[0])) {
            assertEquals("The password is empty", assertThrows(IllegalArgumentException.class,
                    () -> Pbkdf2.derive(memory, empty, salt, 600_000, 32)).getMessage());
        }
    }

    /** The raw shapes take a password and write a key only in native memory. */
    @Test
    void secretsOnTheHeapAreRefused() {
        MemorySegment salt = heap(new byte[16]);
        MemorySegment heapPassword = heap("password".getBytes(StandardCharsets.UTF_8));
        MemorySegment heapKey = heap(new byte[32]);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(32);
            IllegalArgumentException password = assertThrows(IllegalArgumentException.class,
                    () -> Pbkdf2.derive(heapPassword, salt, 600_000, out));
            assertTrue(password.getMessage().startsWith("The password must be in native memory"),
                    password.getMessage());
            MemorySegment nativePassword = arena.allocateFrom("password");
            IllegalArgumentException key = assertThrows(IllegalArgumentException.class,
                    () -> Argon2id.derive(nativePassword, salt, Argon2id.Parameters.RECOMMENDED, heapKey));
            assertTrue(key.getMessage().startsWith("The output must be in native memory"), key.getMessage());
        }
    }

    /** Wiping the key after a failure must never wipe the password or the salt it was derived from. */
    @Test
    void theKeyMustNotOverlapThePasswordOrTheSalt() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buffer = arena.allocate(64);
            buffer.fill((byte) 'p');
            MemorySegment password = buffer.asSlice(0, 16);
            MemorySegment salt = buffer.asSlice(16, 16);
            MemorySegment acrossPassword = buffer.asSlice(8, 32);
            MemorySegment acrossSalt = buffer.asSlice(24, 32);
            IllegalArgumentException overPassword = assertThrows(IllegalArgumentException.class,
                    () -> Pbkdf2.derive(password, salt, 600_000, acrossPassword));
            assertEquals("The output overlaps the memory the call reads", overPassword.getMessage());
            IllegalArgumentException overSalt = assertThrows(IllegalArgumentException.class,
                    () -> Pbkdf2.derive(password, salt, 600_000, acrossSalt));
            assertEquals("The output overlaps the memory the call reads", overSalt.getMessage());
            Pbkdf2.derive(password, salt, 600_000, buffer.asSlice(32, 32));
            IllegalArgumentException argon2 = assertThrows(IllegalArgumentException.class,
                    () -> Argon2id.derive(password, salt, Argon2id.Parameters.RECOMMENDED, acrossPassword));
            assertEquals("The output overlaps the memory the call reads", argon2.getMessage());
        }
    }

    /** Whether {@link Capability#ARGON2ID} is available; where it is not, asserts that Argon2id refuses, saying why. */
    private boolean argon2Available() {
        if (Capability.ARGON2ID.isAvailable()) {
            return true;
        }
        String why = assertThrows(SafeBuffersException.class, () -> Capability.require(Capability.ARGON2ID))
                .getMessage();
        assertTrue(why.startsWith("Argon2id needs OpenSSL 3.2 or later; this is OpenSSL 3.")
                || why.startsWith("Argon2id is not available in OpenSSL 3."), why);
        try (Secret password = password("probe")) {
            MemorySegment salt = heap(new byte[16]);
            Argon2id.Parameters parameters = new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB, 2, 1);
            SafeBuffersException refused = assertThrows(SafeBuffersException.class,
                    () -> Argon2id.derive(memory, password, salt, parameters, 16));
            assertEquals(why, refused.getMessage());
        }
        return false;
    }

    /**
     * Known answers from the reference implementation: {@code printf <password> | argon2 <salt> -id -t -k -p -l -r}.
     */
    @ParameterizedTest
    @CsvSource({
            "password, somesaltsomesalt, 19456, 2, 1, 32, 2b5dc4054886ec957ef59c73b661c54dd6fb274590b278f657c6d96aac8fa6d1",
            "correct horse battery staple, NaCl-and-pepper!, 65536, 3, 4, 32,"
                    + " bc0993180e2265b8b7598b0c400bb805f8eabcd393308a8d966b0f579559e7da",
            "pässwörd, 0123456789abcdef0123, 20000, 2, 2, 64,"
                    + " d0c91aed2574fe588a7eb5276716b7dd5e8144fd2b9e46340e5a937d1d5046c5bcc83c855facb984d8eb48b5a8b30f936f"
                    + "5a0ac84e5880e981e028b0ba05072e"})
    void argon2idMatchesTheReferenceImplementation(String text, String salt, int memoryKiB, int passes, int lanes,
                                                   int length, String expected) {
        if (!argon2Available()) {
            return;
        }
        try (Secret password = password(text);
             Secret key = Argon2id.derive(memory, password, heap(salt.getBytes(StandardCharsets.UTF_8)),
                     new Argon2id.Parameters(memoryKiB, passes, lanes), length)) {
            assertEquals(expected, HEX.formatHex(key.withBytes(byte[]::clone)));
        }
    }

    @Test
    void argon2idRefusesWeakParameters() {
        assertEquals("Argon2id needs at least 19456 KiB of memory, not 19455",
                assertThrows(IllegalArgumentException.class,
                        () -> new Argon2id.Parameters(19_455, 2, 1)).getMessage());
        assertEquals("Argon2id needs at least 2 passes, not 1",
                assertThrows(IllegalArgumentException.class,
                        () -> new Argon2id.Parameters(19_456, 1, 1)).getMessage());
        assertEquals("Argon2id needs 1 to 16777215 lanes, not 0",
                assertThrows(IllegalArgumentException.class, () -> new Argon2id.Parameters(19_456, 2, 0)).getMessage());
        assertEquals("Argon2id needs at least 24000 KiB of memory, not 20000",
                assertThrows(IllegalArgumentException.class,
                        () -> new Argon2id.Parameters(20_000, 2, 3000)).getMessage());
        MemorySegment shortSalt = heap(new byte[15]);
        try (Secret password = password("password")) {
            assertEquals("A salt is at least 16 bytes, not 15", assertThrows(IllegalArgumentException.class,
                    () -> Argon2id.derive(memory, password, shortSalt, Argon2id.Parameters.RECOMMENDED, 32))
                    .getMessage());
        }
    }

    @Test
    void differentSaltsGiveDifferentKeys() {
        if (!argon2Available()) {
            return;
        }
        byte[] a = new byte[16];
        byte[] b = new byte[16];
        b[15] = 1;
        Argon2id.Parameters cost = new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB, 2, 1);
        try (Secret password = password("password");
             Secret keyA = Argon2id.derive(memory, password, heap(a), cost, 32);
             Secret keyB = Argon2id.derive(memory, password, heap(b), cost, 32)) {
            assertFalse(keyA.contentEquals(keyB));
        }
    }
}
