package io.descoped.safe.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretBase64;
import io.descoped.safe.SecretBase64.Alphabet;
import io.descoped.safe.SecretMemory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link SecretBase64}: RFC 4648's vectors, the JDK's encoder both alphabets, and every malformed form refused. */
class SecretBase64Test {

    private static final String STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final String URL_SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static final Random RANDOM = new Random(64);

    private SecretMemory memory;

    @BeforeEach
    void open() {
        memory = SecretMemory.create(Map.of());
    }

    @AfterEach
    void close() {
        memory.close();
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private byte[] decode(byte[] text, Alphabet alphabet) {
        try (Secret encoded = memory.fromBytes(text);
             Secret decoded = SecretBase64.decode(memory, encoded, alphabet)) {
            return decoded.withBytes(byte[]::clone);
        }
    }

    /** Whether {@code text} is refused; a refusal says nothing about the text. */
    private boolean refused(byte[] text, Alphabet alphabet) {
        try (Secret encoded = memory.fromBytes(text)) {
            SecretBase64.decode(memory, encoded, alphabet).close();
            return false;
        } catch (IllegalArgumentException e) {
            String message = e.getMessage();
            assertTrue(message.equals("The text is not strict Base64 in the " + alphabet + " alphabet")
                    || message.equals("Base64 text is a non-zero multiple of 4 characters long, not " + text.length),
                    message);
            return true;
        }
    }

    /** RFC 4648, section 10, but for the empty string: a secret is never empty. */
    @ParameterizedTest
    @CsvSource({"f, Zg==", "fo, Zm8=", "foo, Zm9v", "foob, Zm9vYg==", "fooba, Zm9vYmE=", "foobar, Zm9vYmFy"})
    void decodesRfc4648sVectors(String plain, String encoded) {
        for (Alphabet alphabet : Alphabet.values()) {
            assertArrayEquals(ascii(plain), decode(ascii(encoded), alphabet), alphabet.name());
        }
        try (Arena arena = Arena.ofConfined()) {
            assertEquals(plain.length(), SecretBase64.decodedLength(arena.allocateFrom(encoded)
                    .asSlice(0, encoded.length())));
        }
    }

    @ParameterizedTest
    @EnumSource(Alphabet.class)
    void decodesWhatTheJdkEncodes(Alphabet alphabet) {
        Base64.Encoder encoder = alphabet == Alphabet.STANDARD ? Base64.getEncoder() : Base64.getUrlEncoder();
        for (int length = 1; length <= 200; length++) {
            byte[] bytes = new byte[length];
            RANDOM.nextBytes(bytes);
            assertArrayEquals(bytes, decode(encoder.encode(bytes), alphabet), "length " + length);
        }
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        byte[] text = encoder.encode(key);
        assertEquals(44, text.length);
        assertArrayEquals(key, decode(text, alphabet));
    }

    /** Every byte value at every position of a quad: only the alphabet's 64 characters decode. */
    @ParameterizedTest
    @EnumSource(Alphabet.class)
    void onlyTheAlphabetsCharactersAreAccepted(Alphabet alphabet) {
        String characters = alphabet == Alphabet.STANDARD ? STANDARD : URL_SAFE;
        for (int position = 0; position < 4; position++) {
            for (int c = 0; c < 256; c++) {
                byte[] text = ascii("QUJD");
                text[position] = (byte) c;
                boolean valid = characters.indexOf(c) >= 0;
                assertEquals(!valid, refused(text, alphabet), "byte " + c + " at " + position);
            }
        }
    }

    @Test
    void theOtherAlphabetsTwoCharactersAreRefused() {
        assertTrue(refused(ascii("ab+/"), Alphabet.URL_SAFE));
        assertTrue(refused(ascii("ab-_"), Alphabet.STANDARD));
        assertArrayEquals(Base64.getDecoder().decode("ab+/"), decode(ascii("ab+/"), Alphabet.STANDARD));
        assertArrayEquals(Base64.getUrlDecoder().decode("ab-_"), decode(ascii("ab-_"), Alphabet.URL_SAFE));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Zg", "Zg=", "Zm8", "Zm9vY", "Zg===", "Zm9vYg=", // lengths that are not a multiple of 4
            "Zm9vYmFy====", "Z===", "====", "=Zg=", "Z=g=", "Zg=a", "Zm=v", // padding in the wrong place
            "Zh==", "Zm9=", "Zm8B", // fine at their length, but Zh== and Zm9= leave bits set
            " Zg=", "Zg==\n", "Zm9v\r\n", "Zm 9", "Zm9v\tZm9v", "Zm9v\u0000"}) // whitespace and control characters
    void malformedTextIsRefused(String text) {
        // Zm8B is the one valid text in the list, next to the two that differ from it only in their leftover bits
        boolean valid = text.equals("Zm8B");
        for (Alphabet alphabet : Alphabet.values()) {
            assertEquals(!valid, refused(ascii(text), alphabet), text + " in " + alphabet);
        }
    }

    @Test
    void aRefusalLeavesNothingDecodedAndNamesNoCharacter() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = arena.allocateFrom("Zm9vYmFyZm9vYmF!").asSlice(0, 16);
            MemorySegment out = arena.allocate(12);
            out.fill((byte) 0x55);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> SecretBase64.decode(text, Alphabet.STANDARD, out));
            assertEquals("The text is not strict Base64 in the STANDARD alphabet", e.getMessage());
            assertArrayEquals(new byte[12], out.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void theOutputIsCheckedBeforeAnythingIsWritten() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = arena.allocateFrom("Zm9vYmFy").asSlice(0, 8);
            MemorySegment heap = MemorySegment.ofArray(new byte[6]);
            assertTrue(assertThrows(IllegalArgumentException.class,
                    () -> SecretBase64.decode(text, Alphabet.STANDARD, heap)).getMessage().contains("native memory"));
            MemorySegment heapText = MemorySegment.ofArray(ascii("Zm9vYmFy"));
            assertTrue(assertThrows(IllegalArgumentException.class,
                    () -> SecretBase64.decodedLength(heapText)).getMessage().contains("native memory"));
            MemorySegment small = arena.allocate(5);
            assertEquals("The output needs 6 bytes, not 5", assertThrows(IllegalArgumentException.class,
                    () -> SecretBase64.decode(text, Alphabet.STANDARD, small)).getMessage());
            MemorySegment readOnly = arena.allocate(6).asReadOnly();
            assertEquals("The output is read-only", assertThrows(IllegalArgumentException.class,
                    () -> SecretBase64.decode(text, Alphabet.STANDARD, readOnly)).getMessage());
            MemorySegment inPlace = text.asSlice(2, 6);
            assertEquals("The output overlaps the Base64 text", assertThrows(IllegalArgumentException.class,
                    () -> SecretBase64.decode(text, Alphabet.STANDARD, inPlace)).getMessage());
            MemorySegment empty = arena.allocate(0);
            assertThrows(IllegalArgumentException.class, () -> SecretBase64.decodedLength(empty));
            MemorySegment out = arena.allocate(8);
            assertEquals(6, SecretBase64.decode(text, Alphabet.STANDARD, out));
            assertArrayEquals(ascii("foobar"), out.asSlice(0, 6).toArray(ValueLayout.JAVA_BYTE));
        }
    }
}
