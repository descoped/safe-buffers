package io.descoped.safe.test;

import io.descoped.safe.Utf8;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Utf8Test {

    @Test
    void validTextIsValid() {
        assertTrue(Utf8.isValid(segment("plain ASCII".getBytes(StandardCharsets.US_ASCII))));
        assertTrue(Utf8.isValid(segment("æøå € 𝄞".getBytes(StandardCharsets.UTF_8))));
        assertTrue(Utf8.isValid(segment(new byte[0])), "empty");
    }

    @Test
    void invalidBytesAreNot() {
        assertFalse(Utf8.isValid(segment(new byte[]{(byte) 0xC3})), "a truncated sequence");
        assertFalse(Utf8.isValid(segment(new byte[]{(byte) 0xC0, (byte) 0x80})), "an overlong NUL");
        assertFalse(Utf8.isValid(segment(new byte[]{(byte) 0xED, (byte) 0xA0, (byte) 0x80})), "a surrogate");
        assertFalse(Utf8.isValid(segment(new byte[]{(byte) 0xFF})), "never in UTF-8");
    }

    @Test
    void nullIsRefused() {
        assertThrows(NullPointerException.class, () -> Utf8.isValid(null));
    }

    private static MemorySegment segment(byte[] bytes) {
        return Arena.ofAuto().allocate(bytes.length).copyFrom(MemorySegment.ofArray(bytes));
    }
}
