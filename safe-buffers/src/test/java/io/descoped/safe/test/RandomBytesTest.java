package io.descoped.safe.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.RandomBytes;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link RandomBytes}: OpenSSL's generator into guarded memory, native memory and the heap. */
class RandomBytesTest {

    /** Not a test of randomness, which is OpenSSL's: only that the bytes arrive, all of them, and differ. */
    @Test
    void aSecretKeyIsFilledInGuardedMemory() {
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret a = RandomBytes.secret(memory, 32);
             Secret b = RandomBytes.secret(memory, 32);
             Secret empty = RandomBytes.secret(memory, 0)) {
            assertEquals(32, a.length());
            assertEquals(0, empty.length());
            assertFalse(a.contentEquals(b));
            boolean zero = a.withBytes(bytes -> Arrays.equals(bytes, new byte[32]));
            assertFalse(zero);
        }
    }

    @Test
    void publicBytesGoToTheHeapOrNativeMemory() {
        byte[] heap = new byte[(1 << 20) + 5];
        RandomBytes.fill(MemorySegment.ofArray(heap));
        // The tail past the first 1 MiB step is filled too.
        assertFalse(Arrays.equals(Arrays.copyOfRange(heap, 1 << 20, heap.length), new byte[5]));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(64);
            RandomBytes.fill(out);
            assertFalse(Arrays.equals(out.toArray(ValueLayout.JAVA_BYTE), new byte[64]));
            RandomBytes.fillPrivate(out);
            assertFalse(Arrays.equals(out.toArray(ValueLayout.JAVA_BYTE), new byte[64]));
        }
    }

    @Test
    void privateBytesNeverGoToTheHeap() {
        MemorySegment heap = MemorySegment.ofArray(new byte[32]);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> RandomBytes.fillPrivate(heap));
        assertTrue(e.getMessage().startsWith("The output must be in native memory"), e.getMessage());
        try (SecretMemory memory = SecretMemory.create(Map.of())) {
            assertThrows(IllegalArgumentException.class, () -> RandomBytes.secret(memory, -1));
        }
    }
}
