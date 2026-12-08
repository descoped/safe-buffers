package io.descoped.safe;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * UTF-8 checks on memory read in place, for code that works on a {@link Secret} inside its callback and must choose
 * an encoding without a heap copy.
 */
public final class Utf8 {

    private Utf8() {
    }

    /**
     * Whether {@code src} is valid UTF-8, read in place: no byte of it is copied to the heap.
     *
     * @param src the bytes, for example the segment {@link Secret#withSegment} gives
     * @return {@code true} if they are valid UTF-8 (an empty segment is)
     * @throws NullPointerException if {@code src} is {@code null}
     */
    public static boolean isValid(MemorySegment src) {
        Objects.requireNonNull(src, "src");
        return io.descoped.safe.internal.Utf8.isValid(src);
    }
}
