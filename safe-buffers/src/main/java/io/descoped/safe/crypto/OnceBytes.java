package io.descoped.safe.crypto;

import java.lang.foreign.MemorySegment;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicBoolean;

/** The bytes of a nonce that one encryption may use: spent, atomically, when it starts. Thread-safe. */
final class OnceBytes {

    private final byte[] value;
    private final String rule;
    private final AtomicBoolean spent = new AtomicBoolean();

    OnceBytes(byte[] value, String rule) {
        this.value = value;
        this.rule = rule;
    }

    byte[] bytes() {
        return value.clone();
    }

    /** The bytes, as a segment over a copy. */
    MemorySegment segment() {
        return MemorySegment.ofArray(value.clone());
    }

    void copyTo(MemorySegment out) {
        Segments.writable(out, "output", value.length);
        MemorySegment.copy(MemorySegment.ofArray(value), 0, out, 0, value.length);
    }

    boolean isSpent() {
        return spent.get();
    }

    void spend() {
        if (!spent.compareAndSet(false, true)) {
            throw new IllegalStateException("This nonce was used already: " + rule);
        }
    }

    @Override
    public String toString() {
        return HexFormat.of().formatHex(value) + (isSpent() ? ", spent" : "");
    }
}
