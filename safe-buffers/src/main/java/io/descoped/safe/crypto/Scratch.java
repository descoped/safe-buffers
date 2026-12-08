package io.descoped.safe.crypto;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

/** Native memory for the intermediate values of one call, every byte of it zeroed before it is freed. */
final class Scratch implements AutoCloseable {

    private final Arena arena = Arena.ofConfined();
    private final List<MemorySegment> allocated = new ArrayList<>();

    MemorySegment allocate(long size) {
        MemorySegment segment = arena.allocate(Math.max(1, size));
        allocated.add(segment);
        return segment.asSlice(0, size);
    }

    @Override
    public void close() {
        try {
            for (MemorySegment segment : allocated) {
                segment.fill((byte) 0);
            }
        } finally {
            arena.close();
        }
    }
}
