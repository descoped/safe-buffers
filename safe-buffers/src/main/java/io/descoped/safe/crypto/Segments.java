package io.descoped.safe.crypto;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/** Argument checks shared by the cryptography. */
final class Segments {

    /** The name of what a call writes, in its argument checks. */
    static final String OUTPUT = "output";

    private Segments() {
    }

    /** A segment that holds or receives a secret: native memory only, so no secret bytes are on the Java heap. */
    static MemorySegment secret(MemorySegment segment, String name) {
        Objects.requireNonNull(segment, name);
        if (!segment.isNative()) {
            throw new IllegalArgumentException("The " + name + " must be in native memory, such as a Secret's segment,"
                    + " not on the Java heap");
        }
        return segment;
    }

    /** A segment the call writes to. */
    static MemorySegment writable(MemorySegment segment, String name, long length) {
        Objects.requireNonNull(segment, name);
        if (segment.byteSize() < length) {
            throw new IllegalArgumentException("The " + name + " needs " + length + " bytes, not "
                    + segment.byteSize());
        }
        if (segment.isReadOnly()) {
            throw new IllegalArgumentException("The " + name + " is read-only");
        }
        return segment;
    }

    /**
     * The part of the output a call writes shares no byte with what it reads: OpenSSL's result is undefined when they
     * overlap, and wiping the output on a failure would wipe the caller's input.
     */
    static void separate(MemorySegment written, String name, Iterable<MemorySegment> read) {
        for (MemorySegment segment : read) {
            // An empty segment reads nothing, wherever its address is
            if (segment.byteSize() > 0 && written.asOverlappingSlice(segment).isPresent()) {
                throw new IllegalArgumentException("The " + name + " overlaps the memory the call reads");
            }
        }
    }

    static boolean allNative(MemorySegment... segments) {
        for (MemorySegment segment : segments) {
            if (!segment.isNative()) {
                return false;
            }
        }
        return true;
    }
}
