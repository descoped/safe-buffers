package io.descoped.safe.crypto;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/** Argument checks shared by the cryptography. */
final class Segments {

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

    static boolean allNative(MemorySegment... segments) {
        for (MemorySegment segment : segments) {
            if (!segment.isNative()) {
                return false;
            }
        }
        return true;
    }
}
