package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;

import static io.descoped.safe.internal.OpenSsl.call;

/** An object OpenSSL made for one call, such as a context, freed by {@link #close()} with OpenSSL's free. */
record Native(MemorySegment pointer, MethodHandle free) implements AutoCloseable {

    /** {@code pointer} as made by OpenSSL; {@code NULL} is a failure to {@code make} it. */
    static Native of(OpenSsl ssl, MemorySegment pointer, MethodHandle free, String what) {
        if (pointer.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("OpenSSL made no " + what + ": " + ssl.errors());
        }
        return new Native(pointer, free);
    }

    @Override
    public void close() {
        call(() -> {
            free.invokeExact(pointer);
            return null;
        });
    }
}
