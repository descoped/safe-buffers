package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.crypto.Capability;
import io.descoped.safe.crypto.Sha256;
import io.descoped.safe.tls.TlsContext;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

/**
 * Run in a child JVM by {@link CapabilityTest}, so that the self-tests run in a process of their own, under the
 * OpenSSL configuration its environment names ({@code OPENSSL_CONF}). Prints what is available, whether requiring
 * every capability passes, and whether SHA-256 and a TLS context work, each on a line of its own; the library's log
 * goes to the same output.
 */
public final class CapabilityProbe {

    private CapabilityProbe() {
    }

    public static void main(String[] args) {
        System.out.println("AVAILABLE " + Capability.available());
        try {
            Capability.require(Capability.values());
            System.out.println("REQUIRED");
        } catch (SafeBuffersException e) {
            System.out.println("NOT REQUIRED " + e.getMessage());
        }
        try (Arena arena = Arena.ofConfined()) {
            Sha256.digest(MemorySegment.ofArray(new byte[]{1}), arena.allocate(Sha256.LENGTH));
            System.out.println("SHA-256 DONE");
        } catch (SafeBuffersException e) {
            System.out.println("SHA-256 REFUSED " + e.getMessage());
        }
        try (TlsContext _ = TlsContext.create(null)) {
            System.out.println("TLS DONE");
        } catch (SafeBuffersException e) {
            System.out.println("TLS REFUSED " + e.getMessage());
        }
    }
}
