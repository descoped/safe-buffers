package io.descoped.safe.test.support.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.test.support.HeapCanary;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The canary gate for the cryptography: a secret handled only through AES-256-GCM (as the plaintext, both ways, and
 * as the key), PBKDF2 or Argon2id (as the password) stays off the heap, in a dump taken after the operation.
 */
class CryptoCanaryTest {

    private static final String SUBJECT = "io.descoped.safe.test.support.test/"
            + "io.descoped.safe.test.support.test.CryptoSubject";
    /** Set where OpenSSL 3.2 or later must be found (CI's OpenSSL 3.5 job), so Argon2id cannot pass by default. */
    private static final String REQUIRE_ARGON2 = "SAFE_BUFFERS_REQUIRE_ARGON2";

    @TempDir
    Path dir;

    @Test
    void aesGcmKeepsThePlaintextOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "aes-plaintext").assertClean();
        assertTrue(run.output().contains("AES true"), run.output());
    }

    @Test
    void aesGcmKeepsTheKeyOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "aes-key").assertClean();
        assertTrue(run.output().contains("AES true"), run.output());
    }

    @Test
    void pbkdf2KeepsThePasswordOffTheHeap() throws Exception {
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "pbkdf2").assertClean();
        assertTrue(run.output().contains("DERIVED 32"), run.output());
    }

    @Test
    void argon2idKeepsThePasswordOffTheHeap() throws Exception {
        if (!argon2Available()) {
            return;
        }
        HeapCanary.Run run = HeapCanary.create(dir).run(SUBJECT, "argon2id").assertClean();
        assertTrue(run.output().contains("DERIVED 32"), run.output());
    }

    /** Argon2id needs OpenSSL 3.2: elsewhere this checks the refusal, or fails where Argon2id is required. */
    private static boolean argon2Available() {
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret password = memory.fromBytes(new byte[]{1});
             Secret _ = Argon2id.derive(memory, password, MemorySegment.ofArray(new byte[16]),
                     new Argon2id.Parameters(Argon2id.Parameters.MIN_MEMORY_KIB, 2, 1), 16)) {
            return true;
        } catch (SafeBuffersException e) {
            assertTrue(e.getMessage().startsWith("Argon2id needs OpenSSL 3.2 or later"), e.getMessage());
            if (System.getenv(REQUIRE_ARGON2) != null) {
                fail(REQUIRE_ARGON2 + " is set, but " + e.getMessage());
            }
            return false;
        }
    }
}
