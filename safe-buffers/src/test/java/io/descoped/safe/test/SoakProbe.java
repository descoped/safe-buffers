package io.descoped.safe.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.AuthenticationException;
import io.descoped.safe.crypto.XAes256Gcm;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Run in a child JVM by {@link SoakTest}: {@code calls} decryptions, half with a tag that verifies and half with one
 * that does not, heap and native, through {@code XAes256Gcm.decryptNotSecret} and both {@code XAes256Gcm.decrypt}s
 * (into native memory, and into a new secret). It prints {@code RSS <calls> <KiB>} ten times along the way, and
 * {@code FAILED <n>} at the end. The heap is fixed by the parent, so the resident size grows only if native memory
 * (the library's or OpenSSL's) does.
 */
public final class SoakProbe {

    private static final int SIZE = 100_000;
    private static final int SAMPLES = 10;

    /** The kinds of call, taken in turn; {@link #fails(long)} says which of them fail. */
    private static final int CASES = 8;

    private SoakProbe() {
    }

    /** Whether call {@code i} is one whose tag does not verify. */
    static boolean fails(long i) {
        long c = i % CASES;
        return c == 1 || c == 2 || c == 5 || c == 7;
    }

    /** The key's bytes: a test key, not a secret. */
    private static byte[] filled() {
        byte[] key = new byte[XAes256Gcm.KEY_LENGTH];
        Arrays.fill(key, (byte) 7);
        return key;
    }

    public static void main(String[] args) throws IOException, InterruptedException {
        long calls = Long.parseLong(args[0]);
        try (Arena arena = Arena.ofConfined();
             SecretMemory memory = SecretMemory.create(Map.of());
             Secret secretKey = memory.fromBytes(filled())) {
            MemorySegment key = arena.allocate(XAes256Gcm.KEY_LENGTH);
            MemorySegment.copy(MemorySegment.ofArray(filled()), 0, key, 0, XAes256Gcm.KEY_LENGTH);
            XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
            MemorySegment nonceBytes = MemorySegment.ofArray(nonce.bytes());
            MemorySegment ciphertext = arena.allocate(SIZE + (long) XAes256Gcm.TAG_LENGTH);
            XAes256Gcm.encrypt(key, nonce, List.of(), MemorySegment.ofArray(new byte[SIZE]), ciphertext);
            byte[] good = ciphertext.toArray(ValueLayout.JAVA_BYTE);
            byte[] badTag = good.clone();
            badTag[badTag.length - 1] ^= 1;
            byte[] badText = good.clone();
            badText[3] ^= 1;
            MemorySegment nativeBad = arena.allocate(good.length);
            MemorySegment.copy(MemorySegment.ofArray(badTag), 0, nativeBad, 0, good.length);
            MemorySegment heapOut = MemorySegment.ofArray(new byte[SIZE]);
            MemorySegment nativeOut = arena.allocate(SIZE);
            long failed = 0;
            for (long i = 0; i <= calls; i++) {
                try {
                    switch ((int) (i % CASES)) {
                        case 0 -> XAes256Gcm.decryptNotSecret(key, nonceBytes, List.of(), MemorySegment.ofArray(good),
                                heapOut);
                        case 1 -> XAes256Gcm.decryptNotSecret(key, nonceBytes, List.of(),
                                MemorySegment.ofArray(badTag), heapOut);
                        case 2 -> XAes256Gcm.decryptNotSecret(key, nonceBytes, List.of(),
                                MemorySegment.ofArray(badText), heapOut);
                        case 3 -> XAes256Gcm.decryptNotSecret(key, nonceBytes, List.of(), ciphertext, heapOut);
                        case 4 -> XAes256Gcm.decrypt(key, nonceBytes, List.of(), ciphertext, nativeOut);
                        case 5 -> XAes256Gcm.decrypt(key, nonceBytes, List.of(), nativeBad, nativeOut);
                        // Into a new secret: the slab path, which allocates and, on a failure, frees and wipes
                        case 6 -> XAes256Gcm.decrypt(memory, secretKey, nonceBytes, List.of(), ciphertext).close();
                        default -> XAes256Gcm.decrypt(memory, secretKey, nonceBytes, List.of(), nativeBad).close();
                    }
                } catch (AuthenticationException _) {
                    failed++;
                }
                if (i % Math.max(1, calls / SAMPLES) == 0) {
                    System.gc();
                    System.out.println("RSS " + i + " " + residentKib());
                }
            }
            System.out.println("FAILED " + failed);
        }
    }

    /** The process's resident set size in KiB: {@code /proc} on Linux, {@code ps} elsewhere. */
    private static long residentKib() throws IOException, InterruptedException {
        Path status = Path.of("/proc/self/status");
        if (Files.exists(status)) {
            for (String line : Files.readAllLines(status)) {
                if (line.startsWith("VmRSS:")) {
                    return Long.parseLong(line.replaceAll("\\D", ""));
                }
            }
        }
        Process ps = new ProcessBuilder("ps", "-o", "rss=", "-p", Long.toString(ProcessHandle.current().pid()))
                .start();
        String out = new String(ps.getInputStream().readAllBytes(), StandardCharsets.US_ASCII).trim();
        ps.waitFor();
        return Long.parseLong(out);
    }
}
