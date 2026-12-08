package io.descoped.safe.test.support;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.zip.CRC32C;

/**
 * Proves that a code path keeps a secret off the Java heap.
 *
 * <p>A canary, a random value of {@value #LENGTH} letters and digits, is written to a file. A child JVM (the
 * subject) gets the file's path, reads it only through the code under test, reports a checksum of what it read and
 * dumps its whole heap, garbage included ({@link HeapDump}). The dump is then searched for the canary as it would
 * look in any copy: its bytes (also a Latin-1 {@code String}), UTF-16 in either byte order (a {@code char[]} or a
 * UTF-16 {@code String}; a heap dump stores them big-endian, and for an ASCII canary the two byte orders match the
 * same data one byte apart), hex in either case, and Base64 and Base64url at each of the three alignments. Fragments of
 * {@value CanaryScan#FRAGMENT} bytes from the start, middle and end of each form are searched, so a partial copy is
 * found too.
 *
 * <p>The subject must not receive the canary any other way, which is why it runs in a JVM of its own: this one holds
 * the canary on its heap.
 *
 * <pre>{@code
 * HeapCanary.create(dir, "canary=", "\n")
 *         .run("com.example.store.test/com.example.store.test.CanaryReader", "read")
 *         .assertClean();
 * }</pre>
 *
 * <p>The subject runs with native access for {@value #LIBRARY_MODULE}; a library whose own module makes restricted
 * calls too names it with {@link #nativeAccess}.
 */
public final class HeapCanary {

    /** The length of the canary, in ASCII letters and digits. */
    public static final int LENGTH = 48;

    /** The module that always gets native access in the subject: safe-buffers itself. */
    public static final String LIBRARY_MODULE = "io.descoped.safe";

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Duration TIMEOUT = Duration.ofMinutes(2);

    private final Path dir;
    private final byte[] canary;
    private final Path file;
    private final Duration limit;
    private final Map<String, String> environment;
    private final List<String> cleared;
    private final List<String> nativeAccess;

    private HeapCanary(Path dir, byte[] canary, Path file, Duration limit, Map<String, String> environment,
                       List<String> cleared, List<String> nativeAccess) {
        this.dir = dir;
        this.canary = canary;
        this.file = file;
        this.limit = limit;
        this.environment = Map.copyOf(environment);
        this.cleared = List.copyOf(cleared);
        this.nativeAccess = List.copyOf(nativeAccess);
    }

    /**
     * Generates a canary and writes it to {@code canary.secret} in {@code dir}, with no line ending.
     *
     * @param dir a directory of its own, for the canary, the heap dump and the child's error file
     * @return the canary
     * @throws IOException if the file cannot be written
     */
    public static HeapCanary create(Path dir) throws IOException {
        return create(dir, "", "");
    }

    /**
     * Generates a canary and writes it to {@code canary.secret} in {@code dir}, between {@code before} and
     * {@code after} (as UTF-8): for a subject that reads a file format, such as {@code "key="} and {@code "\n"}.
     *
     * @param dir    a directory of its own, for the canary, the heap dump and the child's error file
     * @param before what the file holds before the canary
     * @param after  what the file holds after the canary
     * @return the canary
     * @throws IOException if the file cannot be written
     */
    public static HeapCanary create(Path dir, String before, String after) throws IOException {
        byte[] canary = new byte[LENGTH];
        for (int i = 0; i < LENGTH; i++) {
            canary[i] = (byte) ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length()));
        }
        byte[] prefix = before.getBytes(StandardCharsets.UTF_8);
        byte[] suffix = after.getBytes(StandardCharsets.UTF_8);
        byte[] content = new byte[prefix.length + LENGTH + suffix.length];
        System.arraycopy(prefix, 0, content, 0, prefix.length);
        System.arraycopy(canary, 0, content, prefix.length, LENGTH);
        System.arraycopy(suffix, 0, content, prefix.length + LENGTH, suffix.length);
        Path file = Files.write(dir.resolve("canary.secret"), content);
        return new HeapCanary(dir, canary, file, TIMEOUT, Map.of(), List.of(), List.of(LIBRARY_MODULE));
    }

    /**
     * The same canary, with another limit on how long a subject may run (two minutes by default).
     *
     * @param limit the limit
     * @return the canary with that limit
     */
    public HeapCanary timeout(Duration limit) {
        return new HeapCanary(dir, canary, file, limit, environment, cleared, nativeAccess);
    }

    /**
     * The same canary, with environment variables set for the subject, on top of this JVM's own: for a subject that
     * finds its configuration there.
     *
     * @param variables the variables
     * @return the canary with them
     */
    public HeapCanary environment(Map<String, String> variables) {
        return new HeapCanary(dir, canary, file, limit, variables, cleared, nativeAccess);
    }

    /**
     * The same canary, without the variables of this JVM's environment whose names start with {@code prefix}: so that
     * what the subject finds in its environment is only what {@link #environment} sets.
     *
     * @param prefix the prefix
     * @return the canary without them
     */
    public HeapCanary withoutEnvironment(String prefix) {
        List<String> more = new ArrayList<>(cleared);
        more.add(prefix);
        return new HeapCanary(dir, canary, file, limit, environment, more, nativeAccess);
    }

    /**
     * The same canary, with native access in the subject for {@code modules} too, besides {@value #LIBRARY_MODULE}:
     * for a library whose own module makes restricted calls.
     *
     * @param modules the module names
     * @return the canary with them
     */
    public HeapCanary nativeAccess(String... modules) {
        List<String> more = new ArrayList<>(nativeAccess);
        for (String module : modules) {
            if (!more.contains(module)) {
                more.add(module);
            }
        }
        return new HeapCanary(dir, canary, file, limit, environment, cleared, more);
    }

    /**
     * The file that holds the canary.
     *
     * @return the file
     */
    public Path file() {
        return file;
    }

    /**
     * Runs {@code main}, a {@code module/class} on this JVM's module path, in a child JVM with native access for
     * {@value #LIBRARY_MODULE} (and the modules {@link #nativeAccess} adds), and searches its heap dump. The subject
     * gets the canary file, the dump file and {@code args}, in that order.
     *
     * @param main the subject, as {@code module/class}
     * @param args more arguments for the subject
     * @return what happened
     * @throws IOException          if the child cannot be started or the dump cannot be read
     * @throws InterruptedException if interrupted while waiting for the child
     */
    public Run run(String main, String... args) throws IOException, InterruptedException {
        String modulePath = System.getProperty("jdk.module.path");
        if (modulePath == null) {
            throw new IllegalStateException("HeapCanary runs the subject from the module path: run the test as a named"
                    + " module");
        }
        long run = System.nanoTime();
        Path dump = dir.resolve("heap-" + run + ".hprof");
        Path log = dir.resolve("subject-" + run + ".log");
        List<String> command = new ArrayList<>();
        command.add(ProcessHandle.current().info().command()
                .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString()));
        // The coverage profile's JaCoCo agent, so that what runs in the child counts too. Only that one: an IDE's
        // agents (IntelliJ's debugger agent) read settings files that are gone by the time the child starts.
        ManagementFactory.getRuntimeMXBean().getInputArguments().stream()
                .filter(argument -> argument.startsWith("-javaagent:")
                        && argument.substring("-javaagent:".length()).split("=", 2)[0].contains("jacoco"))
                .forEach(command::add);
        command.addAll(List.of(
                "--enable-native-access=" + String.join(",", nativeAccess),
                "-Xmx128m",
                "-XX:-CreateCoredumpOnCrash", "-XX:ErrorFile=" + dir.resolve("hs_err_%p.log"),
                "--module-path", modulePath,
                "--module", main,
                file.toString(), dump.toString()));
        command.addAll(Arrays.asList(args));
        // Output to a file, not a pipe: reading a pipe would block until the subject exits, and the timeout would
        // never apply.
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile());
        builder.environment().keySet().removeIf(name -> cleared.stream().anyMatch(name::startsWith));
        builder.environment().putAll(environment);
        Process process = builder.start();
        if (!process.waitFor(limit.toMillis(), TimeUnit.MILLISECONDS)) {
            process.destroyForcibly().waitFor();
            throw new AssertionError("The subject did not finish within " + limit + ":\n"
                    + Files.readString(log, StandardCharsets.UTF_8));
        }
        String output = Files.readString(log, StandardCharsets.UTF_8);
        List<CanaryScan.Finding> findings = Files.exists(dump) ? CanaryScan.of(canary).scan(dump) : List.of();
        return new Run(process.exitValue(), output, expectedChecksum(), Files.exists(dump), findings);
    }

    private String expectedChecksum() {
        CRC32C crc = new CRC32C();
        crc.update(canary);
        return HexFormat.of().toHexDigits((int) crc.getValue());
    }

    /**
     * What a subject did, and what its heap dump holds.
     *
     * @param exit     the subject's exit value
     * @param output   what it printed
     * @param checksum the canary's CRC32C, which the subject must report
     * @param dumped   whether it dumped its heap
     * @param findings the copies of the canary found in the dump
     */
    public record Run(int exit, String output, String checksum, boolean dumped, List<CanaryScan.Finding> findings) {

        /**
         * Asserts that the subject read the canary, dumped its heap, and that the dump holds no copy of it.
         *
         * @return this
         * @throws AssertionError if not
         */
        public Run assertClean() {
            assertCompleted();
            if (!findings.isEmpty()) {
                throw new AssertionError("The canary is on the heap: " + findings + "\n" + output);
            }
            return this;
        }

        /**
         * Asserts that the subject read the canary and dumped its heap, and that the dump holds a copy of it in
         * {@code encoding}. For proving the harness finds what it should.
         *
         * @param encoding one of the encodings {@link CanaryScan} searches, such as {@code utf-16le}
         * @return this
         * @throws AssertionError if not
         */
        public Run assertLeaked(String encoding) {
            assertCompleted();
            if (findings.stream().noneMatch(finding -> finding.encoding().equals(encoding))) {
                throw new AssertionError("No " + encoding + " copy of the canary found; found " + findings + "\n"
                        + output);
            }
            return this;
        }

        private void assertCompleted() {
            if (exit != 0 || !dumped || !output.contains(HeapDump.DUMPED)) {
                throw new AssertionError("The subject failed (exit " + exit + ", dumped " + dumped + "):\n" + output);
            }
            if (!output.contains(HeapDump.CHECKSUM + checksum)) {
                throw new AssertionError("The subject did not read the canary (expected checksum " + checksum + "):\n"
                        + output);
            }
        }
    }
}
