package io.descoped.safe.test;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.LongStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Native memory stays flat over many decryptions, half of them failing: {@link SoakProbe} in a child JVM with a fixed
 * heap, whose resident size may not grow from the first sample after warm-up to the last. Only {@code just soak
 * [calls]} runs it: it is tagged {@code soak}, which the build leaves out, and needs {@code soak.calls}, which IDEs do
 * not set.
 */
@Tag("soak")
@EnabledIfSystemProperty(named = "soak.calls", matches = "\\d+")
class SoakTest {

    /** Room for the code cache and metaspace to settle; a leak of one cipher context per failed call is far more. */
    private static final long SLACK_KIB = 16 * 1024;
    /** Enough for ten samples of the resident size, one per tenth of the calls. */
    private static final long MINIMUM_CALLS = 100;

    @TempDir
    Path dir;

    @Test
    void nativeMemoryStaysFlatOverManyDecryptions() throws Exception {
        long calls = Long.getLong("soak.calls");
        assertTrue(calls >= MINIMUM_CALLS, "A soak needs at least " + MINIMUM_CALLS + " calls, not " + calls);
        String java = ProcessHandle.current().info().command()
                .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        Path log = dir.resolve("soak.log");
        Process process = new ProcessBuilder(List.of(java, "--enable-native-access=io.descoped.safe",
                "-Xms64m", "-Xmx64m", "-XX:+AlwaysPreTouch",
                "-XX:-CreateCoredumpOnCrash", "-XX:ErrorFile=" + dir.resolve("hs_err_%p.log"),
                "--module-path", System.getProperty("jdk.module.path"),
                "--module", "io.descoped.safe.test/io.descoped.safe.test.SoakProbe", Long.toString(calls)))
                .redirectErrorStream(true)
                .redirectOutput(log.toFile())
                .start();
        // A million calls take about 20 seconds; ten times as long per call, and a minute to start, before it is hung.
        long seconds = 60 + calls / 5_000;
        boolean finished = process.waitFor(seconds, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly().waitFor();
        }
        String output = Files.readString(log, StandardCharsets.UTF_8);
        assertTrue(finished, "No end after " + seconds + " s:\n" + output);
        assertEquals(0, process.exitValue(), output);
        System.out.print(output);
        List<Long> resident = output.lines().filter(line -> line.startsWith("RSS "))
                .map(line -> Long.parseLong(line.substring(line.lastIndexOf(' ') + 1)))
                .toList();
        assertTrue(resident.size() >= 3, output);
        // The first sample is before warm-up; the second, a tenth of the way in, is the baseline.
        long baseline = resident.get(1);
        long last = resident.getLast();
        assertTrue(last - baseline <= SLACK_KIB, "Resident size grew from " + baseline + " KiB to " + last + " KiB");
        long failed = Long.parseLong(output.lines().filter(line -> line.startsWith("FAILED "))
                .findFirst().orElseThrow().substring("FAILED ".length()));
        long expected = LongStream.rangeClosed(0, calls).filter(SoakProbe::fails).count();
        assertEquals(expected, failed, output);
    }
}
