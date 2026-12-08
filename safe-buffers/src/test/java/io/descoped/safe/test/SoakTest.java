package io.descoped.safe.test;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.LongStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Native memory stays flat over many decryptions, half of them failing: {@link SoakProbe} in a child JVM with a fixed
 * heap, whose resident size may not grow from the first sample after warm-up to the last. Tagged {@code soak} and left
 * out of the build; {@code just soak [calls]} runs it ({@code soak.calls}, 1,000,000 by default).
 */
@Tag("soak")
class SoakTest {

    /** Room for the code cache and metaspace to settle; a leak of one cipher context per failed call is far more. */
    private static final long SLACK_KIB = 16 * 1024;

    @TempDir
    Path dir;

    @Test
    void nativeMemoryStaysFlatOverManyDecryptions() throws Exception {
        long calls = Long.getLong("soak.calls", 1_000_000);
        String java = ProcessHandle.current().info().command()
                .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        Process process = new ProcessBuilder(List.of(java, "--enable-native-access=io.descoped.safe",
                "-Xms64m", "-Xmx64m", "-XX:+AlwaysPreTouch",
                "-XX:-CreateCoredumpOnCrash", "-XX:ErrorFile=" + dir.resolve("hs_err_%p.log"),
                "--module-path", System.getProperty("jdk.module.path"),
                "--module", "io.descoped.safe.test/io.descoped.safe.test.SoakProbe", Long.toString(calls)))
                .redirectErrorStream(true)
                .start();
        // Reading to the end waits for the probe; waitFor then only collects its exit.
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(1, TimeUnit.MINUTES), output);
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
        // SoakProbe's cases 1, 2 and 5 fail
        long expected = LongStream.rangeClosed(0, calls).filter(i -> i % 6 == 1 || i % 6 == 2 || i % 6 == 5).count();
        assertEquals(expected, failed, output);
    }
}
