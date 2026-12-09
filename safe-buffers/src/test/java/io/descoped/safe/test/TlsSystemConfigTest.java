package io.descoped.safe.test;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The same TLS on every platform, whatever the system's OpenSSL configuration says: the security level is at least 2
 * (a higher one is kept), and the key exchange groups are the library's. Each case is a child JVM
 * ({@link TlsSystemConfigProbe}) with an {@code OPENSSL_CONF} of its own: OpenSSL reads its configuration once per
 * process.
 */
class TlsSystemConfigTest {

    private static final AtomicInteger RUNS = new AtomicInteger();

    @TempDir
    Path dir;

    /**
     * The probe's output, with {@code setting} in OpenSSL's {@code system_default} section, against a {@code kind}
     * server that takes {@code serverGroup} only, if any.
     */
    private String probe(String setting, String kind, String... serverGroup) throws IOException, InterruptedException {
        Path work = Files.createDirectory(dir.resolve("run-" + RUNS.incrementAndGet()));
        Path conf = work.resolve("openssl.cnf");
        Files.writeString(conf, """
                openssl_conf = openssl_init
                [openssl_init]
                ssl_conf = ssl_sect
                [ssl_sect]
                system_default = system_default_sect
                [system_default_sect]
                %s
                """.formatted(setting), StandardCharsets.US_ASCII);
        String java = ProcessHandle.current().info().command()
                .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        List<String> command = new ArrayList<>();
        command.add(java);
        // The coverage profile's JaCoCo agent, so that what runs in the child counts too (it appends to the same file).
        ManagementFactory.getRuntimeMXBean().getInputArguments().stream()
                .filter(argument -> argument.startsWith("-javaagent:"))
                .forEach(command::add);
        command.addAll(List.of("--enable-native-access=io.descoped.safe",
                "--module-path", System.getProperty("jdk.module.path"),
                "--module", "io.descoped.safe.test/io.descoped.safe.test.TlsSystemConfigProbe",
                work.toString(), kind));
        command.addAll(List.of(serverGroup));
        Path log = work.resolve("probe.log");
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile());
        builder.environment().put("OPENSSL_CONF", conf.toString());
        Process process = builder.start();
        if (!process.waitFor(120, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("The probe did not finish: " + Files.readString(log, StandardCharsets.UTF_8));
        }
        return Files.readString(log, StandardCharsets.UTF_8);
    }

    @Test
    void aSystemAtLevel1StillRefusesAWeakKey() throws Exception {
        String output = probe("CipherString = DEFAULT:@SECLEVEL=1", "rsa1024");
        assertTrue(output.contains("REFUSED") && output.toLowerCase(Locale.ROOT).contains("too weak"), output);
    }

    /** Level 3 refuses RSA keys under 3072 bits: the configuration is read, and the library does not lower it. */
    @Test
    void aSystemAtLevel3KeepsIt() throws Exception {
        String refused = probe("CipherString = DEFAULT:@SECLEVEL=3", "rsa2048");
        assertTrue(refused.contains("REFUSED"), refused);
        String connected = probe("CipherString = DEFAULT:@SECLEVEL=3", "ec256");
        assertTrue(connected.contains("CONNECTED"), connected);
    }

    /** A system that allows P-256 only still offers X25519: the groups are the library's. */
    @Test
    void theSystemsGroupsDoNotApply() throws Exception {
        String output = probe("Groups = P-256", "ec256", "x25519");
        assertTrue(output.contains("CONNECTED"), output);
    }
}
