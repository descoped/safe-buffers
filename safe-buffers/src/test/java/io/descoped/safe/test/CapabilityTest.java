package io.descoped.safe.test;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.crypto.Capability;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link Capability}: what the platform's OpenSSL can do, proved by self-tests rather than read from its version.
 *
 * <p>Each CI job names the capabilities its platform must have in {@value #EXPECTED} (their names, separated by
 * commas), and {@link #thePlatformHasExactlyWhatItIsExpectedToHave()} fails unless they are exactly those available. So
 * a test that checks a refusal where a capability is missing cannot pass in a job that should have it, and a runner
 * or image that moves to another OpenSSL fails the build instead of changing what is tested.
 */
class CapabilityTest {

    /** The capabilities a CI job's platform must have, separated by commas; unset outside CI. */
    static final String EXPECTED = "SAFE_BUFFERS_EXPECT_CAPABILITIES";
    /** What the library's floor, OpenSSL 3.0, has. */
    private static final Set<Capability> FLOOR = EnumSet.of(Capability.RANDOM, Capability.SHA_256,
            Capability.AES_256_GCM, Capability.PBKDF2, Capability.RSA, Capability.EC_P256, Capability.EC_P384,
            Capability.ED25519, Capability.TLS);

    @TempDir
    Path dir;

    @Test
    void thePlatformHasExactlyWhatItIsExpectedToHave() {
        String expected = System.getenv(EXPECTED);
        if (expected == null) {
            assertTrue(Capability.available().containsAll(FLOOR), "OpenSSL 3.0's: " + Capability.available());
            return;
        }
        Set<Capability> named = Arrays.stream(expected.split(","))
                .map(String::strip)
                .filter(name -> !name.isEmpty())
                .map(Capability::valueOf)
                .collect(Collectors.toCollection(() -> EnumSet.noneOf(Capability.class)));
        assertEquals(named, Capability.available());
    }

    @Test
    void requireRefusesExactlyWhatIsNotAvailable() {
        Capability.require();
        Capability.require(Capability.available().toArray(Capability[]::new));
        List<String> reasons = new ArrayList<>();
        for (Capability capability : Capability.values()) {
            if (capability.isAvailable()) {
                assertDoesNotThrow(() -> Capability.require(capability));
            } else {
                String reason = assertThrows(SafeBuffersException.class, () -> Capability.require(capability))
                        .getMessage();
                assertTrue(reason.contains("OpenSSL"), reason);
                reasons.add(reason);
            }
        }
        Capability[] every = Capability.values();
        if (reasons.isEmpty()) {
            Capability.require(every);
        } else {
            String all = assertThrows(SafeBuffersException.class, () -> Capability.require(every)).getMessage();
            assertEquals(String.join("; ", reasons), all, "every reason, in order");
        }
    }

    @Test
    void refusesNull() {
        assertThrows(NullPointerException.class, () -> Capability.require((Capability[]) null));
        assertThrows(NullPointerException.class, () -> Capability.require(Capability.TLS, null));
    }

    @Test
    void availableCannotBeChanged() {
        Set<Capability> available = Capability.available();
        assertThrows(UnsupportedOperationException.class, () -> available.remove(Capability.TLS));
    }

    /** In a process of its own, the self-tests find what this one found, and log it once. */
    @Test
    void aProcessFindsTheSameAndLogsIt() throws Exception {
        String output = probe(null);
        assertTrue(output.contains("AVAILABLE " + Capability.available()), output);
        assertTrue(output.contains("INFO: OpenSSL 3.") && output.contains(": available " + Capability.available()),
                output);
        assertTrue(output.contains("SHA-256 DONE") && output.contains("TLS DONE"), output);
    }

    /**
     * An OpenSSL whose configuration leaves it no algorithm (a default property no provider here has): its version
     * would promise every capability of the floor, but the self-tests prove none. The process says so at once, as a
     * warning, and every operation is refused with the reason before it starts.
     */
    @Test
    void anOpenSslWithoutTheAlgorithmsHasNothingAndSaysSo() throws Exception {
        String output = probe("""
                openssl_conf = openssl_init
                [openssl_init]
                alg_section = evp_properties
                [evp_properties]
                default_properties = fips=yes
                """);
        assertTrue(output.contains("AVAILABLE []"), output);
        assertTrue(output.contains("WARNING: Not available although OpenSSL 3."), output);
        assertTrue(output.contains("SHA_256 (SHA-256 is not available in OpenSSL 3."), output);
        assertTrue(output.contains("NOT REQUIRED OpenSSL's random generator is not available in OpenSSL 3."), output);
        assertTrue(output.contains("SHA-256 REFUSED SHA-256 is not available in OpenSSL 3."), output);
        assertTrue(output.contains("TLS REFUSED TLS is not available in OpenSSL 3."), output);
    }

    /** {@link CapabilityProbe}'s output, in a child JVM with {@code configuration} as its OpenSSL configuration. */
    private String probe(String configuration) throws IOException, InterruptedException {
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
                "--module", "io.descoped.safe.test/io.descoped.safe.test.CapabilityProbe"));
        Path log = Files.createTempFile(dir, "probe", ".log");
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile());
        if (configuration != null) {
            Path conf = Files.writeString(Files.createTempFile(dir, "openssl", ".cnf"), configuration,
                    StandardCharsets.US_ASCII);
            builder.environment().put("OPENSSL_CONF", conf.toString());
        }
        Process process = builder.start();
        if (!process.waitFor(120, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("The probe did not finish: " + Files.readString(log, StandardCharsets.UTF_8));
        }
        return Files.readString(log, StandardCharsets.UTF_8);
    }
}
