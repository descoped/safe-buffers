/**
 * The library's tests, as a module of their own that uses the library only through its exported API, the way a user
 * does. Open, so that JUnit can reach the test classes.
 */
open module io.descoped.safe.test {
    requires io.descoped.safe;
    requires org.junit.jupiter.api;
    requires org.junit.jupiter.params;
    requires java.logging;
    requires java.management;
    // ExtendedOpenOption.DIRECT, for SecretMemoryReadTest's direct I/O.
    requires jdk.unsupported;
}
