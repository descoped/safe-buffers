/**
 * Safe buffers: secrets in guarded native memory, never on the Java heap.
 *
 * <p>Needs native access: start the JVM with {@code --enable-native-access=io.descoped.safe}.
 */
module io.descoped.safe {
    // @NullMarked and @Nullable, for Kotlin: compile time only, and never transitive, so no user needs JSpecify.
    requires static org.jspecify;
}
