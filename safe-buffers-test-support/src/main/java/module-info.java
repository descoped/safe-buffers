/**
 * The canary heap-dump harness, for the tests of libraries that keep secrets off the Java heap.
 *
 * <p>{@link io.descoped.safe.test.support.HeapCanary} proves that a code path keeps a secret off the Java heap: a
 * child JVM reads a random canary only through the code under test, dumps its heap, and the dump is searched for the
 * canary in every encoding a copy could take. {@link io.descoped.safe.test.support.HeapDump} is the child's side.
 */
module io.descoped.safe.test.support {
    requires jdk.management;

    exports io.descoped.safe.test.support;
}
