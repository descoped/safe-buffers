package io.descoped.safe.test;

import io.descoped.safe.test.TlsPeers.Pair;
import io.descoped.safe.tls.TlsContext;
import io.descoped.safe.tls.TlsSession;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TLS under concurrency and across its life: one context shared by many threads, platform and virtual, a context
 * closed while sessions are being opened, and sessions and contexts that are never closed.
 */
class TlsLifecycleTest {

    private static final int SESSIONS = 64;

    @TempDir
    static Path keys;

    private static Path trusted;
    private static SSLContext server;

    @BeforeAll
    static void certificates() throws Exception {
        trusted = keys.resolve("trusted.pem");
        server = TlsPeers.server(keys, trusted, "server", "SAN=ip:127.0.0.1", true,
                "-keyalg", "EC", "-groupname", "secp256r1");
    }

    /** A whole connection on the calling thread: open, handshake, a round trip of {@code n}'s own data, close. */
    private static void connection(TlsContext context, int n) throws Exception {
        try (TlsSession client = context.open("127.0.0.1")) {
            Pair pair = new Pair(client, server);
            pair.handshake();
            pair.exchange(("request " + n).getBytes(StandardCharsets.US_ASCII),
                    ("reply " + n).getBytes(StandardCharsets.US_ASCII));
        }
    }

    @Test
    void manyThreadsShareOneContext() throws Exception {
        try (TlsContext context = TlsContext.create(trusted);
             ExecutorService platform = Executors.newFixedThreadPool(8);
             ExecutorService virtual = Executors.newVirtualThreadPerTaskExecutor()) {
            CountDownLatch start = new CountDownLatch(1);
            AtomicInteger done = new AtomicInteger();
            List<Future<?>> connections = new ArrayList<>();
            for (int i = 0; i < SESSIONS; i++) {
                int n = i;
                connections.add((n % 2 == 0 ? platform : virtual).submit(() -> {
                    start.await();
                    connection(context, n);
                    done.incrementAndGet();
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> connection : connections) {
                connection.get(60, TimeUnit.SECONDS);
            }
            assertEquals(SESSIONS, done.get());
        }
    }

    /**
     * Closing a context while other threads open sessions from it: each open either gets a session that works to the
     * end, also after the context is closed, or is refused with {@link IllegalStateException}; nothing else.
     */
    @Test
    void aContextClosedWhileSessionsOpen() throws Exception {
        TlsContext context = TlsContext.create(trusted);
        AtomicInteger done = new AtomicInteger();
        try (ExecutorService threads = Executors.newFixedThreadPool(8)) {
            List<Future<?>> loops = new ArrayList<>();
            for (int t = 0; t < 8; t++) {
                loops.add(threads.submit(() -> {
                    while (true) {
                        TlsSession client;
                        try {
                            client = context.open("127.0.0.1");
                        } catch (IllegalStateException _) {
                            return null;
                        }
                        try (client) {
                            Pair pair = new Pair(client, server);
                            pair.handshake();
                            pair.exchange("ping".getBytes(StandardCharsets.US_ASCII),
                                    "pong".getBytes(StandardCharsets.US_ASCII));
                        }
                        done.incrementAndGet();
                    }
                }));
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            while (done.get() < SESSIONS && System.nanoTime() < deadline) {
                Thread.onSpinWait();
            }
            // A session opened before the close works to its end after it.
            TlsSession opened = context.open("127.0.0.1");
            context.close();
            try (opened) {
                Pair pair = new Pair(opened, server);
                pair.handshake();
                pair.exchange("after".getBytes(StandardCharsets.US_ASCII),
                        "close".getBytes(StandardCharsets.US_ASCII));
            }
            for (Future<?> loop : loops) {
                loop.get(60, TimeUnit.SECONDS);
            }
        }
        assertTrue(done.get() >= SESSIONS, "sessions before the close: " + done.get());
        assertThrows(IllegalStateException.class, () -> context.open("127.0.0.1"));
    }

    /** A session that is never closed, on a thread that has ended, is freed by the garbage collector and logged. */
    @Test
    void aSessionThatWasNeverClosedIsFreedAndReported() throws Exception {
        try (TlsContext context = TlsContext.create(trusted); LogCapture log = new LogCapture(TlsSession.class)) {
            Thread owner = Thread.ofPlatform().start(() -> leak(context));
            owner.join();
            assertTrue(log.collectUntilLogged(20)
                    .contains("A TLS session was not closed; it is freed now that it is unreachable"), log.messages()
                    .toString());
        }
    }

    /** A session halfway through its handshake, dropped. */
    @SuppressWarnings("resource")
    private static void leak(TlsContext context) {
        try {
            TlsSession client = context.open("127.0.0.1");
            client.handshake();
            new Pair(client, server).toServer();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void aClosedSessionIsNotReportedWhenCollected() throws Exception {
        try (TlsContext context = TlsContext.create(trusted); LogCapture log = new LogCapture(TlsSession.class)) {
            connection(context, 0);
            assertEquals(List.of(), log.collectUntilLogged(1));
        }
    }

    @Test
    void aContextThatWasNeverClosedIsFreedAndReported() throws Exception {
        try (LogCapture log = new LogCapture(TlsContext.class)) {
            leakContext();
            assertTrue(log.collectUntilLogged(20)
                    .contains("A TLS context was not closed; it is freed now that it is unreachable"), log.messages()
                    .toString());
        }
    }

    @SuppressWarnings("resource")
    private static void leakContext() {
        TlsContext.create(trusted);
    }
}
