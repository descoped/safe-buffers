package io.descoped.safe.test.support.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.test.support.HeapDump;
import io.descoped.safe.tls.TlsContext;
import io.descoped.safe.tls.TlsSession;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.util.Map;

/**
 * The TLS canary's subject, in a child JVM: reads the canary into guarded memory, sends it to the server over
 * {@link TlsSession}, reads the server's echo into guarded memory, and dumps its heap. Both directions of plaintext
 * pass only through direct buffers over guarded memory; the records (ciphertext) through plain direct buffers.
 *
 * <p>Arguments: the canary file, the dump file, the server's port, the CA file that trusts it.
 */
public final class TlsSubject {

    private TlsSubject() {
    }

    public static void main(String[] args) throws IOException {
        Path file = Path.of(args[0]);
        Path dump = Path.of(args[1]);
        int port = Integer.parseInt(args[2]);
        Path ca = Path.of(args[3]);
        try (SecretMemory memory = SecretMemory.create(Map.of());
             FileChannel channel = FileChannel.open(file);
             Secret sent = memory.read(channel, Integer.MAX_VALUE);
             TlsContext context = TlsContext.create(ca);
             TlsSession session = context.open("127.0.0.1");
             SocketChannel socket = SocketChannel.open(new InetSocketAddress("127.0.0.1", port))) {
            Wire wire = new Wire(session, socket);
            wire.handshake();
            sent.withSegment(segment -> {
                wire.write(segment.asByteBuffer());
                return null;
            });
            try (Secret echo = memory.allocate(sent.length(), segment -> wire.readFully(segment.asByteBuffer()))) {
                echo.withSegment(segment -> {
                    HeapDump.checksum(segment);
                    return null;
                });
                System.out.println("ECHOED " + echo.contentEquals(sent));
            }
            session.shutdown();
            wire.flush();
        }
        HeapDump.dump(dump);
    }

    /** Moves records between the session and a blocking socket. */
    private static final class Wire {

        private final TlsSession session;
        private final SocketChannel socket;
        private final ByteBuffer in = ByteBuffer.allocateDirect(32 * 1024);
        private final ByteBuffer out = ByteBuffer.allocateDirect(32 * 1024);

        Wire(TlsSession session, SocketChannel socket) {
            this.session = session;
            this.socket = socket;
        }

        void handshake() throws IOException {
            while (session.handshake() == TlsSession.Handshake.WANT_READ) {
                flush();
                receive();
            }
            flush();
        }

        void write(ByteBuffer plaintext) {
            try {
                session.write(plaintext);
                flush();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        void readFully(ByteBuffer plaintext) {
            try {
                while (plaintext.hasRemaining()) {
                    int n = session.read(plaintext);
                    if (n < 0) {
                        throw new IOException("The server closed TLS early");
                    }
                    if (n == 0 && !session.hasBuffered()) {
                        receive();
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        void flush() throws IOException {
            while (session.hasOutput()) {
                out.clear();
                session.drain(out);
                out.flip();
                while (out.hasRemaining()) {
                    socket.write(out);
                }
            }
        }

        private void receive() throws IOException {
            in.clear();
            if (socket.read(in) < 0) {
                throw new IOException("The server closed the connection");
            }
            in.flip();
            session.feed(in);
        }
    }
}
