package io.descoped.safe;

import org.jspecify.annotations.Nullable;

import java.io.Serial;

/**
 * Guarded memory, the OpenSSL binding, a cryptographic operation or TLS failed: no native access, an unsupported
 * platform, memory that cannot be mapped or locked, OpenSSL 3 not found, or an operation OpenSSL refused. The message
 * says what failed, never a secret value.
 */
// "exports": @Nullable in a signature, and JSpecify is not transitive on purpose; users never need it.
@SuppressWarnings("exports")
public class SafeBuffersException extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    /**
     * Creates the exception.
     *
     * @param message what failed; must not contain a secret value
     */
    public SafeBuffersException(String message) {
        super(message);
    }

    /**
     * Creates the exception with a cause.
     *
     * @param message what failed; must not contain a secret value
     * @param cause   the cause, or {@code null}
     */
    public SafeBuffersException(String message, @Nullable Throwable cause) {
        super(message, cause);
    }
}
