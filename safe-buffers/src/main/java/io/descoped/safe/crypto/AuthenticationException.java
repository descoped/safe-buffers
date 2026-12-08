package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;

import java.io.Serial;

/**
 * An authenticated decryption failed: the ciphertext, the tag, the nonce, the associated data or the key is not what
 * was encrypted with. It never says which, and no plaintext is left where the caller can see it.
 */
public final class AuthenticationException extends SafeBuffersException {

    @Serial
    private static final long serialVersionUID = 1L;

    AuthenticationException() {
        super("Authentication failed: the data is not what was encrypted, or the key, nonce or associated data differ");
    }
}
