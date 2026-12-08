package io.descoped.safe.crypto;

import java.lang.foreign.MemorySegment;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A nonce for one encryption, made only by the library ({@link Aes256Gcm#nonce()}, {@link XAes256Gcm#nonce()}): random
 * bytes that are not secret, which the caller reads to store them with the ciphertext. It is spent, atomically, when
 * an encryption with it starts, so two encryptions can never share it. Thread-safe.
 */
public abstract sealed class SingleUseNonce permits Aes256Gcm.Nonce, XAes256Gcm.Nonce {

    private final byte[] value;
    private final String rule;
    private final AtomicBoolean spent = new AtomicBoolean();

    SingleUseNonce(byte[] value, String rule) {
        this.value = value;
        this.rule = rule;
    }

    /**
     * The nonce's bytes, a copy.
     *
     * @return the bytes, as many as the algorithm's {@code NONCE_LENGTH}
     */
    public byte[] bytes() {
        return value.clone();
    }

    /**
     * Copies the nonce's bytes to {@code out}, for example into the header of a ciphertext.
     *
     * @param out at least the algorithm's {@code NONCE_LENGTH} bytes, native or heap
     * @throws IllegalArgumentException if {@code out} is too short or read-only
     */
    public void copyTo(MemorySegment out) {
        Segments.writable(out, Segments.OUTPUT, value.length);
        MemorySegment.copy(MemorySegment.ofArray(value), 0, out, 0, value.length);
    }

    /**
     * Whether an encryption has used this nonce.
     *
     * @return {@code true} once an encryption has been called with it
     */
    public boolean isSpent() {
        return spent.get();
    }

    /** The bytes, as a segment over a copy. */
    MemorySegment segment() {
        return MemorySegment.ofArray(value.clone());
    }

    void spend() {
        if (!spent.compareAndSet(false, true)) {
            throw new IllegalStateException("This nonce was used already: " + rule);
        }
    }

    @Override
    public String toString() {
        return "Nonce[" + HexFormat.of().formatHex(value) + (isSpent() ? ", spent" : "") + "]";
    }
}
