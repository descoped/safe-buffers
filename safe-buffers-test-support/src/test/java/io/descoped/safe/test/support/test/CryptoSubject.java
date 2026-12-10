package io.descoped.safe.test.support.test;

import io.descoped.safe.Secret;
import io.descoped.safe.SecretMemory;
import io.descoped.safe.crypto.Aes256Gcm;
import io.descoped.safe.crypto.Argon2id;
import io.descoped.safe.crypto.Pbkdf2;
import io.descoped.safe.crypto.RandomBytes;
import io.descoped.safe.crypto.SignatureAlgorithm;
import io.descoped.safe.crypto.XAes256Gcm;
import io.descoped.safe.test.support.HeapDump;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * The subject {@link CryptoCanaryTest} runs in a child JVM: {@code <canary file> <dump file> <mode>}. It reads the
 * canary into guarded memory and hands it only to one cryptographic operation, as the plaintext, the key or the
 * password; the heap is dumped after the operation. The XAES-256-GCM modes print the nonce, which is not secret. The
 * signing modes ({@link SigningSubject}) make the canary's first 32 bytes a private key (for P-384, all 48), read as
 * PKCS#8, PEM or a JWK, and sign with it; {@code sign-rsa} reads the test's RSA key, PKCS#8 DER or a JWK, from a
 * second file, and {@code jsse-rsa} reads it from a directory with its certificate, for mutual TLS
 * ({@link JsseSubject}).
 */
public final class CryptoSubject {

    private CryptoSubject() {
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        Path file = Path.of(args[0]);
        Path dump = Path.of(args[1]);
        String mode = args[2];
        byte[] salt = new byte[16];
        RandomBytes.fill(MemorySegment.ofArray(salt));
        try (SecretMemory memory = SecretMemory.create(Map.of());
             Secret canary = readGuarded(memory, file)) {
            canary.withSegment(segment -> {
                HeapDump.checksum(segment);
                return null;
            });
            switch (mode) {
                case "aes-plaintext" -> {
                    // The canary encrypted and decrypted again, with a random key: plaintext in, plaintext out.
                    try (Secret key = RandomBytes.secret(memory, Aes256Gcm.KEY_LENGTH)) {
                        System.out.println("AES " + roundTrip(memory, key, canary));
                    }
                }
                case "aes-key" -> {
                    // The first 32 bytes of the canary as the key.
                    try (Secret key = memory.allocate(Aes256Gcm.KEY_LENGTH, out -> canary.withSegment(s -> {
                        MemorySegment.copy(s, 0, out, 0, Aes256Gcm.KEY_LENGTH);
                        return null;
                    }));
                         Secret plaintext = RandomBytes.secret(memory, 100)) {
                        System.out.println("AES " + roundTrip(memory, key, plaintext));
                    }
                }
                case "xaes-plaintext" -> {
                    try (Secret key = RandomBytes.secret(memory, XAes256Gcm.KEY_LENGTH)) {
                        System.out.println("XAES " + xaesRoundTrip(memory, key, canary));
                    }
                }
                case "xaes-key" -> {
                    // The first 32 bytes of the canary as the key; the nonce is printed (it is not secret), so the
                    // test can derive the per-message key and look for it in the dump.
                    try (Secret key = memory.allocate(XAes256Gcm.KEY_LENGTH, out -> canary.withSegment(s -> {
                        MemorySegment.copy(s, 0, out, 0, XAes256Gcm.KEY_LENGTH);
                        return null;
                    }));
                         Secret plaintext = RandomBytes.secret(memory, 100)) {
                        System.out.println("XAES " + xaesRoundTrip(memory, key, plaintext));
                    }
                }
                case "xaes-not-secret" -> {
                    // The first 32 bytes of the canary as the key, decrypting data that is not secret into the heap.
                    try (Secret key = memory.allocate(XAes256Gcm.KEY_LENGTH, out -> canary.withSegment(s -> {
                        MemorySegment.copy(s, 0, out, 0, XAes256Gcm.KEY_LENGTH);
                        return null;
                    }))) {
                        System.out.println("XAES " + notSecretRoundTrip(key));
                    }
                }
                case "pbkdf2" -> {
                    try (Secret key = Pbkdf2.derive(memory, canary, MemorySegment.ofArray(salt),
                            Pbkdf2.MIN_ITERATIONS, 32)) {
                        System.out.println("DERIVED " + key.length());
                    }
                }
                case "argon2id" -> {
                    try (Secret key = Argon2id.derive(memory, canary, MemorySegment.ofArray(salt),
                            Argon2id.Parameters.RECOMMENDED, 32)) {
                        System.out.println("DERIVED " + key.length());
                    }
                }
                case "sign-ed25519", "sign-ec", "sign-pem", "sign-jwk-ed25519", "sign-jwk-ec", "sign-ec384",
                     "sign-jwk-ec384", "sign-ml-dsa", "sign-jwk-ml-dsa" ->
                        System.out.println("SIGNED " + SigningSubject.sign(memory, canary, mode));
                case "sign-rsa" -> {
                    // The key is the test's RSA key, in a second file: its private values are what the dump must lack
                    try (Secret pkcs8 = readGuarded(memory, Path.of(args[3]))) {
                        System.out.println("SIGNED " + (SigningSubject.signWith(pkcs8, SignatureAlgorithm.PS256)
                                && SigningSubject.signWith(pkcs8, SignatureAlgorithm.RS256)));
                    }
                }
                case "jsse-rsa" ->
                        System.out.println("SIGNED " + JsseSubject.handshakes(memory, Path.of(args[3])));
                default -> throw new IllegalArgumentException(mode);
            }
        }
        HeapDump.dump(dump);
    }

    /** Encrypts {@code plaintext} into a heap array (ciphertext is not secret), decrypts it, and compares. */
    private static boolean roundTrip(SecretMemory memory, Secret key, Secret plaintext) {
        Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
        byte[] header = new byte[13];
        nonce.copyTo(MemorySegment.ofArray(header).asSlice(1));
        List<MemorySegment> aad = List.of(MemorySegment.ofArray(header));
        byte[] ciphertext = new byte[(int) plaintext.length() + Aes256Gcm.TAG_LENGTH];
        key.withSegment(k -> plaintext.withSegment(p -> {
            Aes256Gcm.encrypt(k, nonce, aad, p, MemorySegment.ofArray(ciphertext));
            return null;
        }));
        try (Secret decrypted = Aes256Gcm.decrypt(memory, key, MemorySegment.ofArray(nonce.bytes()), aad,
                MemorySegment.ofArray(ciphertext))) {
            return decrypted.contentEquals(plaintext);
        }
    }

    /** {@link #roundTrip} with XAES-256-GCM; prints the nonce. */
    private static boolean xaesRoundTrip(SecretMemory memory, Secret key, Secret plaintext) {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        System.out.println("NONCE " + HexFormat.of().formatHex(nonce.bytes()));
        List<MemorySegment> aad = List.of(MemorySegment.ofArray(nonce.bytes()));
        byte[] ciphertext = new byte[(int) plaintext.length() + XAes256Gcm.TAG_LENGTH];
        key.withSegment(k -> plaintext.withSegment(p -> {
            XAes256Gcm.encrypt(k, nonce, aad, p, MemorySegment.ofArray(ciphertext));
            return null;
        }));
        try (Secret decrypted = XAes256Gcm.decrypt(memory, key, MemorySegment.ofArray(nonce.bytes()), aad,
                MemorySegment.ofArray(ciphertext))) {
            return decrypted.contentEquals(plaintext);
        }
    }

    /** A document that is not secret, encrypted and decrypted with {@link XAes256Gcm#decryptNotSecret}. */
    private static boolean notSecretRoundTrip(Secret key) {
        XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();
        System.out.println("NONCE " + HexFormat.of().formatHex(nonce.bytes()));
        byte[] document = new byte[100_000];
        RandomBytes.fill(MemorySegment.ofArray(document));
        byte[] ciphertext = new byte[document.length + XAes256Gcm.TAG_LENGTH];
        byte[] decrypted = new byte[document.length];
        key.withSegment(k -> {
            XAes256Gcm.encrypt(k, nonce, List.of(), MemorySegment.ofArray(document), MemorySegment.ofArray(ciphertext));
            XAes256Gcm.decryptNotSecret(k, MemorySegment.ofArray(nonce.bytes()), List.of(),
                    MemorySegment.ofArray(ciphertext), MemorySegment.ofArray(decrypted));
            return null;
        });
        return Arrays.equals(document, decrypted);
    }

    static Secret readGuarded(SecretMemory memory, Path file) throws IOException {
        try (FileChannel channel = FileChannel.open(file)) {
            return memory.allocate(channel.size(), segment -> {
                ByteBuffer buffer = segment.asByteBuffer();
                try {
                    while (buffer.hasRemaining()) {
                        if (channel.read(buffer) < 0) {
                            throw new IllegalStateException("The file is shorter than it was");
                        }
                    }
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        }
    }
}
