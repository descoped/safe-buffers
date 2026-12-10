package io.descoped.safe.crypto;

import io.descoped.safe.SafeBuffersException;
import io.descoped.safe.internal.OpenSsl;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * The self-tests of {@link Capability}: each runs the operations it proves through the library's own code, on known
 * answers from their standards. None of the values here is anyone's secret; they are published test vectors. A wrong
 * answer is a {@link SafeBuffersException}, as is any failure of the operation itself.
 */
final class SelfTests {

    private static final HexFormat HEX = HexFormat.of();
    private static final String SHA_256 = "SHA-256";
    /** The message the signatures whose answer is not known in advance sign, and the JDK verifies. */
    private static final String MESSAGE = "safe-buffers";

    /** The GCM specification's test case 16 (McGrew and Viega; also in NIST's validation suite): AES-256 with AAD. */
    private static final String GCM_KEY = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
    private static final String GCM_NONCE = "cafebabefacedbaddecaf888";
    private static final String GCM_AAD = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
    private static final String GCM_PLAINTEXT = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            + "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
    private static final String GCM_SEALED = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" + "76fc6ece0f4e1768cddf8853bb2d551b";
    /** C2SP's second XAES-256-GCM vector (https://c2sp.org/XAES-256-GCM): the top bit of L set. */
    private static final String XAES_SEALED = "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d";
    /**
     * PBKDF2-HMAC-SHA256 of RFC 6070's fifth test's inputs: "passwordPASSWORDpassword" with
     * "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4,096 iterations, 40 bytes. RFC 6070 gives HMAC-SHA1's answer; this is
     * HMAC-SHA256's, the same from Python's hashlib, the JDK and OpenSSL's default and FIPS providers. Not RFC 7914's
     * vector: its 4-byte salt and single iteration are below the bounds OpenSSL's FIPS provider enforces (a salt of 16
     * bytes, 1,000 iterations, a 14-byte key), which {@link Pbkdf2} itself always meets.
     */
    private static final String PBKDF2_PASSWORD = "passwordPASSWORDpassword";
    private static final String PBKDF2_SALT = "saltSALTsaltSALTsaltSALTsaltSALTsalt";
    private static final String PBKDF2_KEY = "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
            + "c635518c7dac47e9";
    /**
     * Argon2id of "password" with "somesaltsomesalt", 3 passes, 32 KiB, 4 lanes, 32 bytes: from the reference
     * implementation (phc-winner-argon2's {@code argon2} command), which RFC 9106 specifies.
     */
    private static final String ARGON2ID_KEY = "f25048ec48311a804ea9edd74e08c30765aa0f8d47c2a5b5a6097243cdf2e5ce";
    /**
     * RFC 9500's test key testRSA2048 (section 2.1), as PKCS#8: published for tests, nobody's key. Its n, e, p, q, dP,
     * dQ and qInv are the RFC's; its d is the RFC's reduced modulo lcm(p-1, q-1), as NIST SP 800-56B Rev. 2 (section
     * 6.2.1) requires and OpenSSL's FIPS provider checks: the RFC's own d is larger, and that provider refuses the key.
     */
    private static final String RSA_PKCS8 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCw+egZQ6eumJKq3hfKfED4dE/t"
            + "L4FI5sjqont9ABVI+1GSqyi1bFBgsRjM0THllIdMbKmJtWwnKW8J+5OgNN8y6Xxv8JmM/Y5vQt2lis0fqXmG8UTz0VTWdlAXXmhUs6lS"
            + "ADvAaIe4RVrCsZ97L3ZQTryY7JRVcbB4khUN3Gp0yg+801SXzoFTTa+UGIRLE66jH51aa5VXu99hnv1OiH8tQrjdi8mH6uG/icq4XuIe"
            + "NWMF32wHqIOOPvQcWV3M5D2vxJEj702Ku6k9OQXkAo17qRSEonWW4HtLbtmS8He1JNPc/n3dVUm+fM6NoDXPoLP7j55G9zKyqGtGAWXA"
            + "j1MTAgMBAAECggEABhqTGGP5TDqePF8X6kzqH2eWO3OlqDJa1Z+Fq3mtl5cgvh1BydgS1vLktxOz/oYROzU4N7QBJ0H06XQ60uNf8K1A"
            + "NHV+O5r3JvvjEcroE40l0DNRZyizc14gmbMQ3XMA26opur4gMt55feOLFkA8er1By0hwPpjYNvWwMjUwRWzaoq/U7bdUePPqYDQmYuST"
            + "c0srbEKhw20rM+v/7HYHnapQcFnoFISYdYCV/p8kYL/ZVxVASIQkCsFgeh3hOp5SYB4BUqE22pImNBv4J8hVlRFhIO8gLI1CxEyke6vd"
            + "M6t3VYhQCLvoy17G0lGA8b8Nys6RlyVE6kS8ShO1m3TW+QKBgQDdEFcCOC8jKzaB9TeR4iYXx79OmsuB7Uja9taZXaPqtkKDmv8BLS6m"
            + "KLkK8nn9Pm98k82A8HLwH/JEOz7o8k7UaaeWE6Qb0kAg+S/REFm9HQ8wG1unqdNjfKjWXBqYFUF9jqtzSwtPOixmHZoagvOsc0xAUwZp"
            + "q45HMEWljmVTnQKBgQDM8eW7kMjpeB6nW+vxC8JS4R6wI6AmDxiHVSpWhj9KZCHoxgC/Uj1ssbCtvdZb/uSoigN+PRpBXlu5VkjaWgyi"
            + "a1T0pjlIUiw9X4m5SnLv/5UTTVlAzkV1jzCJgJCJVliO71dbPkvEw2jP6BPunCUsKwLg35HxqgGTjThoXWC6bwKBgAntVOrtmPhMVXtK"
            + "hr9PV4ST3Lxr6R2hiTcEBKkIcnb0zlHYoQDthX3CsGSUdPPxXNJMVNsocRDlblywCGgvkWiqgfMUWLdDHswcRJBv2ofKiUcQw3HpB2wd"
            + "SfuuUSdpNPKteHeJ9C0PoLTJOYVdQhIJb3AoCk6ufIon2cjQdy5lAoGBAIy2hXp71UZfgAR+m4e8ACcxhAWB4GJhOQEqW1BfCjOEfre4"
            + "wyiZSa1IbztLPVOatdp2MCHLyCwbojSlZo3tCAG4WfND8c6TBOb6orACytm3jN5c3CwftBccQkIWcKarD1DMShlOs20ckek1ugG5Wdhy"
            + "i55kQms/w6dQbetSOainAoGACoHYphgxSoA69hwGcR8sObJm/0FNU0dtHaUqQxiq/kuW8NoHFV+KUTTauI7inoFoB2/NeMp5GsY0Qqgc"
            + "0Gk5J9gI4zXo2MvyEhkHUJpXdZtPmhj6OnszN3nt3npFk4T4REra7P/slf1VKwz8tsf2kmJt3h7yaKQNL2e1yKo4f/c=";
    /** RFC 8032, section 7.1, TEST 2: the secret key in PKCS#8 (RFC 8410), the message 0x72, and its signature. */
    private static final String ED25519_PKCS8 = "302e020100300506032b657004220420"
            + "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    private static final String ED25519_SIGNATURE = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
    /**
     * An ML-DSA private key in PKCS#8 (RFC 9881), in the seed form: the algorithm's OID, id-ml-dsa-44, -65 or -87,
     * ends in the byte formatted in, and the seed {@code [0]} is 32 zero bytes, RFC 9964's example seed.
     */
    private static final String ML_DSA_SEED_PKCS8 = "3034020100300b06096086480165030403%02x04228020" + "00".repeat(32);

    /** RFC 9964, Appendix A.1: an ML-DSA parameter set, and the SHA-256 of the public key of the all-zero seed. */
    private record MlDsaVector(SignatureAlgorithm algorithm, int oidLast, int publicKeyLength, String publicKeySha256) {
    }

    private static final List<MlDsaVector> ML_DSA = List.of(
            new MlDsaVector(SignatureAlgorithm.ML_DSA_44, 0x11, 1312,
                    "eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1"),
            new MlDsaVector(SignatureAlgorithm.ML_DSA_65, 0x12, 1952,
                    "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911"),
            new MlDsaVector(SignatureAlgorithm.ML_DSA_87, 0x13, 2592,
                    "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa"));

    private SelfTests() {
    }

    /** Both generators give bytes. Nothing to compare them with: a failure is the generator's error. */
    static void random() {
        try (Arena arena = Arena.ofConfined()) {
            RandomBytes.fillPrivate(arena.allocate(32));
            RandomBytes.fill(arena.allocate(32));
        }
    }

    /**
     * FIPS 180-2's "abc", and RFC 4231's test case 1: its 20-byte key meets the 112 bits a FIPS provider may ask of an
     * HMAC key, where test case 2's 4-byte key would not.
     */
    static void sha256() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(Sha256.LENGTH);
            Sha256.digest(ascii("abc"), out);
            expect(SHA_256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", out);
            Sha256.hmac(arena.allocate(20).fill((byte) 0x0b), ascii("Hi There"), out);
            expect("HMAC-SHA256", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", out);
        }
    }

    /** The GCM specification's test case 16, a round trip with a nonce of the library's, and C2SP's XAES vector. */
    static void aes256Gcm() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment key = arena.allocateFrom(JAVA_BYTE, HEX.parseHex(GCM_KEY));
            MemorySegment plaintext = arena.allocate(GCM_PLAINTEXT.length() / 2);
            Aes256Gcm.decrypt(key, hex(GCM_NONCE), List.of(hex(GCM_AAD)), hex(GCM_SEALED), plaintext);
            expect("AES-256-GCM", GCM_PLAINTEXT, plaintext);
            Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
            MemorySegment sealed = arena.allocate(plaintext.byteSize() + Aes256Gcm.TAG_LENGTH);
            Aes256Gcm.encrypt(key, nonce, List.of(), plaintext, sealed);
            MemorySegment opened = arena.allocate(plaintext.byteSize());
            Aes256Gcm.decrypt(key, MemorySegment.ofArray(nonce.bytes()), List.of(), sealed, opened);
            expect("AES-256-GCM", GCM_PLAINTEXT, opened);
            MemorySegment xaesKey = arena.allocate(XAes256Gcm.KEY_LENGTH).fill((byte) 3);
            MemorySegment xaesPlaintext = arena.allocate((long) XAES_SEALED.length() / 2 - XAes256Gcm.TAG_LENGTH);
            XAes256Gcm.decrypt(xaesKey, ascii("ABCDEFGHIJKLMNOPQRSTUVWX"), List.of(ascii("c2sp.org/XAES-256-GCM")),
                    hex(XAES_SEALED), xaesPlaintext);
            expect("XAES-256-GCM", HEX.formatHex("XAES-256-GCM".getBytes(StandardCharsets.US_ASCII)), xaesPlaintext);
        }
    }

    /** {@link #PBKDF2_KEY}, through the derivation {@link Pbkdf2} uses (whose minimum is 600,000 iterations). */
    static void pbkdf2() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(PBKDF2_KEY.length() / 2);
            PasswordKdf.derive(PasswordKdf.Kdf.PBKDF2, arena.allocateFrom(JAVA_BYTE,
                            PBKDF2_PASSWORD.getBytes(StandardCharsets.US_ASCII)), ascii(PBKDF2_SALT), Map.of(),
                    Map.of("iter", 4096L), Map.of("digest", "SHA256"), out);
            expect("PBKDF2", PBKDF2_KEY, out);
        }
    }

    /** The reference implementation's answer at a small cost, through the derivation {@link Argon2id} uses. */
    static void argon2id() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ARGON2ID_KEY.length() / 2);
            PasswordKdf.derive(PasswordKdf.Kdf.ARGON2ID, arena.allocateFrom(JAVA_BYTE,
                            "password".getBytes(StandardCharsets.US_ASCII)), ascii("somesaltsomesalt"),
                    Map.of("iter", 3, "lanes", 4, "memcost", 32, "early_clean", 1), Map.of(), Map.of(), out);
            expect("Argon2id", ARGON2ID_KEY, out);
        }
    }

    /** RFC 9500's key read as PKCS#8; PS256 and RS256 signatures the JDK verifies. */
    static void rsa() {
        try (Arena arena = Arena.ofConfined();
             SigningKey key = SigningKey.load(OpenSsl.get(), arena.allocateFrom(JAVA_BYTE,
                     Base64.getDecoder().decode(RSA_PKCS8)), null, null, null)) {
            byte[] message = MESSAGE.getBytes(StandardCharsets.US_ASCII);
            verify("PS256", "RSASSA-PSS", new PSSParameterSpec(SHA_256, "MGF1", MGF1ParameterSpec.SHA256, 32, 1),
                    key, message, key.sign(SignatureAlgorithm.PS256, MemorySegment.ofArray(message)));
            verify("RS256", "SHA256withRSA", null, key, message,
                    key.sign(SignatureAlgorithm.RS256, MemorySegment.ofArray(message)));
        }
    }

    /** A generated key, and an ES256 signature the JDK verifies. */
    static void ecP256() {
        try (SigningKey key = SigningKey.generate(SigningKey.Type.EC_P256)) {
            byte[] message = MESSAGE.getBytes(StandardCharsets.US_ASCII);
            verify("ES256", "SHA256withECDSAinP1363Format", null, key, message,
                    key.sign(SignatureAlgorithm.ES256, MemorySegment.ofArray(message)));
        }
    }

    /** A generated key, and an ES384 signature the JDK verifies. */
    static void ecP384() {
        try (SigningKey key = SigningKey.generate(SigningKey.Type.EC_P384)) {
            byte[] message = MESSAGE.getBytes(StandardCharsets.US_ASCII);
            verify("ES384", "SHA384withECDSAinP1363Format", null, key, message,
                    key.sign(SignatureAlgorithm.ES384, MemorySegment.ofArray(message)));
        }
    }

    /** RFC 8032's TEST 2, read as PKCS#8: Ed25519 is deterministic, so the signature is the RFC's. */
    static void ed25519() {
        try (Arena arena = Arena.ofConfined();
             SigningKey key = SigningKey.load(OpenSsl.get(), arena.allocateFrom(JAVA_BYTE,
                     HEX.parseHex(ED25519_PKCS8)), null, null, null)) {
            byte[] signature = key.sign(SignatureAlgorithm.EDDSA, hex("72"));
            expect("Ed25519", ED25519_SIGNATURE, MemorySegment.ofArray(signature));
        }
    }

    /**
     * For each parameter set, RFC 9964's key (Appendix A.1), the all-zero seed, read as PKCS#8 in RFC 9881's seed form:
     * the public key OpenSSL derives must be the RFC's, by its SHA-256, and a signature must verify with the JDK.
     * ML-DSA's signature is hedged, so it is checked by verifying, not by its bytes.
     */
    static void mlDsa() {
        for (MlDsaVector vector : ML_DSA) {
            SignatureAlgorithm algorithm = vector.algorithm();
            String name = algorithm.joseName();
            byte[] pkcs8 = HEX.parseHex(ML_DSA_SEED_PKCS8.formatted(vector.oidLast()));
            try (Arena arena = Arena.ofConfined();
                 SigningKey key = SigningKey.load(OpenSsl.get(), arena.allocateFrom(JAVA_BYTE, pkcs8), null, null,
                         null)) {
                if (!key.algorithms().equals(List.of(algorithm))) {
                    throw wrong(name);
                }
                byte[] spki = key.publicKey().getEncoded();
                byte[] digest = MessageDigest.getInstance(SHA_256).digest(
                        Arrays.copyOfRange(spki, spki.length - vector.publicKeyLength(), spki.length));
                expect(name, vector.publicKeySha256(), MemorySegment.ofArray(digest));
                byte[] message = MESSAGE.getBytes(StandardCharsets.US_ASCII);
                verify(name, "ML-DSA", null, key, message, key.sign(algorithm, MemorySegment.ofArray(message)));
            } catch (NoSuchAlgorithmException e) {
                throw new SafeBuffersException("The JDK has no SHA-256", e);
            }
        }
    }

    private static void verify(String what, String algorithm, @Nullable AlgorithmParameterSpec parameters,
                               SigningKey key, byte[] message, byte[] signature) {
        PublicKey publicKey = key.publicKey();
        try {
            Signature verifier = Signature.getInstance(algorithm);
            if (parameters != null) {
                verifier.setParameter(parameters);
            }
            verifier.initVerify(publicKey);
            verifier.update(message);
            if (!verifier.verify(signature)) {
                throw wrong(what);
            }
        } catch (GeneralSecurityException e) {
            throw new SafeBuffersException(what + "'s signature cannot be checked with the JDK's " + algorithm, e);
        }
    }

    private static void expect(String what, String expected, MemorySegment actual) {
        if (!expected.equals(HEX.formatHex(actual.toArray(JAVA_BYTE)))) {
            throw wrong(what);
        }
    }

    private static SafeBuffersException wrong(String what) {
        return new SafeBuffersException(what + " gives a wrong answer to its known-answer test");
    }

    private static MemorySegment hex(String hex) {
        return MemorySegment.ofArray(HEX.parseHex(hex));
    }

    private static MemorySegment ascii(String text) {
        return MemorySegment.ofArray(text.getBytes(StandardCharsets.US_ASCII));
    }
}
