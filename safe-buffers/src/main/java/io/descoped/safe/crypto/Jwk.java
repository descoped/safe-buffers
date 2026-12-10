package io.descoped.safe.crypto;

import io.descoped.safe.SecretBase64;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * A private JWK (RFC 7517, 7518, 8037) read in native memory and written as PKCS#8 DER into {@link Scratch}, so that
 * OpenSSL reads it as it reads any PKCS#8 key. RSA with all its CRT values (no {@code oth}), EC on P-256 or P-384,
 * OKP on Ed25519, and AKP (RFC 9964) for ML-DSA, whose {@code alg} names the parameter set, {@code priv} is the 32-byte
 * seed and {@code pub} the public key; a member of another kind (a {@code crv} on RSA, an {@code n} on EC) is refused.
 * The JSON's structure is parsed strictly, and the members the key needs are plain strings: unpadded Base64url for the
 * values. Unknown members (such as {@code kid} or {@code x5c}) are skipped, and their values are checked only loosely:
 * strings, objects and arrays by their structure, and a scalar as any run of letters, digits and number signs, not as
 * {@code true}, {@code false}, {@code null} or a number. The parser branches on the JSON's structure only; the values
 * are decoded in constant time.
 */
final class Jwk {

    private static final Set<String> STRINGS = Set.of("kty", "crv", "alg", "use", "n", "e", "d", "p", "q", "dp",
            "dq", "qi", "x", "y", "pub", "priv");
    private static final String KEY_OPS = "key_ops";
    /** The names this reader acts on; any other member is skipped. */
    private static final List<String> NAMES = Stream.concat(STRINGS.stream(), Stream.of(KEY_OPS, "oth")).toList();
    private static final int MAX_DEPTH = 16;
    private static final int KEY_LENGTH = 32;
    private static final List<String> RSA_ONLY = List.of("n", "e", "p", "q", "dp", "dq", "qi");
    private static final List<String> AKP_ONLY = List.of("pub", "priv");
    /** For each kty, the members of another kind: a JWK that has one names two kinds, and is refused. */
    private static final Map<String, List<String>> FOREIGN = Map.of(
            "RSA", List.of("crv", "x", "y", "pub", "priv"),
            "EC", Stream.concat(RSA_ONLY.stream(), AKP_ONLY.stream()).toList(),
            "OKP", Stream.of(RSA_ONLY.stream(), AKP_ONLY.stream(), Stream.of("y")).flatMap(s -> s).toList(),
            "AKP", Stream.concat(RSA_ONLY.stream(), Stream.of("crv", "x", "y", "d")).toList());
    /** RFC 9964's ML-DSA algorithms, which an AKP JWK's {@code alg} must name. */
    private static final List<String> ML_DSA = List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

    private static final byte[] VERSION_0 = {0x02, 0x01, 0x00};
    private static final byte[] VERSION_1 = {0x02, 0x01, 0x01};
    /** AlgorithmIdentifier: rsaEncryption with NULL parameters. */
    private static final byte[] RSA = {0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D,
            0x01, 0x01, 0x01, 0x05, 0x00};
    /** AlgorithmIdentifier: id-ecPublicKey on prime256v1. */
    private static final byte[] EC_P256 = {0x30, 0x13, 0x06, 0x07, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x02,
            0x01, 0x06, 0x08, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x03, 0x01, 0x07};
    /** AlgorithmIdentifier: id-ecPublicKey on secp384r1 (1.3.132.0.34). */
    private static final byte[] EC_P384 = {0x30, 0x10, 0x06, 0x07, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x02,
            0x01, 0x06, 0x05, 0x2B, (byte) 0x81, 0x04, 0x00, 0x22};
    /** The size of a P-384 coordinate and private key, in bytes (RFC 7518 sections 6.2.1.2 and 6.2.2.1). */
    private static final int P384_LENGTH = 48;
    /** AlgorithmIdentifier: id-Ed25519. */
    private static final byte[] ED25519 = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    /**
     * AlgorithmIdentifier: id-ml-dsa-44, -65 or -87 (RFC 9881), before the OID's last byte, 0x11, 0x12 or 0x13, which
     * {@link #mlDsa} writes.
     */
    private static final byte[] ML_DSA_ALGORITHM = {0x30, 0x0B, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03};
    /** ML-DSA-PrivateKey's seed: {@code [0]}, implicit, primitive (RFC 9881). */
    private static final int SEED = 0x80;

    /**
     * What a JWK says, beside the key: the type, the {@code alg} it is restricted to, and the public key it gives as
     * well, an Ed25519 key's {@code x} or an ML-DSA key's {@code pub}.
     */
    record Read(SigningKey.Type type, MemorySegment pkcs8, @Nullable SignatureAlgorithm algorithm,
                @Nullable MemorySegment publicKey) {
    }

    private final MemorySegment text;
    private long at;
    private final Map<String, MemorySegment> members = new HashMap<>();
    private @Nullable Set<String> keyOps;

    private Jwk(MemorySegment text) {
        this.text = text;
    }

    static Read read(MemorySegment text, Scratch scratch) {
        Jwk jwk = new Jwk(text);
        jwk.parse();
        return jwk.build(scratch);
    }

    // ------------------------------------------------------------------------------------------------ The JSON

    private void parse() {
        whitespace();
        expect('{');
        whitespace();
        if (peek() == '}') {
            at++;
        } else {
            do {
                whitespace();
                member();
                whitespace();
            } while (next() == ',');
            at--;
            expect('}');
        }
        whitespace();
        if (at != text.byteSize()) {
            throw invalid("text after the object");
        }
    }

    private void member() {
        MemorySegment name = string(true);
        String key = ascii(name);
        whitespace();
        expect(':');
        whitespace();
        if (key != null && (STRINGS.contains(key) || key.equals(KEY_OPS)) && seen(key)) {
            throw invalid("the member " + key + " twice");
        }
        if (key != null && STRINGS.contains(key)) {
            members.put(key, string(true));
        } else if (KEY_OPS.equals(key)) {
            keyOps = stringArray();
        } else if ("oth".equals(key)) {
            throw new IllegalArgumentException("An RSA JWK with more than two primes (oth) is not read");
        } else {
            skipValue(0);
        }
    }

    private boolean seen(String key) {
        return key.equals(KEY_OPS) ? keyOps != null : members.containsKey(key);
    }

    /**
     * A string's content, without the quotes; {@code plain} refuses an escape, which no member the key needs has. A
     * value skipped may have them.
     */
    private MemorySegment string(boolean plain) {
        expect('"');
        long start = at;
        while (true) {
            byte b = next();
            if (b == '"') {
                return text.asSlice(start, at - 1 - start);
            }
            if (b == '\\') {
                if (plain) {
                    throw invalid("an escape in a member the key needs");
                }
                next();
            } else if ((b & 0xFF) < 0x20) {
                throw invalid("a control character in a string");
            }
        }
    }

    private Set<String> stringArray() {
        Set<String> values = new HashSet<>();
        expect('[');
        whitespace();
        if (peek() == ']') {
            at++;
            return values;
        }
        do {
            whitespace();
            String value = known(string(true), List.of("sign"));
            values.add(value == null ? "" : value);
            whitespace();
        } while (next() == ',');
        at--;
        expect(']');
        return values;
    }

    private void skipValue(int depth) {
        if (depth > MAX_DEPTH) {
            throw invalid("nesting deeper than " + MAX_DEPTH);
        }
        byte b = peek();
        switch (b) {
            case '"' -> string(false);
            case '{', '[' -> skipContainer(b == '{', depth);
            default -> {
                long start = at;
                while (at < text.byteSize() && isScalar(text.get(JAVA_BYTE, at))) {
                    at++;
                }
                if (at == start) {
                    throw invalid("a value that is not JSON");
                }
            }
        }
    }

    /** An object or an array, whose opening bracket is next. */
    private void skipContainer(boolean object, int depth) {
        at++;
        char close = object ? '}' : ']';
        whitespace();
        if (peek() == close) {
            at++;
            return;
        }
        do {
            whitespace();
            if (object) {
                string(false);
                whitespace();
                expect(':');
                whitespace();
            }
            skipValue(depth + 1);
            whitespace();
        } while (next() == ',');
        at--;
        expect(close);
    }

    private static boolean isScalar(byte b) {
        return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b == '-' || b == '+' || b == '.' || b == 'E';
    }

    private void whitespace() {
        while (at < text.byteSize()) {
            byte b = text.get(JAVA_BYTE, at);
            if (b != ' ' && b != '\t' && b != '\n' && b != '\r') {
                return;
            }
            at++;
        }
    }

    private byte peek() {
        if (at >= text.byteSize()) {
            throw invalid("an early end");
        }
        return text.get(JAVA_BYTE, at);
    }

    private byte next() {
        byte b = peek();
        at++;
        return b;
    }

    private void expect(char c) {
        if (next() != c) {
            throw invalid("'" + c + "' expected");
        }
    }

    /** A short ASCII name or keyword as a string, or {@code null} for anything else; never a value the key holds. */
    private static @Nullable String ascii(MemorySegment value) {
        return known(value, NAMES);
    }

    /**
     * The one of {@code candidates} that {@code value} is, compared in place, or {@code null}. Nothing of the text is
     * copied: a malformed JWK could make a name or a keyword run into a value the key holds.
     */
    private static @Nullable String known(MemorySegment value, Iterable<String> candidates) {
        for (String candidate : candidates) {
            byte[] bytes = candidate.getBytes(StandardCharsets.US_ASCII);
            if (value.byteSize() == bytes.length
                    && value.mismatch(MemorySegment.ofArray(bytes)) == -1) {
                return candidate;
            }
        }
        return null;
    }

    /** A refusal that says where, as a byte offset, and what; never what the text holds. */
    private IllegalArgumentException invalid(String what) {
        return new IllegalArgumentException("The JWK is not valid JSON at byte " + at + ": " + what);
    }

    // ------------------------------------------------------------------------------------------------ The key

    private Read build(Scratch scratch) {
        String kty = plain("kty", List.of("RSA", "EC", "OKP", "AKP"));
        for (String foreign : FOREIGN.get(kty)) {
            if (members.containsKey(foreign)) {
                throw new IllegalArgumentException("The JWK's kty is " + kty + ", but it has " + foreign);
            }
        }
        String crv = members.containsKey("crv") ? plain("crv", List.of("P-256", "P-384", "Ed25519")) : null;
        SigningKey.Type type = switch (kty) {
            case "RSA" -> SigningKey.Type.RSA;
            case "EC" -> {
                if ("P-256".equals(crv)) {
                    yield SigningKey.Type.EC_P256;
                }
                if ("P-384".equals(crv)) {
                    yield SigningKey.Type.EC_P384;
                }
                throw new IllegalArgumentException("An EC JWK is read on P-256 or P-384 only");
            }
            case "OKP" -> {
                if (!"Ed25519".equals(crv)) {
                    throw new IllegalArgumentException("An OKP JWK is read for Ed25519 only");
                }
                yield SigningKey.Type.ED25519;
            }
            case "AKP" -> switch (plain("alg", ML_DSA)) {
                case "ML-DSA-44" -> SigningKey.Type.ML_DSA_44;
                case "ML-DSA-65" -> SigningKey.Type.ML_DSA_65;
                default -> SigningKey.Type.ML_DSA_87;
            };
            default -> throw new IllegalStateException(kty);
        };
        if (members.containsKey("use")) {
            plain("use", List.of("sig"));
        }
        if (keyOps != null && !keyOps.contains("sign")) {
            throw new IllegalArgumentException("The JWK's key_ops do not include sign");
        }
        SignatureAlgorithm algorithm = null;
        if (members.containsKey("alg")) {
            List<String> names = type.algorithms().stream().flatMap(a -> a.joseNames().stream()).toList();
            algorithm = SignatureAlgorithm.fromJose(plain("alg", names)).orElseThrow();
        }
        return switch (type) {
            case RSA -> new Read(type, rsa(scratch), algorithm, null);
            case EC_P256 -> new Read(type, ec(scratch, EC_P256, KEY_LENGTH), algorithm, null);
            case EC_P384 -> new Read(type, ec(scratch, EC_P384, P384_LENGTH), algorithm, null);
            case ED25519 -> {
                MemorySegment x = value("x", scratch);
                exactly("x", x, KEY_LENGTH);
                yield new Read(type, ed25519(scratch), algorithm, x);
            }
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> new Read(type, mlDsa(type, scratch), algorithm,
                    value("pub", scratch));
        };
    }

    /** The member {@code name}, which must be one of {@code allowed}; a refusal names those, never the value. */
    private String plain(String name, List<String> allowed) {
        MemorySegment value = members.get(name);
        if (value == null) {
            throw new IllegalArgumentException("The JWK has no " + name);
        }
        String known = known(value, allowed);
        if (known == null) {
            throw new IllegalArgumentException("The JWK's " + name + " is not one of " + allowed);
        }
        return known;
    }

    /** RSAPrivateKey (RFC 8017) in PrivateKeyInfo. */
    private MemorySegment rsa(Scratch scratch) {
        String[] names = {"n", "e", "d", "p", "q", "dp", "dq", "qi"};
        MemorySegment[] values = new MemorySegment[names.length];
        long content = VERSION_0.length;
        for (int i = 0; i < names.length; i++) {
            values[i] = value(names[i], scratch);
            content += Der.tlv(Der.integerLength(values[i]));
        }
        long sequence = Der.tlv(content);
        long info = VERSION_0.length + RSA.length + Der.tlv(sequence);
        MemorySegment out = scratch.allocate(Der.tlv(info));
        Der der = new Der(out);
        der.header(Der.SEQUENCE, info);
        der.raw(VERSION_0);
        der.raw(RSA);
        der.header(Der.OCTET_STRING, sequence);
        der.header(Der.SEQUENCE, content);
        der.raw(VERSION_0);
        for (MemorySegment value : values) {
            der.writeInteger(value);
        }
        return out;
    }

    /**
     * ECPrivateKey (RFC 5915), with the public point, in PrivateKeyInfo: on the curve of {@code algorithmIdentifier},
     * whose coordinates and private key are {@code length} bytes.
     */
    private MemorySegment ec(Scratch scratch, byte[] algorithmIdentifier, int length) {
        MemorySegment d = value("d", scratch);
        MemorySegment x = value("x", scratch);
        MemorySegment y = value("y", scratch);
        exactly("d", d, length);
        exactly("x", x, length);
        exactly("y", y, length);
        long point = 1 + 1 + 2L * length;
        long publicKey = Der.tlv(Der.tlv(point));
        long ecKey = VERSION_1.length + Der.tlv(length) + publicKey;
        long info = VERSION_0.length + algorithmIdentifier.length + Der.tlv(Der.tlv(ecKey));
        MemorySegment out = scratch.allocate(Der.tlv(info));
        Der der = new Der(out);
        der.header(Der.SEQUENCE, info);
        der.raw(VERSION_0);
        der.raw(algorithmIdentifier);
        der.header(Der.OCTET_STRING, Der.tlv(ecKey));
        der.header(Der.SEQUENCE, ecKey);
        der.raw(VERSION_1);
        der.header(Der.OCTET_STRING, length);
        der.raw(d);
        der.header(Der.CONTEXT_1, Der.tlv(point));
        der.header(Der.BIT_STRING, point);
        der.put(0);
        der.put(4);
        der.raw(x);
        der.raw(y);
        return out;
    }

    /** CurvePrivateKey (RFC 8410) in PrivateKeyInfo. */
    private MemorySegment ed25519(Scratch scratch) {
        MemorySegment d = value("d", scratch);
        exactly("d", d, KEY_LENGTH);
        long inner = Der.tlv(KEY_LENGTH);
        long info = VERSION_0.length + ED25519.length + Der.tlv(inner);
        MemorySegment out = scratch.allocate(Der.tlv(info));
        Der der = new Der(out);
        der.header(Der.SEQUENCE, info);
        der.raw(VERSION_0);
        der.raw(ED25519);
        der.header(Der.OCTET_STRING, inner);
        der.header(Der.OCTET_STRING, KEY_LENGTH);
        der.raw(d);
        return out;
    }

    /** ML-DSA-PrivateKey (RFC 9881) in its seed form, the only form RFC 9964 gives, in PrivateKeyInfo. */
    private MemorySegment mlDsa(SigningKey.Type type, Scratch scratch) {
        MemorySegment seed = value("priv", scratch);
        exactly("priv", seed, KEY_LENGTH);
        long inner = Der.tlv(KEY_LENGTH);
        long info = VERSION_0.length + ML_DSA_ALGORITHM.length + 1 + Der.tlv(inner);
        MemorySegment out = scratch.allocate(Der.tlv(info));
        Der der = new Der(out);
        der.header(Der.SEQUENCE, info);
        der.raw(VERSION_0);
        der.raw(ML_DSA_ALGORITHM);
        der.put(switch (type) {
            case ML_DSA_44 -> 0x11;
            case ML_DSA_65 -> 0x12;
            default -> 0x13;
        });
        der.header(Der.OCTET_STRING, inner);
        der.header(SEED, KEY_LENGTH);
        der.raw(seed);
        return out;
    }

    private static void exactly(String name, MemorySegment value, int length) {
        if (value.byteSize() != length) {
            throw new IllegalArgumentException("The JWK's " + name + " is " + length + " bytes, not "
                    + value.byteSize());
        }
    }

    /**
     * A member's value, unpadded Base64url (RFC 7515), decoded into {@code scratch}. It is padded there and given to
     * {@link SecretBase64}'s strict decoding, so a value with padding of its own, or with bits left over, is refused.
     */
    private MemorySegment value(String name, Scratch scratch) {
        MemorySegment encoded = members.get(name);
        if (encoded == null) {
            throw new IllegalArgumentException("The JWK has no " + name);
        }
        long length = encoded.byteSize();
        if (length == 0 || length % 4 == 1) {
            throw new IllegalArgumentException("The JWK's " + name + " is not unpadded Base64url");
        }
        int padding = 0;
        for (long i = 0; i < length; i++) {
            padding |= ((0 - ((encoded.get(JAVA_BYTE, i) & 0xFF) ^ '=')) >> 8 & 1) ^ 1;
        }
        if (padding != 0) {
            throw new IllegalArgumentException("The JWK's " + name + " is not unpadded Base64url");
        }
        long paddedLength = (length + 3) / 4 * 4;
        MemorySegment padded = scratch.allocate(paddedLength);
        MemorySegment.copy(encoded, 0, padded, 0, length);
        padded.asSlice(length).fill((byte) '=');
        MemorySegment out = scratch.allocate(SecretBase64.decodedLength(padded));
        try {
            SecretBase64.decode(padded, SecretBase64.Alphabet.URL_SAFE, out);
        } catch (IllegalArgumentException _) {
            throw new IllegalArgumentException("The JWK's " + name + " is not unpadded Base64url");
        }
        return out;
    }
}
