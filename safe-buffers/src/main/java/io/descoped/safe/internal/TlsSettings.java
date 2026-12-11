package io.descoped.safe.internal;

import io.descoped.safe.SafeBuffersException;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;

import static io.descoped.safe.internal.OpenSsl.call;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * The cipher suites, ciphers and key exchange groups of every TLS context, and the self-tests that prove a platform's
 * OpenSSL takes them: one place, so that what a context sets and what the self-tests prove cannot drift apart.
 */
public final class TlsSettings {

    // 256-bit keys first, for a margin against a quantum computer; AES-128-GCM last, since every TLS 1.3 server must
    // support it and some take nothing else.
    private static final String TLS13_SUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
            + ":TLS_AES_128_GCM_SHA256";
    private static final String TLS12_CIPHERS = "ECDHE+AESGCM+AES256:ECDHE+CHACHA20:ECDHE+AESGCM+AES128";
    /**
     * After the hybrids, OpenSSL 3.5's default elliptic curves, tuples and key share (its
     * {@code TLS_DEFAULT_GROUP_LIST}, each entry skipped if a provider lacks it), less finite-field DHE. Every TLS 1.3
     * server can do without it, since RFC 9846 (section 9.1) requires secp256r1, and in tests some TLS 1.3 handshakes
     * over it with the JDK's server failed, up to 8 in 1,000, while none over an elliptic curve did. The syntax is
     * OpenSSL 3.5's: an older OpenSSL refuses the list.
     */
    private static final String AFTER_HYBRIDS = " / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1";
    /** Where there is no hybrid: OpenSSL 3.0's default elliptic curves, in their default order. */
    private static final String CURVES = "X25519:P-256:X448:P-521:P-384";
    /** The hybrid post-quantum group with ML-KEM-768, the one OpenSSL 3.5 offers by default. */
    public static final String HYBRID = "X25519MLKEM768";
    /** {@link #HYBRID}'s codepoint in IANA's TLS Supported Groups registry (RFC 10024, section 7). */
    private static final int HYBRID_CODEPOINT = 0x11EC;
    /** The hybrid post-quantum group with ML-KEM-1024: P-384 with ML-KEM-1024. */
    public static final String HYBRID_1024 = "SecP384r1MLKEM1024";
    /** {@link #HYBRID_1024}'s codepoint in the same registry. */
    private static final int HYBRID_1024_CODEPOINT = 0x11ED;

    private TlsSettings() {
    }

    /** The key exchange groups a context offers. */
    public enum Groups {
        /**
         * The hybrids the self-tests proved, then OpenSSL 3.5's default elliptic curves ({@link #AFTER_HYBRIDS}), for
         * servers without a hybrid. The key shares are {@link #HYBRID}'s, where it is proved, and X25519's:
         * {@link #HYBRID_1024}'s is larger than one TCP segment, and a server that takes it asks for it.
         */
        HYBRID_FIRST,
        /** The elliptic curves of {@link #CURVES} that the loaded providers have, in that order: no hybrid. */
        CURVES,
        /** The hybrids the self-tests proved, alone, {@link #HYBRID} first: a server with neither is refused. */
        HYBRID_ONLY,
        /** {@link #HYBRID_1024} alone: a server without it is refused. */
        ML_KEM_1024_ONLY
    }

    /**
     * Sets the TLS 1.3 cipher suites, the TLS 1.2 ciphers and the key exchange groups on {@code ctx}. Which groups is
     * the caller's choice, made once by the self-tests ({@code Capability.HYBRID_TLS} and
     * {@code Capability.HYBRID_TLS_ML_KEM_1024}), never by what OpenSSL happens to accept here.
     *
     * @param ssl     the binding
     * @param ctx     an {@code SSL_CTX}
     * @param groups  the key exchange groups to offer
     * @param hybrids for {@link Groups#HYBRID_FIRST} and {@link Groups#HYBRID_ONLY}, the hybrids the self-tests
     *                proved, {@link #HYBRID} first; at least one
     * @throws SafeBuffersException if OpenSSL refuses one of them
     */
    public static void apply(OpenSsl ssl, MemorySegment ctx, Groups groups, List<String> hybrids) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment suites = arena.allocateFrom(TLS13_SUITES);
            check(ssl, call(() -> (int) ssl.ctxSetCiphersuites.invokeExact(ctx, suites)) == 1,
                    "the TLS 1.3 cipher suites");
            MemorySegment ciphers = arena.allocateFrom(TLS12_CIPHERS);
            check(ssl, call(() -> (int) ssl.ctxSetCipherList.invokeExact(ctx, ciphers)) == 1, "the TLS 1.2 ciphers");
            if (groups == Groups.HYBRID_FIRST || groups == Groups.HYBRID_ONLY) {
                if (hybrids.isEmpty()) {
                    throw new IllegalArgumentException("No hybrid to offer");
                }
                String list = hybrids.stream().map(group -> group.equals(HYBRID) ? "*" + group : group)
                        .collect(Collectors.joining(":")) + (groups == Groups.HYBRID_FIRST ? AFTER_HYBRIDS : "");
                check(ssl, setGroups(ssl, ctx, arena, list), "the key exchange groups " + list);
            } else if (groups == Groups.ML_KEM_1024_ONLY) {
                check(ssl, setGroups(ssl, ctx, arena, HYBRID_1024), "the key exchange group " + HYBRID_1024);
            } else if (!setGroups(ssl, ctx, arena, CURVES)) {
                // One curve the loaded providers lack fails the whole list: keep those they have, in the same order.
                String available = Arrays.stream(CURVES.split(":"))
                        .filter(group -> setGroups(ssl, ctx, arena, group))
                        .collect(Collectors.joining(":"));
                check(ssl, !available.isEmpty() && setGroups(ssl, ctx, arena, available), "the key exchange groups");
            }
            ssl.clearErrors();
        }
    }

    private static boolean setGroups(OpenSsl ssl, MemorySegment ctx, Arena arena, String list) {
        MemorySegment groups = arena.allocateFrom(list);
        ssl.clearErrors();
        return call(() -> (long) ssl.ctxCtrl.invokeExact(ctx, OpenSsl.SSL_CTRL_SET_GROUPS_LIST, 0L, groups)) == 1;
    }

    private static void check(OpenSsl ssl, boolean ok, String what) {
        if (!ok) {
            throw new SafeBuffersException("Cannot set " + what + " for TLS: " + ssl.errors());
        }
    }

    // ------------------------------------------------------------------------------------------------ Self-tests

    /**
     * Proves that OpenSSL takes the settings with the elliptic curves ({@link Groups#CURVES}): a client context with
     * them.
     *
     * @throws SafeBuffersException if it does not
     */
    public static void selfTest() {
        OpenSsl ssl = OpenSsl.get();
        withContext(ssl, ctx -> {
            apply(ssl, ctx, Groups.CURVES, List.of());
            return null;
        });
    }

    /**
     * Proves that a context can offer the hybrid X25519MLKEM768: OpenSSL takes the settings with it before the
     * elliptic curves ({@link Groups#HYBRID_FIRST}), whose syntax is OpenSSL 3.5's, and alone
     * ({@link Groups#HYBRID_ONLY}), so a provider has it as a TLS group; and a round trip of its key encapsulation
     * gives both sides the same secret.
     *
     * @throws SafeBuffersException if one of them fails
     */
    public static void hybridSelfTest() {
        OpenSsl ssl = OpenSsl.get();
        withContext(ssl, ctx -> {
            apply(ssl, ctx, Groups.HYBRID_FIRST, List.of(HYBRID));
            apply(ssl, ctx, Groups.HYBRID_ONLY, List.of(HYBRID));
            return null;
        });
        encapsulation(ssl, HYBRID);
    }

    /**
     * Proves that a context can offer the hybrid SecP384r1MLKEM1024: OpenSSL takes the settings with it alone
     * ({@link Groups#ML_KEM_1024_ONLY}) and before the elliptic curves ({@link Groups#HYBRID_FIRST}), so a provider has
     * it as a TLS group; and a round trip of its key encapsulation gives both sides the same secret. Independent of
     * {@link #hybridSelfTest()}: a platform may have either hybrid without the other.
     *
     * @throws SafeBuffersException if one of them fails
     */
    public static void hybrid1024SelfTest() {
        OpenSsl ssl = OpenSsl.get();
        withContext(ssl, ctx -> {
            apply(ssl, ctx, Groups.ML_KEM_1024_ONLY, List.of());
            apply(ssl, ctx, Groups.HYBRID_FIRST, List.of(HYBRID_1024));
            return null;
        });
        encapsulation(ssl, HYBRID_1024);
    }

    /**
     * The key exchange group a session negotiated, by name.
     *
     * @param ssl     the binding
     * @param session an {@code SSL} whose handshake is done
     * @return OpenSSL's short name of the group, {@link #HYBRID} or {@link #HYBRID_1024} for a hybrid, or its codepoint
     * for a group OpenSSL has no name for; {@code "none"} if no group was negotiated
     */
    @SuppressWarnings("restricted")
    public static String negotiatedGroup(OpenSsl ssl, MemorySegment session) {
        long group = call(() -> (long) ssl.sslCtrl.invokeExact(session, OpenSsl.SSL_CTRL_GET_NEGOTIATED_GROUP, 0L,
                MemorySegment.NULL));
        if (group <= 0) {
            return "none";
        }
        if ((group & OpenSsl.TLSEXT_NID_UNKNOWN) != 0) {
            int codepoint = (int) (group & 0xFFFF);
            return switch (codepoint) {
                case HYBRID_CODEPOINT -> HYBRID;
                case HYBRID_1024_CODEPOINT -> HYBRID_1024;
                default -> String.format("group 0x%04x", codepoint);
            };
        }
        int nid = (int) group;
        MemorySegment name = call(() -> (MemorySegment) ssl.objNid2sn.invokeExact(nid));
        return name.equals(MemorySegment.NULL) ? "NID " + nid : name.reinterpret(Long.MAX_VALUE).getString(0);
    }

    /** A key pair of the hybrid {@code group}, and its encapsulation and decapsulation, which must agree. */
    private static void encapsulation(OpenSsl ssl, String group) {
        MemorySegment pkey = MemorySegment.NULL;
        MemorySegment encapsulating = MemorySegment.NULL;
        MemorySegment decapsulating = MemorySegment.NULL;
        try (Arena arena = Arena.ofConfined()) {
            ssl.clearErrors();
            MemorySegment name = arena.allocateFrom(group);
            MemorySegment keygen = call(() -> (MemorySegment) ssl.pkeyCtxNewFromName.invokeExact(MemorySegment.NULL,
                    name, MemorySegment.NULL));
            kemCheck(ssl, group, !keygen.equals(MemorySegment.NULL), "has no key management");
            try {
                kemCheck(ssl, group, call(() -> (int) ssl.pkeyKeygenInit.invokeExact(keygen)) == 1,
                        "cannot start a key");
                MemorySegment slot = arena.allocate(ADDRESS);
                kemCheck(ssl, group, call(() -> (int) ssl.pkeyGenerate.invokeExact(keygen, slot)) == 1,
                        "cannot generate a key");
                pkey = slot.get(ADDRESS, 0);
            } finally {
                call(() -> {
                    ssl.pkeyCtxFree.invokeExact(keygen);
                    return null;
                });
            }
            MemorySegment key = pkey;
            encapsulating = call(() -> (MemorySegment) ssl.pkeyCtxNewFromPkey.invokeExact(MemorySegment.NULL, key,
                    MemorySegment.NULL));
            decapsulating = call(() -> (MemorySegment) ssl.pkeyCtxNewFromPkey.invokeExact(MemorySegment.NULL, key,
                    MemorySegment.NULL));
            MemorySegment encaps = encapsulating;
            MemorySegment decaps = decapsulating;
            kemCheck(ssl, group, !encaps.equals(MemorySegment.NULL) && !decaps.equals(MemorySegment.NULL),
                    "has no context for its key");
            kemCheck(ssl, group,
                    call(() -> (int) ssl.pkeyEncapsulateInit.invokeExact(encaps, MemorySegment.NULL)) == 1
                    && call(() -> (int) ssl.pkeyDecapsulateInit.invokeExact(decaps, MemorySegment.NULL)) == 1,
                    "cannot start an encapsulation");
            MemorySegment wrappedLength = arena.allocate(JAVA_LONG);
            MemorySegment secretLength = arena.allocate(JAVA_LONG);
            kemCheck(ssl, group, call(() -> (int) ssl.pkeyEncapsulate.invokeExact(encaps, MemorySegment.NULL,
                    wrappedLength, MemorySegment.NULL, secretLength)) == 1, "gives no sizes");
            MemorySegment wrapped = arena.allocate(wrappedLength.get(JAVA_LONG, 0));
            MemorySegment sent = arena.allocate(secretLength.get(JAVA_LONG, 0));
            MemorySegment received = arena.allocate(secretLength.get(JAVA_LONG, 0));
            MemorySegment receivedLength = arena.allocateFrom(JAVA_LONG, received.byteSize());
            try {
                kemCheck(ssl, group, call(() -> (int) ssl.pkeyEncapsulate.invokeExact(encaps, wrapped, wrappedLength,
                        sent, secretLength)) == 1, "cannot encapsulate");
                long length = wrappedLength.get(JAVA_LONG, 0);
                kemCheck(ssl, group, call(() -> (int) ssl.pkeyDecapsulate.invokeExact(decaps, received,
                        receivedLength, wrapped, length)) == 1, "cannot decapsulate");
                kemCheck(ssl, group, secretLength.get(JAVA_LONG, 0) == receivedLength.get(JAVA_LONG, 0)
                        && sent.asSlice(0, secretLength.get(JAVA_LONG, 0)).mismatch(
                        received.asSlice(0, receivedLength.get(JAVA_LONG, 0))) == -1,
                        "gives the two sides different secrets");
            } finally {
                // Not anyone's secret, but wiped all the same.
                sent.fill((byte) 0);
                received.fill((byte) 0);
            }
        } finally {
            free(ssl, decapsulating);
            free(ssl, encapsulating);
            if (!pkey.equals(MemorySegment.NULL)) {
                MemorySegment key = pkey;
                call(() -> {
                    ssl.pkeyFree.invokeExact(key);
                    return null;
                });
            }
        }
    }

    private static void free(OpenSsl ssl, MemorySegment pkeyCtx) {
        if (!pkeyCtx.equals(MemorySegment.NULL)) {
            call(() -> {
                ssl.pkeyCtxFree.invokeExact(pkeyCtx);
                return null;
            });
        }
    }

    private static void kemCheck(OpenSsl ssl, String group, boolean ok, String what) {
        if (!ok) {
            throw new SafeBuffersException(group + "'s key encapsulation " + what + ": " + ssl.errors());
        }
    }

    /** {@code task} on a new client context, freed after. */
    private static void withContext(OpenSsl ssl, Function<MemorySegment, ?> task) {
        ssl.clearErrors();
        MemorySegment method = call(() -> (MemorySegment) ssl.tlsClientMethod.invokeExact());
        MemorySegment ctx = call(() -> (MemorySegment) ssl.ctxNew.invokeExact(method));
        if (ctx.equals(MemorySegment.NULL)) {
            throw new SafeBuffersException("Cannot create a TLS context: " + ssl.errors());
        }
        try {
            task.apply(ctx);
        } finally {
            call(() -> {
                ssl.ctxFree.invokeExact(ctx);
                return null;
            });
            ssl.clearErrors();
        }
    }
}
