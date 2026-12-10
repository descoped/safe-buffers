package io.descoped.safe.internal;

import io.descoped.safe.SafeBuffersException;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * The OpenSSL 3 calls TLS and the digests need, through the Foreign Function &amp; Memory API, from the system's
 * {@code libssl} and {@code libcrypto}: {@code libssl.so.3} on Linux, Homebrew's {@code openssl@3} on macOS. Nothing
 * is bundled. Every call bound here is in OpenSSL 3.0; what a platform's OpenSSL can actually do is proved by the
 * self-tests of {@code io.descoped.safe.crypto.Capability}, never inferred from {@link #version}.
 *
 * <p>OpenSSL's error queue is per thread. A virtual thread can move to another carrier between two calls, so an
 * error read from the queue may be missing; it is used for messages only, and a failure is reported either way.
 */
@SuppressWarnings("restricted")
public final class OpenSsl {

    public static final int SSL_ERROR_NONE = 0;
    public static final int SSL_ERROR_WANT_READ = 2;
    public static final int SSL_ERROR_WANT_WRITE = 3;
    public static final int SSL_ERROR_ZERO_RETURN = 6;

    public static final int SSL_VERIFY_PEER = 1;
    public static final int SSL_CTRL_MODE = 33;
    public static final int SSL_CTRL_SET_TLSEXT_HOSTNAME = 55;
    public static final int SSL_CTRL_SET_GROUPS_LIST = 92;
    public static final int SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
    public static final int SSL_CTRL_SET_MAX_PROTO_VERSION = 124;
    /** {@code SSL_get_negotiated_group}: the group's NID, or {@link #TLSEXT_NID_UNKNOWN} with its TLS codepoint. */
    public static final int SSL_CTRL_GET_NEGOTIATED_GROUP = 134;
    /** Set in a negotiated group that has no NID; the low 16 bits are the group's TLS codepoint. */
    public static final long TLSEXT_NID_UNKNOWN = 0x1000000L;
    public static final long SSL_MODE_RELEASE_BUFFERS = 0x10;
    /** Clear decrypted data once it is handed over, and on {@code SSL_free} (OpenSSL 3.0). */
    public static final long SSL_OP_CLEANSE_PLAINTEXT = 1L << 1;
    public static final long SSL_OP_NO_COMPRESSION = 1L << 17;
    public static final long SSL_OP_NO_RENEGOTIATION = 1L << 30;
    public static final long TLS1_2_VERSION = 0x0303;
    public static final long TLS1_3_VERSION = 0x0304;
    public static final long TLSEXT_NAMETYPE_HOST_NAME = 0;
    public static final long X509_V_OK = 0;
    public static final int EVP_CTRL_GCM_GET_TAG = 0x10;
    public static final int EVP_CTRL_GCM_SET_TAG = 0x11;
    public static final int OSSL_PARAM_UNSIGNED_INTEGER = 2;
    public static final int OSSL_PARAM_UTF8_STRING = 4;
    public static final int OSSL_PARAM_OCTET_STRING = 5;
    /** {@code OSSL_PARAM_UNMODIFIED}: a parameter's {@code return_size} before a call. */
    public static final long OSSL_PARAM_UNMODIFIED = -1L;
    private static final long OPENSSL_3 = 0x30000000L;

    /** {@code OpenSSL_version_num()}: {@code 0xMNN00PP0}, major, minor and patch. */
    public final long version;

    public final MethodHandle tlsClientMethod;
    public final MethodHandle ctxNew;
    public final MethodHandle ctxFree;
    public final MethodHandle ctxCtrl;
    public final MethodHandle ctxSetOptions;
    public final MethodHandle ctxSetCiphersuites;
    public final MethodHandle ctxSetCipherList;
    public final MethodHandle ctxGetSecurityLevel;
    public final MethodHandle ctxSetSecurityLevel;
    public final MethodHandle ctxSetVerify;
    public final MethodHandle ctxSetDefaultVerifyPaths;
    public final MethodHandle ctxLoadVerifyLocations;
    public final MethodHandle sslNew;
    public final MethodHandle sslFree;
    public final MethodHandle sslCtrl;
    public final MethodHandle sslSet1Host;
    public final MethodHandle sslGet0Param;
    public final MethodHandle paramSet1IpAsc;
    public final MethodHandle bioSMem;
    public final MethodHandle bioNew;
    public final MethodHandle bioFree;
    public final MethodHandle sslSetBio;
    public final MethodHandle bioWrite;
    public final MethodHandle bioRead;
    public final MethodHandle bioCtrlPending;
    public final MethodHandle sslSetConnectState;
    public final MethodHandle sslDoHandshake;
    public final MethodHandle sslReadEx;
    public final MethodHandle sslWriteEx;
    public final MethodHandle sslGetError;
    public final MethodHandle sslPending;
    public final MethodHandle sslGetVerifyResult;
    public final MethodHandle verifyErrorString;
    public final MethodHandle sslGet0PeerCertificate;
    public final MethodHandle sslShutdown;
    public final MethodHandle evpSha256;
    public final MethodHandle evpDigest;
    public final MethodHandle hmac;
    /** {@link #evpDigest} and {@link #hmac} as critical calls, which may be given heap segments. */
    public final MethodHandle evpDigestCritical;
    public final MethodHandle hmacCritical;
    public final MethodHandle randBytes;
    public final MethodHandle randPrivBytes;
    /** {@link #randBytes} as a critical call, for public random bytes into a heap segment. */
    public final MethodHandle randBytesCritical;
    public final MethodHandle cipherCtxNew;
    public final MethodHandle cipherCtxFree;
    public final MethodHandle cipherCtxCtrl;
    public final MethodHandle aes256Gcm;
    /** AES-256 on single blocks, without padding, for the key derivation of XAES-256-GCM: the cipher and the switch. */
    public final MethodHandle aes256Ecb;
    public final MethodHandle cipherCtxSetPadding;
    public final MethodHandle encryptInit;
    public final MethodHandle encryptUpdate;
    public final MethodHandle encryptFinal;
    public final MethodHandle decryptInit;
    public final MethodHandle decryptUpdate;
    public final MethodHandle decryptFinal;
    /** {@link #encryptUpdate} and {@link #decryptUpdate} as critical calls, which may be given heap segments. */
    public final MethodHandle encryptUpdateCritical;
    public final MethodHandle decryptUpdateCritical;
    public final MethodHandle kdfFetch;
    public final MethodHandle kdfFree;
    public final MethodHandle kdfCtxNew;
    public final MethodHandle kdfCtxFree;
    public final MethodHandle kdfDerive;
    public final MethodHandle errGetError;
    public final MethodHandle errErrorStringN;
    public final MethodHandle errClearError;
    /** Private keys: PKCS#8 in, the key's kind and size, a consistency check, generation, the public key out. */
    public final MethodHandle d2iPkcs8PrivKeyInfo;
    public final MethodHandle pkcs82Pkey;
    public final MethodHandle pkcs8PrivKeyInfoFree;
    public final MethodHandle pkeyFree;
    public final MethodHandle pkeyGetBaseId;
    /** {@code EVP_PKEY_is_a}: whether a key is of a kind, by name, such as a provider's ML-DSA key. */
    public final MethodHandle pkeyIsA;
    public final MethodHandle pkeyGetBits;
    public final MethodHandle pkeyGetSize;
    public final MethodHandle pkeyGetUtf8StringParam;
    public final MethodHandle pkeyGetRawPublicKey;
    public final MethodHandle pkeyCtxNewFromPkey;
    public final MethodHandle pkeyCtxNewFromName;
    public final MethodHandle pkeyCtxFree;
    public final MethodHandle pkeyPairwiseCheck;
    public final MethodHandle pkeyKeygenInit;
    public final MethodHandle pkeyCtxSetGroupName;
    public final MethodHandle pkeyGenerate;
    public final MethodHandle i2dPubkey;
    /** Signing: a digest context, its set-up with the key, RSA-PSS's settings, and the one-shot signature. */
    public final MethodHandle mdCtxNew;
    public final MethodHandle mdCtxFree;
    public final MethodHandle digestSignInit;
    public final MethodHandle pkeyCtxSetRsaPadding;
    public final MethodHandle pkeyCtxSetRsaPssSaltlen;
    public final MethodHandle digestSign;
    /** {@link #digestSign} as a critical call, for a message on the heap (a message is not secret). */
    public final MethodHandle digestSignCritical;
    /** Key encapsulation, for the self-test of TLS's hybrid key exchange. */
    public final MethodHandle pkeyEncapsulateInit;
    public final MethodHandle pkeyEncapsulate;
    public final MethodHandle pkeyDecapsulateInit;
    public final MethodHandle pkeyDecapsulate;
    /** {@code OBJ_nid2sn}: the short name of an NID, such as a negotiated TLS group's. */
    public final MethodHandle objNid2sn;

    private static final class Holder {
        static final OpenSsl INSTANCE = new OpenSsl();
    }

    /**
     * The bound calls, loaded on first use.
     *
     * @throws SafeBuffersException if OpenSSL 3 is not found
     */
    public static OpenSsl get() {
        try {
            return Holder.INSTANCE;
        } catch (ExceptionInInitializerError e) {
            if (e.getCause() instanceof SafeBuffersException s) {
                throw s;
            }
            throw e;
        } catch (NoClassDefFoundError e) {
            // A second use after the first one failed.
            throw new SafeBuffersException("OpenSSL 3 could not be loaded; see the first failure", e);
        }
    }

    private OpenSsl() {
        SymbolLookup lookup = load();
        Linker linker = Linker.nativeLinker();
        Binder b = new Binder(linker, lookup);
        MethodHandle versionNum = b.bind("OpenSSL_version_num", FunctionDescriptor.of(JAVA_LONG));
        version = call(() -> (long) versionNum.invokeExact());
        if (Long.compareUnsigned(version, OPENSSL_3) < 0) {
            throw new SafeBuffersException("The cryptography and TLS need OpenSSL 3, found version 0x"
                    + Long.toHexString(version));
        }
        tlsClientMethod = b.bind("TLS_client_method", FunctionDescriptor.of(ADDRESS));
        ctxNew = b.bind("SSL_CTX_new", FunctionDescriptor.of(ADDRESS, ADDRESS));
        ctxFree = b.bind("SSL_CTX_free", FunctionDescriptor.ofVoid(ADDRESS));
        ctxCtrl = b.bind("SSL_CTX_ctrl", FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT, JAVA_LONG, ADDRESS));
        ctxSetOptions = b.bind("SSL_CTX_set_options", FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_LONG));
        ctxSetCiphersuites = b.bind("SSL_CTX_set_ciphersuites", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        ctxSetCipherList = b.bind("SSL_CTX_set_cipher_list", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        ctxGetSecurityLevel = b.bind("SSL_CTX_get_security_level", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        ctxSetSecurityLevel = b.bind("SSL_CTX_set_security_level", FunctionDescriptor.ofVoid(ADDRESS, JAVA_INT));
        ctxSetVerify = b.bind("SSL_CTX_set_verify", FunctionDescriptor.ofVoid(ADDRESS, JAVA_INT, ADDRESS));
        ctxSetDefaultVerifyPaths = b.bind("SSL_CTX_set_default_verify_paths",
                FunctionDescriptor.of(JAVA_INT, ADDRESS));
        ctxLoadVerifyLocations = b.bind("SSL_CTX_load_verify_locations",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
        sslNew = b.bind("SSL_new", FunctionDescriptor.of(ADDRESS, ADDRESS));
        sslFree = b.bind("SSL_free", FunctionDescriptor.ofVoid(ADDRESS));
        sslCtrl = b.bind("SSL_ctrl", FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT, JAVA_LONG, ADDRESS));
        sslSet1Host = b.bind("SSL_set1_host", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        sslGet0Param = b.bind("SSL_get0_param", FunctionDescriptor.of(ADDRESS, ADDRESS));
        paramSet1IpAsc = b.bind("X509_VERIFY_PARAM_set1_ip_asc", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        bioSMem = b.bind("BIO_s_mem", FunctionDescriptor.of(ADDRESS));
        bioNew = b.bind("BIO_new", FunctionDescriptor.of(ADDRESS, ADDRESS));
        bioFree = b.bind("BIO_free", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        sslSetBio = b.bind("SSL_set_bio", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, ADDRESS));
        bioWrite = b.bind("BIO_write", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
        bioRead = b.bind("BIO_read", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
        bioCtrlPending = b.bind("BIO_ctrl_pending", FunctionDescriptor.of(JAVA_LONG, ADDRESS));
        sslSetConnectState = b.bind("SSL_set_connect_state", FunctionDescriptor.ofVoid(ADDRESS));
        sslDoHandshake = b.bind("SSL_do_handshake", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        sslReadEx = b.bind("SSL_read_ex", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
        sslWriteEx = b.bind("SSL_write_ex", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
        sslGetError = b.bind("SSL_get_error", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        sslPending = b.bind("SSL_pending", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        sslGetVerifyResult = b.bind("SSL_get_verify_result", FunctionDescriptor.of(JAVA_LONG, ADDRESS));
        verifyErrorString = b.bind("X509_verify_cert_error_string", FunctionDescriptor.of(ADDRESS, JAVA_LONG));
        sslGet0PeerCertificate = b.bind("SSL_get0_peer_certificate", FunctionDescriptor.of(ADDRESS, ADDRESS));
        sslShutdown = b.bind("SSL_shutdown", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        evpSha256 = b.bind("EVP_sha256", FunctionDescriptor.of(ADDRESS));
        FunctionDescriptor digest = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS, ADDRESS,
                ADDRESS);
        FunctionDescriptor mac = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_LONG,
                ADDRESS, ADDRESS);
        evpDigest = b.bind("EVP_Digest", digest);
        hmac = b.bind("HMAC", mac);
        // Never blocking and never calling back: critical, so that inputs that are not secret may be on the heap.
        // A critical call holds off the garbage collector until it returns, so it is used only for heap inputs.
        evpDigestCritical = b.critical("EVP_Digest", digest);
        hmacCritical = b.critical("HMAC", mac);
        FunctionDescriptor rand = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        randBytes = b.bind("RAND_bytes", rand);
        randPrivBytes = b.bind("RAND_priv_bytes", rand);
        randBytesCritical = b.critical("RAND_bytes", rand);
        cipherCtxNew = b.bind("EVP_CIPHER_CTX_new", FunctionDescriptor.of(ADDRESS));
        cipherCtxFree = b.bind("EVP_CIPHER_CTX_free", FunctionDescriptor.ofVoid(ADDRESS));
        cipherCtxCtrl = b.bind("EVP_CIPHER_CTX_ctrl",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS));
        aes256Gcm = b.bind("EVP_aes_256_gcm", FunctionDescriptor.of(ADDRESS));
        aes256Ecb = b.bind("EVP_aes_256_ecb", FunctionDescriptor.of(ADDRESS));
        cipherCtxSetPadding = b.bind("EVP_CIPHER_CTX_set_padding", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        FunctionDescriptor init = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        FunctionDescriptor update = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        FunctionDescriptor fin = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        encryptInit = b.bind("EVP_EncryptInit_ex", init);
        encryptUpdate = b.bind("EVP_EncryptUpdate", update);
        encryptFinal = b.bind("EVP_EncryptFinal_ex", fin);
        decryptInit = b.bind("EVP_DecryptInit_ex", init);
        decryptUpdate = b.bind("EVP_DecryptUpdate", update);
        decryptFinal = b.bind("EVP_DecryptFinal_ex", fin);
        encryptUpdateCritical = b.critical("EVP_EncryptUpdate", update);
        decryptUpdateCritical = b.critical("EVP_DecryptUpdate", update);
        kdfFetch = b.bind("EVP_KDF_fetch", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        kdfFree = b.bind("EVP_KDF_free", FunctionDescriptor.ofVoid(ADDRESS));
        kdfCtxNew = b.bind("EVP_KDF_CTX_new", FunctionDescriptor.of(ADDRESS, ADDRESS));
        kdfCtxFree = b.bind("EVP_KDF_CTX_free", FunctionDescriptor.ofVoid(ADDRESS));
        kdfDerive = b.bind("EVP_KDF_derive", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
        errGetError = b.bind("ERR_get_error", FunctionDescriptor.of(JAVA_LONG));
        errErrorStringN = b.bind("ERR_error_string_n", FunctionDescriptor.ofVoid(JAVA_LONG, ADDRESS, JAVA_LONG));
        errClearError = b.bind("ERR_clear_error", FunctionDescriptor.ofVoid());
        d2iPkcs8PrivKeyInfo = b.bind("d2i_PKCS8_PRIV_KEY_INFO",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
        pkcs82Pkey = b.bind("EVP_PKCS82PKEY", FunctionDescriptor.of(ADDRESS, ADDRESS));
        pkcs8PrivKeyInfoFree = b.bind("PKCS8_PRIV_KEY_INFO_free", FunctionDescriptor.ofVoid(ADDRESS));
        pkeyFree = b.bind("EVP_PKEY_free", FunctionDescriptor.ofVoid(ADDRESS));
        pkeyGetBaseId = b.bind("EVP_PKEY_get_base_id", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        pkeyIsA = b.bind("EVP_PKEY_is_a", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        pkeyGetBits = b.bind("EVP_PKEY_get_bits", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        pkeyGetSize = b.bind("EVP_PKEY_get_size", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        pkeyGetUtf8StringParam = b.bind("EVP_PKEY_get_utf8_string_param",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
        pkeyGetRawPublicKey = b.bind("EVP_PKEY_get_raw_public_key",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
        pkeyCtxNewFromPkey = b.bind("EVP_PKEY_CTX_new_from_pkey",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        pkeyCtxNewFromName = b.bind("EVP_PKEY_CTX_new_from_name",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        pkeyCtxFree = b.bind("EVP_PKEY_CTX_free", FunctionDescriptor.ofVoid(ADDRESS));
        pkeyPairwiseCheck = b.bind("EVP_PKEY_pairwise_check", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        pkeyKeygenInit = b.bind("EVP_PKEY_keygen_init", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        pkeyCtxSetGroupName = b.bind("EVP_PKEY_CTX_set_group_name",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        pkeyGenerate = b.bind("EVP_PKEY_generate", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        i2dPubkey = b.bind("i2d_PUBKEY", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        mdCtxNew = b.bind("EVP_MD_CTX_new", FunctionDescriptor.of(ADDRESS));
        mdCtxFree = b.bind("EVP_MD_CTX_free", FunctionDescriptor.ofVoid(ADDRESS));
        digestSignInit = b.bind("EVP_DigestSignInit_ex",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        pkeyCtxSetRsaPadding = b.bind("EVP_PKEY_CTX_set_rsa_padding",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        pkeyCtxSetRsaPssSaltlen = b.bind("EVP_PKEY_CTX_set_rsa_pss_saltlen",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        FunctionDescriptor sign = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG);
        digestSign = b.bind("EVP_DigestSign", sign);
        digestSignCritical = b.critical("EVP_DigestSign", sign);
        FunctionDescriptor kemInit = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        pkeyEncapsulateInit = b.bind("EVP_PKEY_encapsulate_init", kemInit);
        pkeyEncapsulate = b.bind("EVP_PKEY_encapsulate",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        pkeyDecapsulateInit = b.bind("EVP_PKEY_decapsulate_init", kemInit);
        pkeyDecapsulate = b.bind("EVP_PKEY_decapsulate",
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
        objNid2sn = b.bind("OBJ_nid2sn", FunctionDescriptor.of(ADDRESS, JAVA_INT));
    }

    /**
     * The version, for messages: {@code 3.5.9}.
     *
     * @return major, minor and patch
     */
    public String versionText() {
        return (version >>> 28 & 0xF) + "." + (version >>> 20 & 0xFF) + "." + (version >>> 4 & 0xFF);
    }

    /** {@code libssl} and {@code libcrypto}, from the first place that has both. */
    private static SymbolLookup load() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        List<String> tried = new ArrayList<>();
        Arena global = Arena.global();
        if (os.startsWith("mac")) {
            for (String dir : List.of("/opt/homebrew/opt/openssl@3/lib", "/usr/local/opt/openssl@3/lib")) {
                Path ssl = Path.of(dir, "libssl.3.dylib");
                Path crypto = Path.of(dir, "libcrypto.3.dylib");
                tried.add(ssl.toString());
                if (Files.exists(ssl) && Files.exists(crypto)) {
                    return SymbolLookup.libraryLookup(ssl, global).or(SymbolLookup.libraryLookup(crypto, global));
                }
            }
            throw missing(tried, "install it with 'brew install openssl@3'");
        }
        if (!os.startsWith("linux")) {
            throw new SafeBuffersException("OpenSSL (the cryptography and TLS) is supported on Linux and macOS,"
                    + " not on " + System.getProperty("os.name"));
        }
        tried.add("libssl.so.3");
        try {
            return SymbolLookup.libraryLookup("libssl.so.3", global)
                    .or(SymbolLookup.libraryLookup("libcrypto.so.3", global));
        } catch (IllegalArgumentException _) {
            throw missing(tried, "install OpenSSL 3 (on Debian and Ubuntu, the libssl3 package); OpenSSL 4"
                    + " (libssl.so.4) is not supported by this version of safe-buffers");
        }
    }

    private static SafeBuffersException missing(List<String> tried, String advice) {
        return new SafeBuffersException("The cryptography and TLS need OpenSSL 3 (libssl), which was not found"
                + " (tried " + tried + "); " + advice);
    }

    /** The messages in this thread's OpenSSL error queue, which is emptied; "no details" if it is empty. */
    public String errors() {
        StringBuilder messages = new StringBuilder();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buffer = arena.allocate(256);
            long code;
            while ((code = call(() -> (long) errGetError.invokeExact())) != 0) {
                long error = code;
                call(() -> {
                    errErrorStringN.invokeExact(error, buffer, buffer.byteSize());
                    return null;
                });
                if (!messages.isEmpty()) {
                    messages.append("; ");
                }
                messages.append(buffer.getString(0));
            }
        }
        return messages.isEmpty() ? "no details" : messages.toString();
    }

    /** Empties this thread's error queue, so that what is read after a call is that call's. */
    public void clearErrors() {
        call(() -> {
            errClearError.invokeExact();
            return null;
        });
    }

    /** A native call: {@code MethodHandle.invokeExact} is declared to throw {@code Throwable}. */
    @FunctionalInterface
    @SuppressWarnings("java:S112")
    public interface Call<T> {
        T run() throws Throwable;
    }

    public static <T> T call(Call<T> call) {
        try {
            return call.run();
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException("A native OpenSSL call failed", e);
        }
    }

    private record Binder(Linker linker, SymbolLookup lookup) {

        MethodHandle bind(String name, FunctionDescriptor descriptor) {
            MemorySegment symbol = lookup.find(name).orElseThrow(
                    () -> new SafeBuffersException("OpenSSL has no " + name + ": not OpenSSL 3?"));
            return linker.downcallHandle(symbol, descriptor);
        }

        /** A call that may be given heap segments ({@link Linker.Option#critical(boolean)}). */
        MethodHandle critical(String name, FunctionDescriptor descriptor) {
            MemorySegment symbol = lookup.find(name).orElseThrow(
                    () -> new SafeBuffersException("OpenSSL has no " + name + ": not OpenSSL 3?"));
            return linker.downcallHandle(symbol, descriptor, Linker.Option.critical(true));
        }
    }
}
