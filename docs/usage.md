# Using safe-buffers

## Native access and platforms

Guarded memory, the cryptography and TLS call the C library and OpenSSL through the Foreign Function & Memory API:
no JNI, no bundled native library. The JVM must grant native access to the library's module:

```sh
java --enable-native-access=io.descoped.safe --module-path ... --module your.app/your.app.Main   # module path
java --enable-native-access=ALL-UNNAMED --class-path ... your.app.Main                           # class path
```

Only `io.descoped.safe` makes restricted calls, so no other module needs the flag. Without it,
`SecretMemory.create` refuses with `SafeBuffersException` rather than run unguarded.

- **Java 25** or later.
- **Linux or macOS, on x86_64 or aarch64.** Elsewhere, including Windows, guarded memory refuses.
- **OpenSSL 3**, for the cryptography and TLS only: `libssl.so.3` and `libcrypto.so.3` on Linux (Debian and Ubuntu:
  the `libssl3` package, which minimal and distroless images may lack); `brew install openssl@3` on macOS, where only
  Homebrew's locations (`/opt/homebrew/opt/openssl@3/lib`, `/usr/local/opt/openssl@3/lib`) are searched. It is
  loaded on first use; guarded memory alone does not need it. Argon2id needs OpenSSL 3.2 or later (Ubuntu 24.04 has
  3.0; Debian 13 and current Homebrew have 3.5), and ML-DSA signatures and TLS's hybrid post-quantum key exchange
  need 3.5 or later: an application that needs them says so at startup, with `Capability.require` (below).

An application module `requires io.descoped.safe`. The library has no runtime dependency.

### What the platform's OpenSSL can do: `Capability`

The library works with OpenSSL 3.0 and every later 3.x release (OpenSSL 4 is not loaded), and the application decides
what more it needs. Each `io.descoped.safe.crypto.Capability` is proved by a self-test, never assumed from OpenSSL's
version: its operations run once through the library's own code on known answers from their standards (FIPS 180,
RFC 4231, the GCM specification, C2SP's XAES-256-GCM, RFC 6070's PBKDF2 inputs with HMAC-SHA256's answer, RFC 8032,
RFC 9500, RFC 9964, and the Argon2 reference implementation's). ECDSA signatures, whose answer is not known in
advance, are verified with the JDK, and a TLS context is set up with the library's settings. An OpenSSL that is new
enough but lacks an algorithm, for example because its configuration loads no provider with it, does not have that
capability.

Capability | What it covers | OpenSSL
---|---|---
`RANDOM` | `RandomBytes`, and the nonces and keys the library makes | 3.0
`SHA_256` | `Sha256`: SHA-256 and HMAC-SHA256 | 3.0
`AES_256_GCM` | `Aes256Gcm` and `XAes256Gcm` | 3.0
`PBKDF2` | `Pbkdf2` | 3.0
`ARGON2ID` | `Argon2id` | 3.2
`RSA`, `EC_P256`, `EC_P384`, `ED25519` | `SigningKey`s of each kind | 3.0
`ML_DSA` | `SigningKey`s of ML-DSA (FIPS 204), post-quantum, in its three parameter sets | 3.5
`TLS` | `TlsContext` and `TlsSession` | 3.0
`HYBRID_TLS` | TLS 1.3's hybrid post-quantum key exchange X25519MLKEM768, which every `TlsContext` then offers, except one created with `REQUIRE_ML_KEM_1024` | 3.5
`HYBRID_TLS_ML_KEM_1024` | TLS 1.3's hybrid post-quantum key exchange SecP384r1MLKEM1024 (ECDH on P-384 with ML-KEM-1024), which every `TlsContext` then offers, and one created with `REQUIRE_ML_KEM_1024` takes alone | 3.5

An application that needs a capability asks for it once at startup, so that a platform without it fails there, with one
message that says what is missing and why, and not at its first request:

```java
Capability.require(Capability.AES_256_GCM, Capability.HYBRID_TLS);   // throws SafeBuffersException otherwise
```

The self-tests run once per process, at the first call that needs OpenSSL (or the first `require`, `available` or
`isAvailable`), and take some tens of milliseconds. Their result is logged once, at INFO: the OpenSSL version, what
is available, and why anything else is not. A capability whose self-test fails although the OpenSSL version should
have it is logged as a WARNING. Every operation also checks what it needs before it starts and refuses with the same
reason, so nothing fails halfway because the platform lacks it. `Capability.available()` lists what the platform has.
The result holds for the process: OpenSSL reads its configuration (`OPENSSL_CONF`) when it is loaded, and a provider
that other code in the process loads or unloads later does not change what the self-tests found.

## Guarded memory: `SecretMemory` and `Secret`

`SecretMemory` holds secret values off the Java heap, in memory the garbage collector never sees, moves or copies,
and that is not in heap dumps. A `Secret` is one value in it.

```java
try (SecretMemory memory = SecretMemory.create(Map.of());
     Secret password = memory.fromChars(chars)) {          // copies into guarded memory, wipes chars
    password.withChars(value -> {                          // a heap copy, wiped when the call returns
        login.authenticate(user, value);                   // an API that takes a char[] and keeps no copy
        return null;
    });
}                                                          // wiped, unlocked, unmapped
```

Values get into guarded memory in one of four ways:

- `allocate(length, writer)`: the writer fills the new secret's segment in place, for example by decoding or
  decrypting into it;
- `read(channel, maxLength)`: a file or another channel, read straight into guarded memory (see below);
- `fromBytes(bytes)` and `fromChars(chars)`: a copy of an array the caller already has; the array is wiped.

The value is reached only inside a callback:

- `withSegment` hands over the value itself as a read-only `MemorySegment`, with no copy at all, valid only during the
  call and only in the calling thread;
- `withBytes` and `withChars` hand over a copy on the heap, wiped when the call returns. `withChars` decodes strict
  UTF-8 itself, without the JDK's charset decoders, which keep heap buffers of their own; invalid UTF-8 is a
  `SafeBuffersException`, never replaced with `?`.

`contentEquals` compares two secrets in constant time for their length, without a copy. Closing a secret wipes it;
closing the memory wipes and unmaps everything in it. A secret that becomes unreachable without being closed is wiped
when the garbage collector finds it, and that is logged.

### What guarded memory does

- **Pages of their own.** Secrets share slabs of whole pages with a guard page before and after each slab. The guard
  pages are never accessible, so reading or writing past either end faults instead of reaching other memory. Secrets
  in the same slab are not separated from each other by guard pages.
- **Accessible only while used.** A slab's pages are `PROT_NONE` unless a secret on them is being read, written or
  wiped.
- **Never swapped.** The pages are locked with `mlock`.
- **Not in core dumps, not in a forked child** (Linux): `MADV_DONTDUMP`, and `MADV_WIPEONFORK` (or `MADV_DONTFORK`
  for `memfd_secret` memory).
- **Hidden from the kernel** (Linux 5.14 and later): where the kernel offers `memfd_secret` (on by default since 6.5,
  unless a seccomp filter blocks it), the pages come from it and are removed from the kernel's direct map. Otherwise
  anonymous pages are used, and that is logged once. `SecretMemory.isHiddenFromKernel()` says which. While any
  `memfd_secret` memory exists, Linux refuses to hibernate (all three from the Linux manual page
  [memfd_secret(2)](https://man7.org/linux/man-pages/man2/memfd_secret.2.html)).

The first slab is mapped when the memory is created, so a missing permission or locked-memory limit is reported at
once.

### Reading files and channels

The kernel cannot pin `memfd_secret` pages, so a read that pins its destination fails on them with `EFAULT` ("Bad
address"): a file served through FUSE or virtiofs (some platforms' secret volumes) and direct I/O. Read files and
other channels with `SecretMemory.read(channel, maxLength)`, which reads such memory through a small buffer of
guarded, locked, ordinary pages, wiped and unmapped before it returns. Elsewhere it reads straight into the secret.

### Configuration

`SecretMemory.create(configuration)` reads two keys and ignores the rest, so an application can pass its own
configuration map:

Key | Values | Default
---|---|---
`safe.memory.lock` | `required`: memory that cannot be locked is an error; `preferred`: used unlocked, logged once | `required`
`safe.memory.guard` | `on`: guarded memory; `off`: plain off-heap memory without guard pages, locking, access control or native access, **for tests only** | `on`

If the locked-memory limit is too low, `create` and `allocate` fail with "Cannot lock". Raise the limit
(`ulimit -l`, `docker run --ulimit memlock=...`, or the platform's equivalent) or, accepting swap as a leak path, set
`safe.memory.lock=preferred`.

A seccomp profile, if the platform filters system calls, must allow what guarded memory calls besides what the JVM
needs: `mmap`, `mprotect`, `mlock`, `munlock`, `munmap`, `madvise`, and on Linux `ftruncate`, `close`, and `syscall`
for `memfd_secret` and `getrandom`. If `memfd_secret` is blocked, guarded memory falls back to anonymous pages.

## Cryptography: `io.descoped.safe.crypto`

Everything here goes through OpenSSL's `libcrypto` and reads keys, passwords and plaintext where they are. The JDK's
`MessageDigest`, `Mac`, `Cipher`, `PBEKeySpec` and `SecureRandom` copy keys and messages through heap arrays, which
is why they are not used for secrets. Each operation takes `MemorySegment`s, so it can work inside a secret's
callback. A secret input (a key, a password) must be native memory, and a heap segment is refused. So must a secret
output (a derived key, a decrypted plaintext) of the ciphers and the key derivations; `Sha256`'s output is the
exception (below).
Any native memory will do, not only a secret's: data that is not secret can be decrypted into an `Arena`'s segment,
which needs no locked memory, and copied to the heap once the tag has verified. For the ciphers and the key
derivations, an output that overlaps what the call reads (the key, the input, the associated data, the password or
the salt) is refused, also in place (an output at the input's own address), so that wiping it after a failure never
wipes an input. Methods that return a new `Secret` do the nesting for you. Only modern algorithms and parameters are
offered.

### Hashes and HMAC: `Sha256`

`Sha256` computes SHA-256 and HMAC-SHA256, writing the result into the caller's segment. An HMAC key must be native
memory, as every key; the message and the output may be native or on the heap, since a digest or a tag of data that
is not secret is not secret either, and they are not checked for overlap. Keep a result that is a secret, such as a
key derived with HMAC, in native memory, as below. A heap segment holds off the garbage collector while the call
runs, so heap inputs should be small.

```java
try (Secret tag = memory.allocate(Sha256.LENGTH, out -> key.withSegment(k -> {
    Sha256.hmac(k, message, out);
    return null;
}))) {
    // tag holds HMAC-SHA256(key, message), in guarded memory
}
```

### Random keys and salts: `RandomBytes`

```java
Secret key = RandomBytes.secret(memory, Aes256Gcm.KEY_LENGTH);   // RAND_priv_bytes, straight into guarded memory
byte[] salt = new byte[16];
RandomBytes.fill(MemorySegment.ofArray(salt));                   // RAND_bytes, for values that are not secret
```

`fillPrivate(segment)` fills a native segment from the private generator, for a writer inside `allocate`. A failure
of the generator throws; it never returns weak or partial output.

### Authenticated encryption: `Aes256Gcm`

AES-256-GCM with a 32-byte key and a 16-byte tag, which follows the ciphertext. The nonce never comes from the caller:
`Aes256Gcm.nonce()` makes a random one, which the caller can read (to store it with the ciphertext, or to put it in
the associated data) and which `encrypt` accepts once. A nonce used twice with one key breaks GCM; with random nonces,
one key should encrypt no more than 2<sup>32</sup> messages
([NIST SP 800-38D, section 8.3](https://doi.org/10.6028/NIST.SP.800-38D)).

```java
Aes256Gcm.Nonce nonce = Aes256Gcm.nonce();
byte[] header = new byte[1 + Aes256Gcm.NONCE_LENGTH];                       // your format, for example
nonce.copyTo(MemorySegment.ofArray(header).asSlice(1));
List<MemorySegment> aad = List.of(MemorySegment.ofArray(header), context); // authenticated in order, as one
byte[] ciphertext = new byte[(int) plaintext.length() + Aes256Gcm.TAG_LENGTH];
key.withSegment(k -> plaintext.withSegment(p -> {
    Aes256Gcm.encrypt(k, nonce, aad, p, MemorySegment.ofArray(ciphertext));  // ciphertext, then the tag
    return null;
}));

try (Secret decrypted = Aes256Gcm.decrypt(memory, key, MemorySegment.ofArray(nonce.bytes()), aad,
        MemorySegment.ofArray(ciphertext))) {
    // the plaintext, in guarded memory
}
```

- The nonce is spent, atomically, when `encrypt` starts, also if it then fails; a second use throws
  `IllegalStateException`. There is no way to make a nonce from bytes of your own.
- The plaintext to encrypt may be any segment, a secret's or the caller's; the ciphertext may go to the heap, since it
  is not secret. Decryption writes the plaintext only to native memory: a new `Secret`, or a native segment of the
  caller's.
- Decryption leaves no plaintext unless the tag verifies. A caller's segment is zeroed and a new secret is never made.
  The failure is an `AuthenticationException` (a `SafeBuffersException`), which never says which part did not
  match. Malformed input, such as a nonce that is not 12 bytes or a ciphertext shorter than the tag, is an
  `IllegalArgumentException` instead.
- Empty plaintext and empty associated data work; inputs of any length are processed in steps.

### Random nonces without a limit: `XAes256Gcm`

XAES-256-GCM ([C2SP](https://c2sp.org/XAES-256-GCM)) is AES-256-GCM with a 24-byte random nonce. From the key and the
first half of the nonce it derives a key for that message alone, then encrypts with AES-256-GCM under it and the
second half of the nonce. One key can then encrypt any practical number of messages with random nonces, without
AES-256-GCM's limit of 2<sup>32</sup>. The API is `Aes256Gcm`'s: `XAes256Gcm.nonce()`, `encrypt`, and `decrypt` into
native memory or a new `Secret`, with the same rules for nonces, failures and overlapping output. The ciphertext is
the ciphertext and then the 16-byte tag. The derived key, and the values it comes from, exist only in native memory
the call owns and are wiped before it returns or throws.

```java
XAes256Gcm.Nonce nonce = XAes256Gcm.nonce();                                 // 24 bytes, store them with it
key.withSegment(k -> plaintext.withSegment(p -> {
    XAes256Gcm.encrypt(k, nonce, aad, p, MemorySegment.ofArray(ciphertext));
    return null;
}));
try (Secret decrypted = XAes256Gcm.decrypt(memory, key, MemorySegment.ofArray(nonce.bytes()), aad,
        MemorySegment.ofArray(ciphertext))) {
    // the plaintext, in guarded memory
}
```

Data that is not secret, such as a large document the encryption protects at rest but the caller keeps in a
`byte[]`, can be decrypted straight into the heap with `XAes256Gcm.decryptNotSecret(key, nonce, aad, ciphertext,
out)`. It takes two passes: the first checks the tag through a small native buffer, and only then does the second
decrypt into `out`, checking the tag again. Unless the ciphertext changes during the call, no plaintext that has not
been verified ever reaches the heap. Whatever fails once the arguments are accepted, what it wrote to `out` is
zeroed; a refused argument leaves it untouched, since nothing was written. The memory it needs is the ciphertext and
`out`, with no copy; the cost is a second pass of AES-256-GCM. The key stays in native memory, as for every call.

### Keys from passwords: `Pbkdf2` and `Argon2id`

Both take the password in a `Secret` (or a native segment) and a salt that is not secret, and derive the key straight
into guarded memory. Use a new random salt for each password, and store it with what the key protects.

```java
try (Secret key = Argon2id.derive(memory, password, MemorySegment.ofArray(salt),
        Argon2id.Parameters.RECOMMENDED, Aes256Gcm.KEY_LENGTH)) {
    // ...
}
try (Secret key = Pbkdf2.derive(memory, password, MemorySegment.ofArray(salt), Pbkdf2.MIN_ITERATIONS,
        Aes256Gcm.KEY_LENGTH)) {
    // ...
}
```

- **Argon2id** (RFC 9106) is memory-hard and the better choice where it is free. `Parameters(memoryKiB, passes,
  lanes)`; at least 19,456 KiB and 2 passes (the minimum in OWASP's
  [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)),
  a 16-byte salt and a 16-byte key.
  `Parameters.RECOMMENDED` is RFC 9106's second recommendation: 64 MiB, 3 passes, 4 lanes. It needs
  **`Capability.ARGON2ID`** (OpenSSL 3.2 or later); where that is not available it throws a `SafeBuffersException` that
  says why, and everything else works. OpenSSL
  works in `memoryKiB` of native memory of its own, wiped and freed once the key is derived; that memory is not
  locked against swapping while the derivation runs.
- **PBKDF2-HMAC-SHA256**: at least 600,000 iterations (the recommendation in OWASP's
  [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)),
  a 16-byte salt and a 16-byte key.

### Signatures: `SigningKey`

A private key that signs where it is: read once from a `Secret`, or generated, into OpenSSL's memory, and never on
the Java heap. The message may be native or on the heap, and the signature comes back as a `byte[]`: neither is
secret.

```java
try (Secret pem = memory.read(channel, 16_384);
     SigningKey key = SigningKey.fromPkcs8(pem)) {
    byte[] signature = key.sign(SignatureAlgorithm.PS256, MemorySegment.ofArray(signingInput));
    PublicKey publicKey = key.publicKey();
}
try (SigningKey dpop = SigningKey.generate(SigningKey.Type.EC_P256)) {
    // dpop.publicKey() for the proof's jwk header, dpop.sign(SignatureAlgorithm.ES256, ...) for each proof
}
```

- **Keys**: RSA of 2048 to 16384 bits, EC on P-256 or P-384, and Ed25519, and, where `Capability.ML_DSA` is
  available (OpenSSL 3.5 or later), ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), which are post-quantum. A key of
  another kind or size is refused, and so is one whose private and public halves do not belong together. Checking an
  RSA key tests its primes: a tenth of a second at 4096 bits, but over ten seconds at 16384. Read a key once and keep
  it.
- **Reading**: `fromPkcs8` takes unencrypted PKCS#8, DER or PEM (`-----BEGIN PRIVATE KEY-----`; text around the block
  and blocks of other kinds, such as certificates, are skipped, and the Base64 lines may end in LF or CRLF; a PEM with
  more than one private key, a private key of another form such as OpenSSH's, or a block without its END line, is
  refused). An ML-DSA key in PKCS#8 may be in any of RFC 9881's three forms: the 32-byte seed, the expanded key, or
  both, which must agree. `fromJwk` takes a private JWK: RSA with all its CRT values, EC on P-256 or P-384 (`x`, `y`
  and `d` the full 32 or 48 bytes, as RFC 7518 requires), OKP on Ed25519, or AKP (RFC 9964) for ML-DSA, whose `alg`
  (required) names the parameter set, `priv` is the seed and `pub` must be the seed's public key; one that has members
  of two kinds, such as a `crv` on RSA, is refused. A JWK's `alg` restricts the key to that algorithm; a `use` other
  than `sig`, `key_ops` without `sign`, or an `alg` the key does not sign with is refused. RSA-PSS keys
  (`id-RSASSA-PSS`) are not read: an ordinary RSA key signs PS256. PKCS#12, encrypted PKCS#8 and the legacy
  `RSA PRIVATE KEY` and `EC PRIVATE KEY` PEM forms are not read: convert a key once, for example
  `openssl pkcs12 -in bundle.p12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt -out key.pem`, and keep the result as
  a secret.
- **Generating**: `generate(Type.EC_P256)`, `generate(Type.EC_P384)`, `generate(Type.ED25519)` or an ML-DSA type,
  such as `generate(Type.ML_DSA_65)`; RSA keys are read, not generated.
- **Signing**: `PS256` (RSASSA-PSS, SHA-256, a 32-byte salt), `RS256` (RSASSA-PKCS1-v1_5, SHA-256), `ES256` (ECDSA
  on P-256 with SHA-256, JOSE's 64-byte `r || s`, not DER), `ES384` (ECDSA on P-384 with SHA-384, JOSE's 96-byte
  `r || s`), `EDDSA` (Ed25519, JOSE's `EdDSA`), and `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87` (JOSE's
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, RFC 9964): pure ML-DSA over the message itself, with the empty context,
  hedged (FIPS 204's default), in signatures of 2420, 3309 and 4627 bytes; the JDK verifies them with
  `Signature.getInstance("ML-DSA")`. An ML-DSA key signs with its own parameter set only. Which set to use is the
  application's choice, by the NIST security category it needs: 2, 3 or 5. `key.algorithms()` lists those a key
  signs with, best first: pick the first one the other side also takes; `joseName()` gives an algorithm's JOSE name.
  An RSA key lists `PS256` before `RS256`; RS256 is the older padding, for peers that take nothing else. It is also
  TLS 1.2's `rsa_pkcs1_sha256`.
- **The public key** is the JDK's `PublicKey`, to verify with, to compare with a certificate's, or to write a public
  JWK from.

A message on the heap is signed through a critical native call, which holds off the garbage collector while it runs:
fine for a JWS signing input, less so for megabytes. Any number of threads may sign with one key at once. Close a key
when it is no longer needed: OpenSSL clears and frees it. The key is in OpenSSL's ordinary memory, not in guarded
memory: off the Java heap, but not locked against swapping nor kept out of a core dump
([Security model](security.md)).

## TLS: `io.descoped.safe.tls`

A TLS client on memory buffers, through OpenSSL's `libssl` rather than the JDK's `SSLEngine`, which copies plaintext
through heap arrays. The caller moves ciphertext between the network and the session (`feed`, `drain`) and plaintext
in and out of it (`write`, `read`); plaintext goes straight between the caller's buffer and OpenSSL. Every buffer
must be direct, and a heap buffer is refused; a buffer the session writes into (`read`, `drain`) must also be
writable. Pass plaintext buffers over guarded memory, so it never reaches the heap: write from a secret's read-only
segment, and read into a new secret's writable one.

```java
try (TlsContext context = TlsContext.create(null);          // the system's trusted roots
     TlsSession session = context.open("example.com")) {
    while (session.handshake() == TlsSession.Handshake.WANT_READ) {
        // drain() what the session has to send and write it to the socket; feed() what the socket received
    }
    request.withSegment(segment -> {                         // plaintext from guarded memory
        wire.write(segment.asByteBuffer());                  // your loop: session.write, drain() and send
        return null;
    });
    try (Secret response = memory.allocate(length,           // plaintext into guarded memory
            segment -> wire.readFully(segment.asByteBuffer()))) {  // your loop: feed() what arrives, session.read
        // ...
    }
}
```

The callbacks are a `Function` and a `Consumer`, so the loops around the session turn its `SSLException` into an
`UncheckedIOException`. One `read` gives what has arrived so far, which may be less than the buffer holds.

- TLS 1.3 and 1.2, or TLS 1.3 only with `TlsContext.create(caFile, TlsContext.Version.TLS_1_3)`, which refuses a
  server that speaks only TLS 1.2. AES-GCM or ChaCha20-Poly1305 only, 256-bit keys first and AES-128-GCM last; no
  renegotiation, no compression.
- The key exchange is ECDHE: X25519 first, then P-256, X448, P-384 and P-521 where a hybrid is available, and
  P-521 before P-384 where none is (OpenSSL 3.0's default order). TLS 1.3 also offers, before them,
  the hybrid post-quantum X25519MLKEM768 where `Capability.HYBRID_TLS` is available, then SecP384r1MLKEM1024 where
  `Capability.HYBRID_TLS_ML_KEM_1024` is (both OpenSSL 3.5 or later; [Post-quantum security](post-quantum.md)); the
  curves after them follow OpenSSL 3.5's default order and key shares. An application that must have one requires
  it at startup. A server with neither then gets a classical group. A context that must never fall back takes the
  hybrids alone:
  `TlsContext.create(caFile, TlsContext.Version.TLS_1_3, TlsContext.KeyExchange.REQUIRE_HYBRID)`. Without
  `HYBRID_TLS`, creating it throws `SafeBuffersException`; a server that takes neither hybrid fails the handshake
  (`SSLHandshakeException`, which says so); and the session checks, once the handshake is done, that a hybrid is
  the group negotiated. `TlsContext.KeyExchange.REQUIRE_ML_KEM_1024` does the same with SecP384r1MLKEM1024 alone,
  and needs `HYBRID_TLS_ML_KEM_1024`. With `Version.TLS_1_2`, which has no hybrid, either is an
  `IllegalArgumentException`.
  Finite-field DHE is not offered: every TLS 1.3 server must support P-256
  ([RFC 9846, section 9.1](https://www.rfc-editor.org/rfc/rfc9846#section-9.1)), and in this library's tests some
  TLS 1.3 handshakes over it with the JDK's server failed (up to 8 in 1,000), while none over an elliptic curve did.
- **The same on every platform.** The library sets the versions, the ciphers and the groups, and an OpenSSL
  security level of at least 2 (112 bits: RSA keys of 2048 bits or more, no SHA-1 signatures). The system's OpenSSL
  configuration (`openssl.cnf`, a distribution's crypto policy) does not change the ciphers or the groups, and can
  only raise the security level, not lower it. That is on purpose: a connection gets the same protection, the
  hybrid key exchange included, wherever it runs, and an administrator cannot narrow its ciphers or groups. Where
  neither hybrid is available, the groups are those five curves, and one that the loaded providers lack is left out.
- **Tested against the JDK's TLS** on JDK 25 and the newest JDK, with OpenSSL 3.0 and 3.5: every cipher suite, group
  and kind of server certificate (P-256, P-384, RSA, Ed25519) that the client offers reaches a JDK server that takes
  only that one, and the JDK's CBC and finite-field DHE suites, which the client does not offer, are refused.
- The server's certificate must chain to a trusted root and match the host name (or the IP address); SNI is sent
  for host names. The trusted roots are the system's (OpenSSL's default locations), or, given a CA file, only the
  certificates in that PEM file. `javax.net.ssl.trustStore` does not apply.
- While a record is decrypted, its plaintext is in OpenSSL's own buffers: native memory, not the Java heap. OpenSSL
  clears it once it is handed over and when the session is freed (`SSL_OP_CLEANSE_PLAINTEXT`).

A `TlsContext` is thread-safe: any number of threads, platform or virtual, open sessions from it at once, and
sessions already open keep working after it is closed. A `TlsSession` is one connection, not thread-safe, and
confined to the thread that opened it: every method, `close` included, throws `WrongThreadException` in another. A
context or a session that becomes unreachable without being closed is freed when the garbage collector finds it,
and that is logged; close them, so that a connection's state does not wait for the collector.

### Mutual TLS in the JDK's TLS: `ClientKeyManager`

When a connection has to go through the JDK's own TLS (`HttpClient`, `SSLSocket`, `SSLEngine`) and the server asks
for a client certificate, the client's RSA key can still stay in OpenSSL. A `ClientKeyManager` gives the JDK a
private key it cannot read (no encoding), and the JDK signs the handshake through
`SigningKeyProvider`, which signs with the `SigningKey`. The JDK looks signatures up in the providers installed in the
process, so the application installs the provider once; the library never does it on its own.

```java
SigningKeyProvider.install();                                // once per process; any number of calls is fine
try (Secret pem = memory.read(channel, 16_384);
     SigningKey key = SigningKey.fromPkcs8(pem);
     ClientKeyManager keys = ClientKeyManager.of(key, chain)) {  // closing either closes the key
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(new KeyManager[]{keys}, trustManagers, null);
    HttpClient client = HttpClient.newBuilder().sslContext(context).build();
    // ... connections, while the key manager is open
}
```

- **What it signs.** TLS 1.3's `rsa_pss_rsae_sha256` (`PS256`), and in TLS 1.2 also `rsa_pkcs1_sha256` (`RS256`).
  The server's certificate request decides which, in its own order. Any other scheme, such as `rsa_pss_rsae_sha384`,
  is refused when the JDK sets its parameters, and the JDK goes on to the next scheme the server lists. A server that
  lists neither of the two for RSA can't be reached with such a key.
- **Which servers get the certificate.** Only a server whose certificate request names an issuer of a certificate
  in the chain, or names none. The chain starts with the key's own certificate. A key manager is for client
  connections only.
- **The provider takes only these keys.** It refuses every other key, so installing it changes nothing for any other
  signature in the process.
- **Closing.** The key manager takes the key over. Closing it, or destroying the private key the JDK was given,
  closes the key. A connection whose handshake is done keeps working, a handshake that starts afterwards gets no
  certificate, and one that had already chosen it fails. A session the JDK resumes (in TLS 1.3 from a pre-shared key,
  in TLS 1.2 from a session ID or ticket) signs nothing anew, so a connection resumed after closing still carries the
  earlier client authentication. That is how TLS works. To end it, invalidate the sessions in
  `context.getClientSessionContext()`, or stop using the `SSLContext` and make a new one for a new key.
- **What stays off the heap.** Only the private key. The handshake and traffic secrets of a JDK TLS session are the
  JDK's, on the Java heap. For a connection whose secrets stay in native memory too, use `TlsSession`.
- **The key exchange** is the JDK's. With the JDK's defaults it offers the hybrid post-quantum X25519MLKEM768: a test
  reaches a server that takes nothing else, on the JDKs CI runs (25 and 27).
- RSA keys only. TLS 1.3 signs with PSS only, so a key restricted to `RS256` (a JWK whose `alg` is `RS256`)
  works in TLS 1.2 alone.

## UTF-8 and Base64

`Utf8.isValid(segment)` tells whether memory is valid UTF-8, reading it in place: for code that must choose an
encoding for a secret (text or Base64, say) inside its callback.

`SecretBase64` decodes Base64 (RFC 4648) from native memory into native memory, for a key that is stored as text,
such as 32 bytes kept as 44 characters in a secrets store that holds only strings:

```java
try (Secret text = memory.read(channel, 64);                                // the 44 characters, say
     Secret key = SecretBase64.decode(memory, text, SecretBase64.Alphabet.STANDARD)) {
    // 32 bytes, in guarded memory
}
```

- `Alphabet.STANDARD` is `A-Z a-z 0-9 + /`; `Alphabet.URL_SAFE` is `A-Z a-z 0-9 - _`. Padding with `=` is required
  in both.
- The decoding is strict: any other character, missing or misplaced padding, a length that is not a multiple of 4,
  or unused bits that are not zero is an `IllegalArgumentException` that names no character, and nothing decoded is
  left. Whitespace is refused too, so trim a final newline by passing a slice without it, inside the secret's
  callback, to `decode(segment, alphabet, out)`; `decodedLength(segment)` gives the size of `out`.
- It runs in constant time with respect to the characters, without a table indexed by a secret byte.

## Errors

Every failure of the memory, the OpenSSL binding, the cryptography or TLS setup is a `SafeBuffersException`
(unchecked): no native access, an unsupported platform, memory that cannot be mapped or locked, OpenSSL 3 not found,
a `Capability` the platform's OpenSSL does not have, or an operation OpenSSL refused. An argument the library refuses
(a heap segment where native memory is needed, a key or a parameter of the wrong size or kind, a malformed input) is
an `IllegalArgumentException`, and a closed object, or a nonce used twice, an `IllegalStateException`. Reading a
channel can throw the channel's `IOException`. TLS failures on a connection are `javax.net.ssl.SSLException`s, a
failed handshake an `SSLHandshakeException`. No message holds a secret value.

## Testing with the canary harness

`safe-buffers-test-support` proves that a code path of yours keeps a secret off the heap. A child JVM (the subject)
reads a random canary only through the code under test, reports a checksum of what it read with `HeapDump.checksum`,
and dumps its heap with `HeapDump.dump`. The dump is then searched for the canary in every encoding a copy could take
(ASCII and UTF-8, UTF-16 in either byte order, hex, Base64 and Base64url), fragments included.

```java
@Test
void readingTheConfigurationKeepsThePasswordOffTheHeap(@TempDir Path dir) throws Exception {
    HeapCanary.create(dir, "password=", "\n")
            .run("com.example.store.test/com.example.store.test.CanaryReader", "read")
            .assertClean();
}
```

The subject is a `main` class in your test module, run from the module path, so the tests must run as a named module.
It gets the canary file, the dump file and the extra arguments, in that order. It runs with native access for
`io.descoped.safe`; a library whose own module makes restricted calls adds it with `nativeAccess(...)`.
`environment(...)` and `withoutEnvironment(prefix)` control what the subject finds in its environment.

For tests that need secrets but not guarded memory, `safe.memory.guard=off` needs no native access. To test with
guarded memory as in production, give the test JVM the flag, for example through Surefire's `argLine`:

```xml
<plugin>
    <groupId>org.apache.maven.plugins</groupId>
    <artifactId>maven-surefire-plugin</artifactId>
    <configuration>
        <argLine>--enable-native-access=io.descoped.safe</argLine>
    </configuration>
</plugin>
```

Use `--enable-native-access=ALL-UNNAMED` when the tests run on the class path.
