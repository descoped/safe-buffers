# Security model

What safe-buffers protects, where its protection ends, and what it needs from the platform. To report a
vulnerability, see [SECURITY.md](../SECURITY.md).

## The promise

A secret in a `Secret` is never on the Java heap. It is in guarded native memory and leaves it only when the caller
asks for a heap copy (`withBytes`, `withChars`), which is wiped when the callback returns. The cryptography and TLS
work on it in place: OpenSSL reads keys and messages where they are, and encrypts and decrypts straight out of and
into the caller's guarded buffers. Values never appear in an exception message, a `toString`, a cause chain or a log.

## What it protects against

Threat | Protection
---|---
A heap dump (`jmap`, `-XX:+HeapDumpOnOutOfMemoryError`, a diagnostic agent) | The value is never on the heap, so it is not in the dump. Proven by the canary tests (below).
The garbage collector leaving copies of moved objects behind | Off-heap memory is never moved or copied by the collector.
Swap | Pages are locked with `mlock`; by default, memory that cannot be locked is an error (`safe.memory.lock=required`).
Core dumps (Linux) | `MADV_DONTDUMP`.
A forked child process (Linux) | `MADV_WIPEONFORK`, or `MADV_DONTFORK` for `memfd_secret` memory.
The kernel reading the pages by accident, or through its direct map (Linux 5.14+) | `memfd_secret` where the kernel offers it: the pages are removed from the kernel's direct map.
A read or write past the end of a slab | Guard pages before and after each slab fault. Values in the same slab are not separated from each other by guard pages.
Code touching a value outside its use | Slab pages are `PROT_NONE` except while a value on them is read, written or wiped.
A value left behind after use | Wiped when its `Secret` is closed, when the memory is closed, or, if it was never closed, when the garbage collector finds it unreachable (logged).
The JDK's TLS copying plaintext through heap arrays | TLS through the system's OpenSSL 3 instead of `SSLEngine`; heap buffers are refused.
The JDK's `MessageDigest` and `Mac` copying keys and messages to the heap | SHA-256 and HMAC-SHA256 through OpenSSL's `libcrypto`.
The JDK's `Cipher`, `PBEKeySpec` and `SecureRandom` holding keys, passwords and plaintext in heap arrays | AES-256-GCM, XAES-256-GCM, PBKDF2, Argon2id and random keys through OpenSSL, from and into native memory; a heap segment for a key, a password, a derived key or a decrypted plaintext is refused, except by `XAes256Gcm.decryptNotSecret`, for data the caller says is not secret.
A GCM nonce used twice, which gives away the authentication key | Encryption takes only a nonce the library made, and only once; there is no way to supply one.
The JDK's `KeyFactory`, `KeyStore` and `Signature`, and JOSE libraries, keeping private keys in heap objects for as long as they sign | `SigningKey` reads PKCS#8 or a private JWK from a `Secret` straight into OpenSSL, or generates the key there; the key signs in place, in OpenSSL's native memory, and only the public key, the message and the signature are on the heap.
The JDK's TLS holding a client's private key in a heap object for mutual TLS | `ClientKeyManager` gives the JDK a key with no encoding, which signs the handshake through `SigningKeyProvider`, in OpenSSL. The JDK's own handshake and traffic secrets are still on the heap (see below).
Plaintext from a ciphertext that was changed | Decryption leaves no plaintext unless the tag verifies: the output is zeroed, or the new secret is never made, and `AuthenticationException` says nothing about why. `decryptNotSecret` checks the tag before it writes to the heap at all, so no plaintext that has not been verified reaches the heap, as long as the ciphertext does not change during the call.
The JDK's charset decoders keeping heap buffers | `withChars` and `fromChars` encode and decode UTF-8 themselves, strictly.
`java.util.Base64` decoding a key stored as text into heap arrays | `SecretBase64` decodes native to native, strictly and in constant time with respect to the characters.
A secret in an error | Messages say what failed, never a value.

## Where it ends

- **The hand-over.** `withBytes` and `withChars` give the caller a heap copy, wiped when the callback returns.
  `withSegment` gives the value itself, with no copy. Whatever the caller does inside the callback is outside the
  library: a copy it keeps, a `String` it makes (`withChars(String::new)`), or a library it passes the value to that
  keeps one. Prefer `withSegment`, or a short `withChars` that hands the array to an API that does not keep it.
- **Data that is not secret.** `XAes256Gcm.decryptNotSecret` writes the plaintext to the caller's heap array, for a
  document whose confidentiality the encryption protects at rest but which the caller keeps on the heap anyway. Its
  tag is verified before anything is written there, and what it wrote there is zeroed if the decryption fails (a
  refused argument leaves it untouched: nothing was written). If the ciphertext changes during the call, the second
  pass may write plaintext that has not been verified before the final check zeroes it, and the garbage collector may
  copy the array meanwhile. Once the call returns, the plaintext is the caller's, on the heap; it is for data that is
  not secret, never for a key.
- **Code running in the process.** An attacker who can run code in the JVM, attach a debugger or agent, or read the
  process's memory as its user or as root can read a value while it is mapped. Guarded memory makes accidents and
  dumps safe. It is not a sandbox against code that already runs inside the process.
- **Transient copies outside the heap.** While a value is used, it passes through CPU registers and native stack
  frames, which are not wiped. While a TLS record is decrypted, its plaintext is in OpenSSL's own buffers: native
  memory, cleared by OpenSSL once handed over and when the session is freed (`SSL_OP_CLEANSE_PLAINTEXT`). OpenSSL
  also keeps its own copy of a key or a password in its cipher or KDF context, cleansed when the context is freed,
  which each call does before it returns. Argon2id works in `memoryKiB` of OpenSSL's native memory, wiped and freed
  as soon as the key is derived; while the derivation runs, that memory is not locked against swapping. In the same
  way, what a call derives for its own use, such as XAES-256-GCM's per-message key, is in ordinary native memory the
  call owns, not in guarded memory, and is wiped before the call returns or throws.
- **Private keys in OpenSSL.** A `SigningKey` is an OpenSSL `EVP_PKEY`, not a `Secret`: its private values are in
  OpenSSL's native memory, off the Java heap and cleared by OpenSSL when the key is closed, but not locked against
  swapping, and in a core dump. The library does not set up OpenSSL's secure heap: there is one per process, and
  OpenSSL would then take from it what other calls need too, such as Argon2id's working memory, which fails once it is
  full. While a key is read, its PKCS#8 or JWK form is decoded in native memory the call owns, wiped before it
  returns; the `Secret` it is read from stays in guarded memory.
- **Mutual TLS in the JDK's TLS.** With `ClientKeyManager`, only the client's private key stays off the heap: the
  JDK gets signatures, never the key's bytes. The connection itself is the JDK's. Its handshake and traffic secrets,
  and the plaintext it sends and receives, are on the Java heap, as with any JDK TLS connection. Where they must not
  be, use `TlsSession`, which keeps them in OpenSSL. The handshake data the provider signs is not secret, and is
  gathered on the heap.
- **Side channels** such as Spectre-class attacks are out of scope.
- **Without `memfd_secret`,** the pages are locked, guarded and kept out of dumps, but remain in the kernel's direct
  map. `SecretMemory.isHiddenFromKernel()` tells which, and a fallback is logged once.
- **`safe.memory.guard=off`** turns all of this off. It is meant for tests.

## Against a quantum computer

A large enough quantum computer would break today's public-key cryptography (RSA, elliptic curves, Diffie-Hellman)
with Shor's algorithm. It would weaken symmetric cryptography with Grover's algorithm, which roughly halves a key's
strength. This is where safe-buffers stands.

- **Encryption, MACs, hashes and keys from passwords hold.** In `io.descoped.safe.crypto`, AES-256-GCM and
  XAES-256-GCM take 256-bit keys only, which keep about 128 bits of strength against Grover's algorithm. There is no
  AES-128 there, which would keep about 64. HMAC-SHA256 with a 32-byte key, and SHA-256, stay strong too. PBKDF2 and
  Argon2id derive keys of the length asked for, 32 bytes for AES-256. How hard a password is to guess still depends
  on the password. Data encrypted with the library today is not exposed by a future quantum computer, as long as its
  key was never sent under classical public-key cryptography.
- **TLS prefers 256-bit keys.** A `TlsSession` offers AES-256-GCM and ChaCha20-Poly1305 first, both with 256-bit
  keys, and AES-128-GCM last. A server that follows the client's order takes AES-256-GCM; one that goes by its own
  order may still choose AES-128-GCM. TLS 1.3 requires every server to support AES-128-GCM, so leaving it out would
  cut off servers that offer nothing else. NIST defines its lowest post-quantum security category by AES-128, so the
  session cipher is not where recorded traffic is weakest: the key exchange is. Tests pin both: the client's
  preference, and a server that takes only AES-128-GCM.
- **TLS key exchange is hybrid post-quantum where OpenSSL offers it.** Traffic recorded today can be decrypted later
  if its key exchange falls ("harvest now, decrypt later"). `TlsSession` uses OpenSSL's default groups, unless the
  system's OpenSSL configuration (`openssl.cnf`, a distribution's crypto policy) changes them. OpenSSL 3.5 and later
  offer X25519MLKEM768 first: ML-KEM-768 (FIPS 203) combined with X25519, which holds as long as either holds. A
  server that supports it gets it; with any other server the key exchange is classical (EC)DHE. So it is with
  OpenSSL 3.0 to 3.4 (Ubuntu 24.04 has 3.0), and in TLS 1.2, which takes ECDHE only. A test pins this: with
  OpenSSL 3.5, a server that takes only X25519MLKEM768 completes the handshake.
- **The JDK's TLS chooses its own.** With `ClientKeyManager` the key exchange is the JDK's, whatever the OpenSSL
  version. JDK 27, and JDK 25 in its current updates (checked on 25.0.5), offer X25519MLKEM768 first by default.
- **Signatures are classical.** PS256, RS256, ES256 and EdDSA would all fall to a quantum computer. A signature
  matters while it is checked, so a forgery needs the quantum computer at that time; recording a handshake or a
  token today gains an attacker nothing later, unlike recording encrypted traffic. The exception is a signature that
  must hold for years, such as a signed document or a long-lived token: that needs a post-quantum signature. ML-DSA
  (FIPS 204) is in OpenSSL 3.5, and is the one to add to `SigningKey` once its JOSE names are settled.
- **Ready for new algorithms.** A key lists the algorithms it signs with, best first (`key.algorithms()`). A caller
  that takes the first one the other side accepts moves to a new algorithm without a code change, because a new
  algorithm is added at the top. The library defines no stored format, so callers version their own. Post-quantum
  keys are larger, a few kilobytes, and are kept the same way, in guarded memory or in OpenSSL's memory.
- **What this is measured against.** This follows NIST's post-quantum standards. The NSA's CNSA 2.0 asks for more:
  SHA-384 or longer, ML-KEM-1024 and ML-DSA-87. The library offers none of those.

## What the platform must provide

- **Native access** for `io.descoped.safe` (`--enable-native-access=io.descoped.safe`, or `ALL-UNNAMED` on the class
  path). Without it, guarded memory refuses to start rather than run unguarded.
- **Linux or macOS, on x86_64 or aarch64.** Elsewhere guarded memory refuses.
- **OpenSSL 3** for the cryptography and TLS, **OpenSSL 3.2 or later** for Argon2id, and **OpenSSL 3.5 or later**
  for TLS's hybrid post-quantum key exchange.
- **A locked-memory limit** large enough for the secrets in use.
- **A seccomp profile**, if any, that allows the calls guarded memory makes ([Using safe-buffers](usage.md#configuration)).

## What the canary tests prove

Every public path that handles secret bytes has a canary test: guarded memory written and read, a channel read into
guarded memory, an open secret, the hand-over copies, Base64 decoding, SHA-256 and HMAC-SHA256 with the canary as key and message,
AES-256-GCM and XAES-256-GCM with the canary as the key and as the plaintext (encrypted and decrypted again; for
XAES-256-GCM also the values derived from the key, L, K1 and the per-message key, none of which may be in the dump),
PBKDF2 and Argon2id with the canary as the password, signing keys (the canary as an Ed25519 or P-256 private key read
as PKCS#8 DER, PEM or a JWK, and an RSA key read from a file, whose `d`, `p` and `q` may not be in the dump) that
sign, the RSA client key of mutual TLS in the JDK's TLS after handshakes in TLS 1.3 and 1.2 (its `d`, `p` and `q`),
and TLS in both directions. A child JVM gets a random
48-character canary only through that path, uses it, checksums it in place to show it really read it, closes
everything and dumps its whole heap, unreachable objects included. The test
fails if the dump holds a copy of the canary in ASCII or UTF-8, UTF-16 (either byte order), hex (lower or upper case),
Base64 or Base64url (at each of its three alignments). Each encoded form is searched for three 24-byte windows of it,
at its start, middle and end, so a copy of most of the canary is found as well as a whole one. The harness proves
itself too: a canary kept on the heap is found in each encoding.

What the tests prove: no copy on the Java heap, the part of memory a heap dump, the garbage collector or a heap
inspector reaches. What they do not prove: anything about native memory outside guarded memory (OpenSSL's buffers and
contexts and keys, Argon2id's working memory, the stack), which a heap dump does not contain. They run with the build's JDK and
its default garbage collector, on macOS and on Linux; another JDK or collector is covered by the design (the value
never enters the heap), not by a test.
