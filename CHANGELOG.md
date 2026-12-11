# Changelog

<!-- One section per release, newest first, headed `## <version>` exactly: the Release workflow (release.yml) takes
     the section as the GitHub release's notes, and stops if it is missing. Write it for users: what changed for them,
     and whether they need to do anything. Links are absolute, so they work on the release page too. Merge the section
     in a pull request before release:prepare, so the tag holds it. -->

All notable changes. All modules share one version, which follows semantic versioning: a breaking change is listed
under "Breaking" in its release, with what to do ([versions](https://github.com/descoped/safe-buffers-project/blob/main/docs/compatibility.md)).

## 0.3.0

The stronger post-quantum key exchange, and ECDSA on P-384. TLS 1.3 now also offers SecP384r1MLKEM1024, ECDH on
P-384 with ML-KEM-1024 (FIPS 203, security category 5), and `TlsContext` can require it alone; `SigningKey` reads,
generates and signs with EC P-384 keys (ES384). The library is now tested with OpenSSL's FIPS provider as OpenSSL's
only provider, with no FIPS 140 claim. What 0.2.0 did needs the same OpenSSL as before; the new hybrid needs OpenSSL
3.5 or later, and P-384 OpenSSL 3.0. OpenSSL 4 is not loaded. Upgrading from 0.2.0: an application that neither
switches over the enums below without a `default`, nor relies on P-384 keys being refused, nor matches exception
messages needs no code change (Breaking, below).

### Breaking

- **New enum constants.** `TlsContext.KeyExchange` has `REQUIRE_ML_KEM_1024`, `Capability` has
  `HYBRID_TLS_ML_KEM_1024` and `EC_P384`, `SigningKey.Type` has `EC_P384`, and `SignatureAlgorithm` has `ES384`. A
  switch expression or pattern switch over any of them without a `default` no longer compiles; code compiled against
  0.2.0 throws `MatchException` there when it meets a new constant, and an ordinary switch statement matches none of
  its cases. Add the new cases, or a `default`.
- **P-384 keys are read.** An EC key on P-384, in PKCS#8 or a JWK, was refused and is now an `EC_P384` key; code
  that relied on the refusal must check `key.type()`. The refusal messages for other keys name P-384 too: "An EC key
  is read on P-256 or P-384 only, not on …", "An EC JWK is read on P-256 or P-384 only", "An RSA, EC P-256, EC P-384,
  Ed25519 or ML-DSA key is read; …", a JWK's unknown `crv` lists `[P-256, P-384, Ed25519]`, and `generate(RSA)` says
  "generate an EC_P256, EC_P384, ED25519 or ML-DSA key".
- **Changed messages** (the same exception type as before): where `HYBRID_TLS_ML_KEM_1024` is available, a
  `REQUIRE_HYBRID` context's failed handshake ends "this context takes only the hybrid key exchange X25519MLKEM768 or
  SecP384r1MLKEM1024, and a server that takes neither is refused", and its check of the negotiated group says "not
  the hybrid X25519MLKEM768 or SecP384r1MLKEM1024 this context requires". Elsewhere they are as before. Where
  OpenSSL 3 is not found on Linux, the message ends "OpenSSL 4 (libssl.so.4) is not supported", without "by this
  version of safe-buffers".

### Added

- `TlsContext.KeyExchange.REQUIRE_ML_KEM_1024`: a TLS 1.3 context that takes only the hybrid SecP384r1MLKEM1024,
  ECDH on P-384 with ML-KEM-1024 (FIPS 203, security category 5), and refuses any server without it. ML-KEM-1024 is
  the parameter set the NSA's CNSA 2.0 requires for key establishment
  ([Post-quantum security](https://github.com/descoped/safe-buffers-project/blob/main/docs/post-quantum.md)).
- `Capability.HYBRID_TLS_ML_KEM_1024`, proved by its own self-test (the group is accepted, and a key encapsulates and
  decapsulates the same secret), on OpenSSL 3.5 or later.
- `SigningKey.Type.EC_P384` and `SignatureAlgorithm.ES384`: ECDSA on P-384 with SHA-384, JOSE's 96-byte `r || s`
  (RFC 7518). A key is read from PKCS#8 or a JWK (`crv` `P-384`, its values 48 bytes) or generated. It is the
  signature of the NSA's CNSA 1.0, for peers that require it; it is classical, like ES256. `Capability.EC_P384`
  proves it with its own self-test, on OpenSSL 3.0 or later.

### Changed

- `PREFER_HYBRID`, the default, and `REQUIRE_HYBRID` also offer SecP384r1MLKEM1024, after X25519MLKEM768, where
  `HYBRID_TLS_ML_KEM_1024` is available, so they reach a server that takes only that hybrid. It gets no key share in
  the first message (its share is 1665 bytes): a server that wants it asks for it, at the cost of a round trip. The
  rest of the default groups and key shares are as before, now written out rather than taken from OpenSSL's
  `DEFAULT` list.
- Tested with OpenSSL 3.5's FIPS provider as OpenSSL's only provider: every capability but Argon2id is available, and
  TLS offers no X25519, X448 or ChaCha20-Poly1305 there
  ([Compatibility](https://github.com/descoped/safe-buffers-project/blob/main/docs/compatibility.md#with-openssls-fips-provider)).
  No FIPS 140 claim.
- The hybrids are cited from RFC 10024, the published form of the IETF draft.
- CNSA 2.0 is described from the NSA's FAQ, version 2.2 (October 2026): its dates (2027, 2030, 2031), and that a
  hybrid such as SecP384r1MLKEM1024 counts as compliant only where the NSA has identified it. `REQUIRE_ML_KEM_1024`
  uses CNSA 2.0's parameter set and does not make a system CNSA 2.0 compliant.

## 0.2.0

Post-quantum signatures, a TLS mode that uses only the post-quantum key exchange, and a library that says at startup
what the platform's OpenSSL can do. ML-DSA (FIPS 204) signs with keys kept off the Java heap like every other key;
`TlsContext` can require the hybrid X25519MLKEM768 and refuse any server without it; and `Capability` proves each
algorithm with a self-test, so an application asks once at startup for what it needs and fails there, with the reason,
rather than at its first request. What 0.1.0 did needs the same OpenSSL as before (3.0, or 3.2 for Argon2id); ML-DSA
and the hybrid need OpenSSL 3.5 or later. Upgrading from 0.1.0: an application that neither switches over
`SigningKey.Type` or `SignatureAlgorithm` without a `default` nor matches exception messages needs no code change; on
an OpenSSL that lacks an algorithm, its operations now fail before they start (Breaking, below).

### Breaking

What 0.1.0 did that this release does differently, and what to do. The version promise covers exception messages
too, so a changed message is listed even where its meaning is the same.

- **New enum constants.** `SigningKey.Type` and `SignatureAlgorithm` have `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`.
  Code that switches over either without a `default` no longer compiles: add the new cases, or a `default`.
- **Changed messages** (the same exception types as before):
  - A key of a kind not read: "An RSA, EC P-256 or Ed25519 key is read; this one is OpenSSL's kind *n*" is now
    "An RSA, EC P-256, Ed25519 or ML-DSA key is read; this one is OpenSSL's kind *n*". An ML-DSA key, which 0.1.0
    refused this way, is now read where `Capability.ML_DSA` is available.
  - A JWK of another kty: "The JWK's kty is not one of [RSA, EC, OKP]" is now "The JWK's kty is not one of [RSA, EC,
    OKP, AKP]".
  - `SigningKey.generate(Type.RSA)`: "… generate an EC_P256 or ED25519 key" is now "… generate an EC_P256, ED25519
    or ML-DSA key".
  - On Linux, no OpenSSL 3 found: the message ends with "; OpenSSL 4 (libssl.so.4) is not supported by this version
    of safe-buffers".

  Code that matches these messages, which the promise covers but which is rarely worth doing, matches the new text.
- **Refusals move earlier.** Every operation checks its `Capability` first (see Changed). On a platform whose OpenSSL
  lacks an algorithm, an operation that 0.1.0 started and that failed inside OpenSSL now fails before it starts, with
  a `SafeBuffersException` that names the capability and the reason. A capability is refused only where its
  self-test fails, that is, where OpenSSL lacks the algorithm or gives a wrong answer. To fail at startup instead,
  call `Capability.require(...)` with what the application needs.

### Added

- `io.descoped.safe.crypto.Capability`: what the platform's OpenSSL can do, proved once per process by self-tests on
  known answers through the library's own code, not assumed from OpenSSL's version. An application requires what it
  needs at startup, `Capability.require(Capability.AES_256_GCM, Capability.HYBRID_TLS)`, and fails there, with the
  reason, on a platform without it, instead of at its first request. The library still works with OpenSSL 3.0 and
  later; Argon2id (`ARGON2ID`) needs 3.2 or later, and ML-DSA (`ML_DSA`) and TLS's hybrid post-quantum key exchange
  (`HYBRID_TLS`) 3.5 or later. The result is logged once, at INFO, and a capability that fails although the OpenSSL
  version should have it as a WARNING ([Using safe-buffers](https://github.com/descoped/safe-buffers-project/blob/main/docs/usage.md#what-the-platforms-openssl-can-do-capability)).
- `TlsContext.KeyExchange.REQUIRE_HYBRID`, with `TlsContext.create(caFile, Version.TLS_1_3, keyExchange)`: a
  context that takes only the hybrid post-quantum X25519MLKEM768, so that no connection's keys rest on classical
  cryptography alone. A server without it is refused at the handshake, with a message that says so; a platform
  without `HYBRID_TLS`, when the context is created. The default, `PREFER_HYBRID`, is what every context did before.
- ML-DSA (FIPS 204), post-quantum signatures, on OpenSSL 3.5 or later (`Capability.ML_DSA`): `SigningKey.Type`
  `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`, signing with `SignatureAlgorithm` `ML_DSA_44`, `ML_DSA_65` and
  `ML_DSA_87` (JOSE's `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, RFC 9964). A key is generated, read as PKCS#8 in any
  of RFC 9881's forms (seed, expanded key, or both, which must agree), or read as an AKP JWK (RFC 9964). It signs
  pure ML-DSA with the empty context, hedged; the JDK verifies with `Signature.getInstance("ML-DSA")`. Where the
  NSA's CNSA 2.0 applies, use ML-DSA-87
  ([Post-quantum security](https://github.com/descoped/safe-buffers-project/blob/main/docs/post-quantum.md)).

### Changed

- Every operation checks its capability before it starts, and refuses with the same reason as `require`: an OpenSSL
  that is new enough but lacks an algorithm (for example, one whose configuration loads no provider with it) is
  refused at once, not partway through. Nothing falls back to a weaker algorithm. Argon2id's refusal on OpenSSL 3.0
  and 3.1 is the same message as before.
- A TLS context offers the hybrid X25519MLKEM768 only where `HYBRID_TLS` is available; elsewhere its key exchange
  groups are the five elliptic curves, as on OpenSSL 3.0 to 3.4.
- On Linux, when no OpenSSL 3 is found, the message says that OpenSSL 4 (`libssl.so.4`) is not supported by this
  version.

## 0.1.0

The first release.

### Highlights

- `SecretMemory` and `Secret`: secret values in guarded native memory, with guard pages, `mlock`, no access outside a
  callback, and on Linux no core dumps, nothing in a forked child, and `memfd_secret` memory where the kernel offers
  it. Needs `--enable-native-access=io.descoped.safe`.
- `SecretBase64`: strict, constant-time Base64 decoding (standard and URL-safe alphabets) from guarded memory into
  guarded memory, for keys stored as text.
- `io.descoped.safe.crypto.Sha256`: SHA-256 and HMAC-SHA256 through OpenSSL, on keys and messages in guarded memory.
  An HMAC key on the Java heap is refused, as every key; a message, digest or tag may be on the heap.
- `io.descoped.safe.crypto.Aes256Gcm`: AES-256-GCM through OpenSSL, with nonces only the library makes, each used
  once, and no plaintext left unless the tag verifies (`AuthenticationException`).
- `io.descoped.safe.crypto.XAes256Gcm`: XAES-256-GCM (C2SP), AES-256-GCM with 24-byte random nonces, for any practical
  number of messages under one key. The per-message key is derived and wiped in native memory, never on the heap.
  `decryptNotSecret` decrypts data that is not secret straight into a heap array, checking the tag before it writes.
- `io.descoped.safe.crypto.Pbkdf2` and `Argon2id`: keys from passwords, into guarded memory, with modern minimum
  parameters. Argon2id needs OpenSSL 3.2 or later.
- `io.descoped.safe.crypto.SigningKey`: private keys that sign where they are, in OpenSSL's memory, never on the Java
  heap: read from a `Secret` as PKCS#8 (PEM or DER) or a private JWK (RSA, EC P-256, Ed25519), or generated (EC
  P-256, Ed25519). PS256, RS256 (for peers that take no PSS), ES256 (JOSE's `r || s`) and EdDSA, with the public key
  as the JDK's `PublicKey`.
- `io.descoped.safe.crypto.RandomBytes`: random keys straight into guarded memory, and public random bytes for salts.
- `io.descoped.safe.tls`: a TLS client through OpenSSL on memory buffers, so plaintext never passes through the heap.
  On OpenSSL 3.5 or later, it offers the hybrid post-quantum X25519MLKEM768, which a server that takes it gets. It
  offers 256-bit keys first (AES-256-GCM, ChaCha20-Poly1305) and AES-128-GCM last, ECDHE only, and an OpenSSL
  security level of at least 2: the same on every platform, whatever the system's OpenSSL configuration says.
  `TlsContext.Version.TLS_1_3` refuses servers that speak only TLS 1.2. Tested against the JDK's TLS on JDK 25 and
  the newest JDK, with OpenSSL 3.0 and 3.5. A session is confined to the thread that opened it, and refuses a
  read-only buffer to write into; a context or session never closed is freed by the garbage collector, and logged.
- Post-quantum: the AES keys of `io.descoped.safe.crypto` are 256 bits only, and `docs/post-quantum.md` says what is
  quantum-resistant, what is hybrid, what is still classical, and against which standard.
- `io.descoped.safe.tls.ClientKeyManager` and `SigningKeyProvider`: mutual TLS in the JDK's own TLS (`SSLSocket`,
  `SSLEngine`, `HttpClient`) with an RSA client key that stays in OpenSSL. The JDK is given a key it cannot read and
  signs the handshake through the provider (PS256, or RS256 for TLS 1.2's `rsa_pkcs1_sha256`); the application
  installs the provider. The handshake and traffic secrets are the JDK's, on the heap.
- `safe-buffers-test-support`: the canary heap-dump harness, to prove that your own code keeps a secret off the heap.
