# Changelog

<!-- One section per release, newest first, headed `## <version>` exactly: the Release workflow (release.yml) takes
     the section as the GitHub release's notes, and stops if it is missing. Write it for users: what changed for them,
     and whether they need to do anything. Links are absolute, so they work on the release page too. Merge the section
     in a pull request before release:prepare, so the tag holds it. -->

All notable changes. All modules share one version, which follows semantic versioning: a breaking change is listed
under "Breaking" in its release, with what to do ([versions](https://github.com/descoped/safe-buffers-project/blob/main/docs/compatibility.md)).

## 0.1.0

Not released yet. The first release.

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
