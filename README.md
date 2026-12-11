# safe-buffers

Secrets in guarded native memory, never on the Java heap, and the cryptography and TLS that work on them through the
system's OpenSSL 3.

A Java heap holds what it is given until the garbage collector moves or drops it, and a heap dump, a swap file or a
core dump shows it all. safe-buffers keeps secret values outside the heap, in memory mapped with guard pages, locked
against swapping, readable only inside a callback, and on Linux excluded from core dumps and forked children. The
cryptography (SHA-256, HMAC-SHA256, AES-256-GCM, XAES-256-GCM, PBKDF2, Argon2id, random keys, and signatures,
classical and post-quantum, with private keys that live in OpenSSL) and TLS work on that memory in place, through
OpenSSL, so a key, a password or a plaintext never needs a heap copy. For mutual TLS in the JDK's own TLS, the
client's private key can stay in OpenSSL too. A canary heap-dump test proves every path.

```java
try (SecretMemory memory = SecretMemory.create(Map.of());
     FileChannel file = FileChannel.open(path);
     Secret password = memory.read(file, 4096)) {           // straight into guarded memory
    password.withChars(value -> {                          // a heap copy, wiped when the call returns
        login.authenticate(user, value);                   // an API that takes a char[] and keeps no copy
        return null;
    });
}                                                          // wiped, unlocked, unmapped
```

- [Using safe-buffers](docs/usage.md): native access, what the platform's OpenSSL can do (`Capability`), guarded
  memory and its configuration, the cryptography, TLS, errors, and testing your own code with the canary harness.
- [Security model](docs/security.md): what it protects against, where that ends, what the platform must provide, and
  what the tests prove.
- [Post-quantum security](docs/post-quantum.md): why it matters now, what is quantum-resistant, what is not, and
  against which standard.
- [Versions, and using it in an application](docs/compatibility.md): what it guarantees, what a version promises
  (semantic versioning), one version per application, configuration, the locked-memory limit, and OpenSSL, with its
  FIPS provider.
- [Developing safe-buffers](docs/development.md): building and testing, how the tests are written, CI, pull requests,
  dependency updates and releases.

## Post-quantum

No quantum computer has broken today's public-key cryptography, but data recorded today could be decrypted if one
ever does. NIST deprecates RSA and elliptic-curve cryptography after 2030 and disallows them after 2035, and the EU
wants high-risk systems migrated by the end of 2030. safe-buffers is prepared for it in what keeps data
confidential, and in signatures that must hold for years:

- **Encryption is quantum-resistant.** `Aes256Gcm` and `XAes256Gcm` take 256-bit keys only, never AES-128, and
  there is no RSA or Diffie-Hellman key transport.
- **TLS is hybrid post-quantum.** On OpenSSL 3.5 or later, TLS 1.3 offers X25519 with ML-KEM-768 and P-384 with
  ML-KEM-1024 (FIPS 203), which a server that supports them can take; a context can require TLS 1.3, and a hybrid
  alone, or ML-KEM-1024 alone. It offers 256-bit ciphers first, and the same on every platform.
- **Signatures can be post-quantum.** On OpenSSL 3.5 or later, a `SigningKey` signs with ML-DSA (FIPS 204), in its
  three parameter sets, read as PKCS#8 (RFC 9881) or a JWK (RFC 9964), or generated.
- **Keys stay off the heap**, whatever the algorithm.

The other signatures (RSA, ECDSA, Ed25519) are classical. safe-buffers follows NIST's post-quantum guidance. It does
not meet the NSA's CNSA 2.0 as a whole, though ML-DSA-87 and ML-KEM-1024 are the parameter sets CNSA 2.0 requires,
and it makes no FIPS claim. [Post-quantum security](docs/post-quantum.md) has the details and the sources.

## Requirements

- Java 25 or later.
- Linux or macOS, on x86_64 or aarch64.
- OpenSSL 3, 3.0 or a later 3.x (`libcrypto`, `libssl`), for the cryptography and TLS: the system's on Linux,
  Homebrew's `openssl@3` on macOS. OpenSSL 4 is not loaded. Argon2id needs OpenSSL 3.2 or later, and ML-DSA
  signatures and TLS's hybrid post-quantum key exchange need 3.5 or later. What the platform's OpenSSL can do is
  proved by self-tests, and an application requires what it needs at startup (`Capability.require`).
- Native access for the module: `--enable-native-access=io.descoped.safe` (on the class path,
  `--enable-native-access=ALL-UNNAMED`).

## Using it

safe-buffers is on Maven Central, Maven's default repository, so nothing but the dependency is needed:

```xml
<dependency>
    <groupId>io.descoped.safe</groupId>
    <artifactId>safe-buffers</artifactId>
    <version>0.3.0</version>
</dependency>
```

The canary heap-dump harness, for your own tests that a path keeps a secret off the heap:

```xml
<dependency>
    <groupId>io.descoped.safe</groupId>
    <artifactId>safe-buffers-test-support</artifactId>
    <version>0.3.0</version>
    <scope>test</scope>
</dependency>
```

SNAPSHOTs are on `https://maven.descoped.io/`; the root POM's `<repositories>` shows how to read them.

## Working with the code

`just build` builds and tests it on JDK 25; [docs/development.md](docs/development.md) has the rest. Changes:
[CHANGELOG.md](CHANGELOG.md). Releases are made only by the owner.

## License

[Apache License 2.0](LICENSE).
