# safe-buffers

Secrets in guarded native memory, never on the Java heap, and the cryptography and TLS that work on them through the
system's OpenSSL 3.

A Java heap holds what it is given until the garbage collector moves or drops it, and a heap dump, a swap file or a
core dump shows it all. safe-buffers keeps secret values outside the heap, in memory mapped with guard pages, locked
against swapping, excluded from core dumps and forked children, and readable only inside a callback. The cryptography
(SHA-256, HMAC-SHA256, AES-256-GCM, XAES-256-GCM, PBKDF2, Argon2id, random keys, and signatures with private keys
that live in OpenSSL) and TLS work on that memory in place, through OpenSSL, so a key, a password or a plaintext never
needs a heap copy. For mutual TLS in the JDK's own TLS, the client's private key can stay in OpenSSL too. A canary
heap-dump test proves every path.

```java
try (SecretMemory memory = SecretMemory.create(Map.of());
     FileChannel file = FileChannel.open(path);
     Secret password = memory.read(file, 4096)) {           // straight into guarded memory
    password.withChars(value -> {                          // a heap copy, wiped when the call returns
        dataSource.setPassword(value);
        return null;
    });
}                                                          // wiped, unlocked, unmapped
```

- [Using safe-buffers](docs/usage.md): guarded memory, its configuration, the cryptography, TLS, errors, and testing
  your own code with the canary harness.
- [Security model](docs/security.md): what it protects against, where that ends, what holds against a quantum
  computer, and what the tests prove.
- [Versions, and using it in an application](docs/compatibility.md): what a version promises (semantic versioning),
  one version per application, configuration, and the locked-memory limit.
- [Developing safe-buffers](docs/development.md): building and testing, how the tests are written, CI, and pull
  requests.

> **Status:** 0.1.0 is not released yet.

## Requirements

- Java 25 or later.
- Linux or macOS, on x86_64 or aarch64.
- OpenSSL 3 (`libcrypto`, `libssl`) for the cryptography and TLS: the system's on Linux, Homebrew's `openssl@3` on
  macOS. Argon2id needs OpenSSL 3.2 or later, and TLS's hybrid post-quantum key exchange needs 3.5 or later.
- Native access for the module: `--enable-native-access=io.descoped.safe` (on the class path,
  `--enable-native-access=ALL-UNNAMED`).

## Using it

0.1.0 will be the first release on Maven Central, Maven's default repository, so nothing but the dependency is
needed:

```xml
<dependency>
    <groupId>io.descoped.safe</groupId>
    <artifactId>safe-buffers</artifactId>
    <version>0.1.0</version>
</dependency>
```

The canary heap-dump harness, for your own tests that a path keeps a secret off the heap:

```xml
<dependency>
    <groupId>io.descoped.safe</groupId>
    <artifactId>safe-buffers-test-support</artifactId>
    <version>0.1.0</version>
    <scope>test</scope>
</dependency>
```

SNAPSHOTs are on `https://maven.descoped.io/`; the root POM's `<repositories>` shows how to read them.

## Working with the code

`just build` builds and tests it on JDK 25; [docs/development.md](docs/development.md) has the rest. Changes:
[CHANGELOG.md](CHANGELOG.md). Releases are made only by the owner.

## License

[Apache License 2.0](LICENSE).
