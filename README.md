# safe-buffers

Secrets in guarded native memory, never on the Java heap, and the cryptography and TLS that work on them through the
system's OpenSSL 3.

A Java heap holds what it is given until the garbage collector moves or drops it, and a heap dump, a swap file or a
core dump shows it all. safe-buffers keeps secret values outside the heap, in memory mapped with guard pages, locked
against swapping, excluded from core dumps and forked children, and readable only inside a callback. The cryptography
(SHA-256, HMAC-SHA256, PBKDF2, AES-256-GCM) and TLS work on that memory in place, through OpenSSL, so a key, a password
or a plaintext never needs a heap copy. A canary heap-dump test proves every path.

> **Status:** under construction. The code is being extracted from
> [secrets-client](https://github.com/descoped/secrets-client-project) 3.1.0; 0.1.0 is not released yet.

## Requirements

- Java 25 or later.
- Linux or macOS, on x86_64 or aarch64.
- OpenSSL 3 (`libcrypto`, `libssl`): the system's on Linux, Homebrew's `openssl@3` on macOS.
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

```sh
just build     # compile with -Xlint:all -Werror and run the tests
just check     # what CI checks: build, Javadoc with doclint, the JPMS smoke test
just linux     # the tests on Linux in Docker, where memfd_secret is in use
just           # every recipe
```

`just` finds the JDK of `.java-version`. Changes: [CHANGELOG.md](CHANGELOG.md). Releases are made only by the owner.

## License

[Apache License 2.0](LICENSE).
