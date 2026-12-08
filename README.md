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

SNAPSHOTs, for development across repositories, are on `https://maven.descoped.io/`: `X.Y.Z-SNAPSHOT` from main,
`X.Y.Z-<branch>-SNAPSHOT` from a branch. Builds older than the newest are deleted after 14 days, and a branch SNAPSHOT
30 days after its last build, so depend on `X.Y.Z-SNAPSHOT`, never on a timestamped build. To use one, put the
`<repository>` element below in your POM's `<repositories>`, or the whole profile in your `~/.m2/settings.xml`:

```xml
<profiles>
    <profile>
        <id>descoped-snapshots-public</id>
        <repositories>
            <repository>
                <id>descoped-snapshots-public</id>
                <url>https://maven.descoped.io/</url>
                <releases>
                    <enabled>false</enabled>
                </releases>
            </repository>
        </repositories>
    </profile>
</profiles>
<!-- activeProfiles, not activeByDefault: activeByDefault turns off whenever another profile is activated with -P. -->
<activeProfiles>
    <activeProfile>descoped-snapshots-public</activeProfile>
</activeProfiles>
```

Never give it the id `descoped-snapshots`: in CI that server holds the publishing token.

## Working with the code

```sh
just build     # compile with -Xlint:all -Werror and run the tests
just check     # what CI checks: build, Javadoc with doclint, the JPMS smoke test
just linux     # the tests on Linux in Docker, where memfd_secret is in use
just           # every recipe
```

`just` finds the JDK of `.java-version`. Changes: [CHANGELOG.md](CHANGELOG.md). Releases:
[docs/releasing.md](docs/releasing.md), only by the owner.

## License

[Apache License 2.0](LICENSE).
