# Developing safe-buffers

How to build and test safe-buffers, how its tests are written, and what a change must keep. Using the library is in
[usage.md](usage.md); what it guarantees, and where that ends, in [security.md](security.md).

## What you need

- **JDK 25**, the baseline in `.java-version`. Every class file is Java 25, whatever JDK builds it. `just` finds the
  JDK: `JAVA_HOME` if it is that version, then macOS's `java_home`, Homebrew's `openjdk@25` and the usual Linux paths.
  Every recipe that builds refuses another JDK.
- **OpenSSL 3**: `brew install openssl@3` on macOS; `libssl3` on Debian and Ubuntu. A test of what not every
  OpenSSL has (Argon2id, ML-DSA in `MlDsaTest`, the hybrid post-quantum key exchange in `TlsSessionTest`) runs where
  its `Capability` is available, and elsewhere checks that it is refused clearly. So that such a test cannot pass by
  checking a refusal where the capability should be there, `SAFE_BUFFERS_EXPECT_CAPABILITIES` names the capabilities
  a platform must have, separated by commas: `CapabilityTest` fails unless they are exactly those available. Every CI
  job that runs the tests and every Docker recipe sets it; unset, the test asks only for OpenSSL 3.0's.
- **[just](https://github.com/casey/just)** for the recipes, and **Docker** for the Linux tests on macOS.
- **No Maven install.** `./mvnw` downloads the pinned Maven (`.mvn/wrapper/maven-wrapper.properties`) and checks it
  against `distributionSha256Sum`.

## The modules

One Maven reactor, group `io.descoped.safe`, one version for every module:

| Module | JPMS module | What it is |
|---|---|---|
| `safe-buffers-project` (root) | n/a | the parent and aggregator; dependency and plugin versions are properties here |
| `safe-buffers` | `io.descoped.safe` | the library: `io.descoped.safe`, `.crypto`, `.tls`; `.internal` (the slabs, libc, the OpenSSL binding, UTF-8) is exported to no module |
| `safe-buffers-test-support` | `io.descoped.safe.test.support` | the canary heap-dump harness (`HeapCanary`, `HeapDump`, `CanaryScan`), for test scope |
| `safe-buffers-coverage` | n/a | one JaCoCo report over every module, for SonarCloud; never published |

`src/it/consumer` is the JPMS smoke test: a small application that uses the built jar as a user does.

## Building and testing

```sh
just build                       # compile with -Xlint:all -Werror, and every test
just check                       # what CI checks: build, Javadoc with doclint, the JPMS smoke test
just test <module> [pattern]     # one module (and what it needs), optionally some tests ('SecretMemory*')
just repeat <module> <pattern> [n]  # a test n times in a row, one result per run (flakiness)
just linux [modules] [tests]     # the tests on Linux in Docker (Ubuntu 26.04, OpenSSL 3.5), with memfd_secret
just linux-openssl30 [modules] [tests]  # the same on OpenSSL 3.0 (Ubuntu 24.04), the library's floor
just linux-newest [modules] [tests]  # the same on the newest JDK
just linux-fips [modules] [tests]  # the same with OpenSSL 3.5's FIPS provider as its only provider
just soak [calls]                # native memory stays flat over many decryptions, half failing (not in the build)
just coverage [module]           # JaCoCo per module in <module>/target/site/jacoco, a summary of one
just smoke                       # the JPMS smoke test: module and class path, with and without native access; jdeps
just clean                       # remove build output
just                             # every recipe
```

Without `just`, `./mvnw verify` builds and tests everything; Surefire already passes
`--enable-native-access=io.descoped.safe`.

Test on both platforms before a pull request: macOS (Homebrew `openssl@3`) with `just build`, and Linux with
`just linux`, and with `just linux-openssl30` for a change to what depends on OpenSSL's version. Linux is where
`memfd_secret` is in use, and CI builds on Linux x86_64 and aarch64 only.

## How the tests are written

- **As a user.** Each module's tests are a named module of their own, `<module>.test`
  (`src/test/java/module-info.java`), in package `<package>.test`. They use only the exported API. A test never goes
  in the module's own package: that would be a split package. The tests pass in IntelliJ as well as in Maven.
- **JUnit 6.** A test never touches a fixed path such as `/tmp/...`; it uses `@TempDir`.
- **What can fault runs in a child JVM**, never in the test JVM: reading a guard page, or a page outside a callback.
  For example, `GuardPageTest` runs `GuardProbe`.
- **Known answers.** Every cryptographic result is compared with the JDK's, and with the test vectors where a
  specification publishes them. Where the JDK has none (Argon2id), the answers come from the reference
  implementation.
- **The canary gate.** Every public path that reads or writes secret bytes (memory, each cryptographic operation, TLS)
  has a `HeapCanary` test. A child JVM handles a random canary only through that path and dumps its heap, and the
  dump must hold no copy of the canary in any encoding (`assertClean`). A path is not done until its canary test
  passes. The harness proves itself in its own tests: guarded memory is clean, and a planted leak in each encoding is
  found.
- **Soak.** `SoakTest` is tagged `soak` and left out of the build; `just soak` runs it.

## What a change keeps

- **No secret bytes on the Java heap**, through any public API, whatever the caller does. The only exceptions are the
  hand-over copies a caller asks for and the documented `decryptNotSecret` ([security.md](security.md)). Every
  failure path wipes what it wrote. Secret bytes are never in a log, an exception message, a `toString` or test output.
- **OpenSSL 3 through the FFM API** (`java.lang.foreign`) for all secret material: never the JDK's `SSLEngine` or JCE,
  which copy through heap arrays.
- **No runtime dependency.** JSpecify is `requires static`, at compile time only.
- **JPMS.** Every module is a named module, and `io.descoped.safe.internal` is exported to no module. Only
  `io.descoped.safe` makes restricted calls.
- **The latest stable version** of every library, plugin and action. Old code and configuration are removed, not
  carried along.
- **The docs stay true.** A change in behaviour updates `README.md`, `docs/` and `CHANGELOG.md` in the same pull
  request.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests against it, and by hand. A change to Markdown,
`.claude/`, `LICENSE`, `.gitignore`, `.github/renovate.json` or `.github/workflows/claude.yml` alone starts no run.
Every runner and image names its Ubuntu release, never `ubuntu-latest` or an image's default, because the release
decides the OpenSSL, and every job that runs the tests names the capabilities its OpenSSL must have
(`SAFE_BUFFERS_EXPECT_CAPABILITIES`).

- **Build** on Linux x86_64, and aarch64 while the repository is public, on the baseline JDK with Ubuntu 24.04's
  OpenSSL 3.0, the library's floor. It builds, tests, makes the Javadoc and runs the JPMS smoke test.
- **Build (OpenSSL 3.5)**, in Ubuntu 26.04, where every capability is expected, Argon2id, ML-DSA and the hybrid
  post-quantum TLS key exchange included. For pushes, runs by hand and pull requests from this repository (not from
  forks), it adds coverage and the SonarCloud analysis, here because the most code runs here. The job fails when
  SonarCloud's quality gate fails, or when no analysis is made (after an outage at SonarCloud, re-run it), so no
  SNAPSHOT is published past a failed gate.
- **Build (JDK 27)**: the tests on the newest JDK, which users run, in Ubuntu 26.04 with OpenSSL 3.5. Its JDK is
  bumped when a JDK is released, always to a GA release, never to an early-access one, together with `newest_jdk` in
  the `justfile`.
- **Build (OpenSSL FIPS)**: the tests in Ubuntu 26.04 with OpenSSL 3.5's FIPS provider as its only provider, built
  from OpenSSL's source for the image's OpenSSL by `src/it/fips/provider.sh` and cached. The source must carry a
  valid signature by one of OpenSSL's release keys, whose fingerprints the script pins from OpenSSL's source page.
  Every capability but Argon2id is expected, and `SAFE_BUFFERS_FIPS=true` tells
  `TlsInteropTest` that the client offers no X25519, X448 or ChaCha20-Poly1305. `just linux-fips` runs the same.
- **Publish SNAPSHOTs**, after all of them pass, on `main` only: `X.Y.Z-SNAPSHOT` to `https://maven.descoped.io/`.
  Other branches and pull requests publish nothing.

CodeQL and an automated review (`claude.yml`) run on pull requests too. SonarCloud is one project for the whole
reactor, `descoped_safe-buffers`.

## Pull requests

Branch from `main`, run `just check` and `just linux`, and open a pull request against `main`. It is merged once CI is
green, SonarCloud shows no open issues, and the automated review is triaged. These recipes read a pull request's
state:

```sh
just checks <pr>                 # its checks
just wait <pr>                   # wait until no check is pending, then show them
just review <pr>                 # the automated review
just sonar <pr>                  # the SonarCloud quality gate and open issues (a token in ~/.sonar-token)
just ci-log <run>                # the failing lines of a CI run
```

Report a vulnerability privately, as [SECURITY.md](../SECURITY.md) says, never in an issue or a pull request.

## Dependency updates

Renovate opens and merges updates of Maven dependencies, plugins and GitHub Actions once CI passes. Two things are
done by hand:

- **The baseline JDK.** Change `java.version` in the root POM and `.java-version` together. Renovate never bumps it.
- **Maven.** When the wrapper moves to a new Maven, set `distributionSha256Sum` to the SHA-256 of the new
  `apache-maven-<version>-bin.zip`, after checking that zip against the `.sha512` Maven publishes next to it. A stale
  checksum fails the build; it never skips the check.

## Releases

Releases go to Maven Central and are made only by the owner. The `Release` recipes in the `justfile` are for that.
