# CLAUDE.md

Guidance for Claude Code in this repository.

## What this is

safe-buffers: secrets in guarded native memory, never on the Java heap, and the cryptography and TLS that work on them
through the system's OpenSSL 3. One Maven reactor, group `io.descoped.safe`, owned by Descoped. The library is
designed for any user, never for one caller. `README.md` is the short introduction; `docs/` is the user
documentation (`usage.md`, `security.md`, `post-quantum.md`, `compatibility.md`) and the contributors'
(`development.md`: building, testing, CI, pull requests; build and project matters go there, not in the README).
They must stay true when behaviour changes. They document this library only: never another repository or project
that uses it (it documents itself), and no named service as an example where a general description does. They say
what the code offers today, never what a later version may bring (no roadmap, no 1.0.0, no "may be added"). A fact
from outside (a standard, a deadline, a market figure) is taken only from its primary source (the standards body or
agency, the paper, the party that measured it) and cited. The release procedure is the owner's, kept privately
outside this repository, as are plans and work notes: the repository holds only what a user or contributor needs.

| Module | JPMS module | Role |
|---|---|---|
| `safe-buffers-project` (root) | n/a | parent and aggregator, published as the parent POM |
| `safe-buffers` | `io.descoped.safe` | `Secret`, `SecretMemory`, `Utf8`, `SecretBase64` and `SafeBuffersException` (`io.descoped.safe`); SHA-256, HMAC-SHA256, AES-256-GCM, XAES-256-GCM, PBKDF2, Argon2id, random bytes, `SigningKey` (PS256, RS256, ES256, ES384, EdDSA, and post-quantum ML-DSA-44, -65 and -87) and `Capability`, what the platform's OpenSSL can do, proved by self-tests (`io.descoped.safe.crypto`); TLS through OpenSSL, which can require the hybrid post-quantum key exchange, and `ClientKeyManager` and `SigningKeyProvider` for mutual TLS in the JDK's TLS with a key in OpenSSL (`io.descoped.safe.tls`); the slabs, libc, the OpenSSL binding and UTF-8 in `io.descoped.safe.internal`, exported to no module |
| `safe-buffers-test-support` | `io.descoped.safe.test.support` | the canary heap-dump harness (`HeapCanary`, `HeapDump`, `CanaryScan`), published for users' test scope |
| `safe-buffers-coverage` | n/a | one JaCoCo report over every module, for SonarCloud; never published |

0.1.0 is the first release; 0.2.0 added ML-DSA, `Capability` and the require-hybrid TLS mode; 0.3.0 added
SecP384r1MLKEM1024 with the require-ML-KEM-1024 TLS mode, and EC P-384 (ES384).

## Invariants (never violate)

- **Java 25 baseline** (`java.version` 25 in the root POM, the same number in `.java-version`): every class file is
  Java 25 whatever JDK builds it. CI sets up the JDK from `.java-version`, and runs the tests once more on the newest
  JDK (job `newest-jdk`, bumped when a JDK is released, always a GA release, never an early-access one; bump
  `newest_jdk` in the `justfile` with it). Change the baseline in both files together.
- **One reactor, one version.** Every module inherits the root POM and is released with it; modules depend on each
  other with `${project.version}`. Dependency versions are properties in the root POM.
- **No runtime dependency.** JSpecify is `requires static` (compile time only). Nothing else.
- **JPMS.** Every module is a named module. `internal` is exported to no module, not even qualified: no other
  library can reach the native code around the guarantees. Only `io.descoped.safe` makes restricted calls, so users
  name one module: `--enable-native-access=io.descoped.safe`.
- **The library guarantees its own safety.** Every public API keeps secret bytes off the Java heap whatever the
  caller does: no public method takes or returns a key, a password, a key derived from a password or a decrypted
  plaintext in a heap array, a `String` or a heap `ByteBuffer`, and a heap segment where one belongs is refused. The
  exceptions are those a caller names: the hand-over copies (`withBytes`, `withChars`), wiped when the callback
  returns; `fromBytes` and `fromChars`, which copy the caller's array into guarded memory and wipe it; and
  `XAes256Gcm.decryptNotSecret`, a decryption for data that is not secret, which verifies the tag before it writes to
  the heap. A caller may pass its own input from the heap where it chooses (the plaintext to encrypt, a message to
  hash or sign), and what is not secret may be written there (a ciphertext, a digest or a tag, a signature). Every
  failure path wipes what it wrote. Secret bytes are never logged, never in an exception message, `toString` or test
  output. A decryption that fails leaves no plaintext the caller can see. The one connection whose own secrets are on
  the heap is a JDK TLS connection the caller makes with `ClientKeyManager`: its key stays in OpenSSL, its session
  secrets are the JDK's (below).
- **OpenSSL 3 only, through FFM** (`java.lang.foreign`), never the JDK's `SSLEngine` or JCE for secret material: they
  copy through heap arrays. Known-answer tests compare every cryptographic result with the JDK's. The one bridge to
  the JDK's TLS is `ClientKeyManager` with `SigningKeyProvider`, for mutual TLS: the JDK gets a key with no encoding
  and signatures, never key bytes. The provider takes only its own keys, and the application installs it, never the
  library. The JDK's own session secrets stay on its heap, an accepted limit that the docs state.
- **Always the latest stable version** of every library, plugin and action. Pre-releases only on request. Old and
  outdated code and configuration is removed, not carried along.
- **Publishing.** Releases only on the owner's word ("release X.Y.Z" approves every step), to Maven Central, by the
  `Release` workflow; SNAPSHOTs only from CI to maven.descoped.io. Never add `<distributionManagement>`, and no AWS
  account ID or CodeArtifact endpoint in any public file (POM, workflow, deployed POM, CI log). How: the owner's
  release procedure.
- **SonarCloud**: one project, `descoped_safe-buffers`, for the whole reactor, with one JaCoCo report over every
  module (`safe-buffers-coverage`).

## Testing

- JUnit 6. Tests must not touch fixed paths such as `/tmp/...`; use `@TempDir`.
- Surefire runs with `--enable-native-access=io.descoped.safe` (root POM). What can fault, such as reading a guard
  page or a page outside a callback, is tested in a child JVM (`GuardPageTest` runs `GuardProbe`), never in the test
  JVM.
- **The canary gate.** Every public path that reads or writes secret bytes (memory, each crypto operation, TLS) has a
  `HeapCanary` test: a child JVM handles a random canary only through that path and dumps its heap; the dump must
  hold no copy of the canary in any encoding (`assertClean`). A path is not done until its canary test passes. The
  harness proves itself in its own tests (guarded memory is clean, a leak in each encoding is found).
- Each module's tests are a named module of their own, `<module>.test` (`src/test/java/module-info.java`), in package
  `<package>.test`, using only the public API, as a user does. Never put tests in a module's own package (a split
  package). The tests must pass in IntelliJ as well as in Maven.
- Platforms: Linux (x86_64, aarch64; `just linux` in Docker, where `memfd_secret` is in use) and macOS (Homebrew
  `openssl@3`).

## Maven Wrapper

- `./mvnw` pins Maven (`.mvn/wrapper/maven-wrapper.properties`, type `only-script`, so no jar in the repository) and
  checks the download against `distributionSha256Sum`. CI runs `./mvnw`. When Maven is bumped, by Renovate or by hand,
  set `distributionSha256Sum` to the SHA-256 of the new `apache-maven-<version>-bin.zip`, after checking that zip
  against the `.sha512` Maven publishes next to it. A stale checksum fails the build, it never skips the check.

## Commands

The `justfile` holds every regular task; `just` lists them. It uses `JAVA_HOME`, or on macOS finds the JDK of
`.java-version`, and every recipe that builds fails unless the JDK in use is that baseline.

```sh
just build                       # compile with -Xlint:all -Werror, tests (JUnit 6)
just check                       # what CI checks: build, Javadoc with doclint, the JPMS smoke test
just test <module> [pattern]     # one module (and what it needs), optionally some tests
just repeat <module> <pattern> [n]  # a test n times in a row, one result per run (flakiness)
just soak [calls]                # native memory stays flat over many decryptions, half failing (not in the build)
just coverage [module]           # JaCoCo per module in <module>/target/site/jacoco, a summary of one
just smoke                       # JPMS smoke test: module path and class path, with and without native access; jdeps
just clean                       # remove build output
just linux [modules] [tests]     # the tests on Linux in Docker, where memfd_secret is in use
just linux-openssl30 [modules] [tests]  # the same on OpenSSL 3.0 (Ubuntu 24.04), the library's floor
just linux-newest [modules] [tests]  # the same on the newest JDK, the JDK of job newest-jdk
just linux-fips [modules] [tests]  # the same with OpenSSL 3.5's FIPS provider as its only provider, as job fips
just checks|wait|review|sonar <pr>  # a pull request's checks, waiting for them, the Claude review, SonarCloud
just ci-log <run>                # the failing lines of a CI run
just release-prepare <v> <next>  # release, only on the owner's word: tag v<v>, push (step 1)
just release-rollback            # undo a release-prepare that failed before it pushed
just release-central <v>         # the Release workflow: sign, upload, the Portal publishes (step 2)
just central <v> [minutes]       # whether <v> is on Maven Central yet, waiting up to [minutes]
just release-github <v>          # the GitHub release from CHANGELOG.md (step 3)
```

## Working in this repository (Claude Code)

- The default branch is `main`.
- Run regular tasks through `just` recipes, and read-only `git` and `gh` commands; `.claude/settings.json` allows
  them without asking. A task that comes back often and has no recipe gets one, rather than an ad-hoc command line.
- Edit files with the editor tools, not with `python3`, `sed` or heredocs.
- `.claude/settings.json` holds the team rules for long autonomous work: auto mode, and regular operations (`git`,
  `gh`, `just`, `./mvnw`, `docker`, file tools) run without asking. Only what destroys work asks (`git reset --hard`,
  `git clean`, force pushes), and only what destroys or exposes is refused (deleting a repository or release,
  `gh secret`, keychain reads). Keep it that minimal. Pushing branches, creating, commenting on and merging pull
  requests (after the gate: CI, SonarCloud, the review triaged) are authorized; say in the same message what is
  applied and why. Releases wait for the owner's word, and then run only through the release recipes.
