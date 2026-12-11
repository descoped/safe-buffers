# Versions, and using it in an application

This page says what safe-buffers guarantees, what a version promises, and what an application that uses it,
directly or through other libraries, must take care of itself.

## What it guarantees

The safety properties in the [security model](security.md) hold whatever the caller does. A key, a password, a key
derived from a password and a decrypted plaintext are never taken or returned in a heap array, a `String` or a heap
buffer: a heap segment where one belongs is refused, not copied. The exceptions are the ones a caller asks for by
name: the hand-over copies `withBytes` and `withChars`, wiped when the callback returns; `fromBytes` and `fromChars`,
which copy an array the caller already has into guarded memory and wipe it; and `XAes256Gcm.decryptNotSecret`, for
data that is not secret, which verifies the tag before it writes to the heap. The plaintext to encrypt may be any
segment, and so may `Sha256`'s message and result, a digest or a tag ([Using
safe-buffers](usage.md#hashes-and-hmac-sha256)). Every failure path wipes what it wrote; no secret is in a message; a
decryption that fails leaves no plaintext.

Only modern cryptography is offered (AES-256-GCM, XAES-256-GCM, PBKDF2-HMAC-SHA256 with at least 600,000
iterations, Argon2id, SHA-256, HMAC-SHA256, and signatures with RSA-PSS, ECDSA on P-256 and P-384, Ed25519 and
ML-DSA), with minimum parameters it enforces. One older signature is there because peers still require it: RS256
(RSASSA-PKCS1-v1_5 with SHA-256, on RSA keys of at least 2048 bits), which some services take and nothing newer, and
which TLS 1.2 calls `rsa_pkcs1_sha256`. An RSA key lists it after PS256, so a caller that picks the best both sides
take uses PSS wherever it can. Private keys are read as unencrypted PKCS#8 or a private JWK; PKCS#12, encrypted
PKCS#8 and the legacy PEM forms are not read, and a key a user has in one is converted once with `openssl`. There are
no legacy algorithms, modes or formats beyond that one, and no path for data a user wrote with them: a user that has
such data deals with it in its own code.

The AES keys of `io.descoped.safe.crypto` are 256 bits only, which keeps them strong against a quantum computer; TLS
prefers 256-bit keys and offers AES-128-GCM last, since every TLS 1.3 server must support it
([RFC 9846, section 9.1](https://www.rfc-editor.org/rfc/rfc9846#section-9.1)). Where the platform's
OpenSSL has them (`Capability.HYBRID_TLS` and `Capability.HYBRID_TLS_ML_KEM_1024`, OpenSSL 3.5 or later), TLS
offers hybrid post-quantum key exchanges, and where it has `Capability.ML_DSA` (also OpenSSL 3.5 or later),
`SigningKey` signs with ML-DSA, a post-quantum signature; the other signatures are classical.
[Post-quantum security](post-quantum.md) says what that means, and against which standard.

## What a version promises

Versions follow [semantic versioning](https://semver.org/), from 0.1.0. What is covered: the public API (every
public type and member of the exported packages `io.descoped.safe`, `io.descoped.safe.crypto`, `io.descoped.safe.tls`
and `io.descoped.safe.test.support`, with its documented behaviour), the configuration keys and their values, and the
exception types and messages. `io.descoped.safe.internal` is not exported and not covered. A release that breaks any
of these raises the minor version (0.2.x to 0.3.0); anything else, a fix or an addition, raises the patch version.

A breaking change is named in the [CHANGELOG](../CHANGELOG.md), under "Breaking" in that release's section, with what
to do. Stronger minimums (more iterations, a longer salt) count as breaking. There are no deprecation periods: what
goes, goes in the release that says so.

## One version per application

A JVM loads one `safe-buffers` jar. Maven chooses it by "nearest wins", not "newest wins": when two libraries depend
on different versions, the version nearest to the application in the dependency tree is used, and a library built
against a newer one can then fail at run time with `NoSuchMethodError` or `NoClassDefFoundError`. So an application
that has safe-buffers through more than one library chooses the version itself:

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>io.descoped.safe</groupId>
            <artifactId>safe-buffers</artifactId>
            <version>0.2.0</version>
        </dependency>
    </dependencies>
</dependencyManagement>
```

and lets the build fail where a library needs a newer version than the one chosen, with maven-enforcer-plugin's
`requireUpperBoundDeps` rule. `safe-buffers-test-support` takes the same version, in test scope.

## Configuration

`SecretMemory.create(configuration)` reads only the map it is given: no system properties, no environment variables,
no files. It reads `safe.memory.guard` and `safe.memory.lock` ([Using safe-buffers](usage.md#configuration)) and
ignores every other key, silently, including names that are no longer used. Each library that creates a
`SecretMemory` decides what map it passes; an application that wants one setting for all of them gives each library
the same map, or separate maps to keep them apart.

## Locked memory

The locked-memory limit (`RLIMIT_MEMLOCK`, `ulimit -l`) is one per process, shared by every `SecretMemory`, whichever
library created it. Each `SecretMemory` locks its first slab, at least one page, when it is created, and more as its
secrets need. Reading a channel needs more while it runs: its buffer grows by doubling and the value is then copied
to its exact length, so for a moment it holds the secret two or three times over, and with `memfd_secret` memory a
bounce buffer of up to 64 KiB as well. Size the limit for all of them together, or,
accepting swap as a leak path, set `safe.memory.lock=preferred`. safe-buffers never raises or changes the limit
itself.

## OpenSSL

The cryptography and TLS use the system's OpenSSL 3, which the application's platform provides: on Linux the
system's `libcrypto.so.3` and `libssl.so.3`, on macOS only Homebrew's `openssl@3`. safe-buffers bundles no native
library and does not choose the OpenSSL version: it works with OpenSSL 3.0 and every later 3.x release, and the
application decides what more it needs. OpenSSL 4 (`libssl.so.4`) is not loaded: where only it is installed, the first
call that needs OpenSSL says so. Argon2id needs OpenSSL 3.2 or later, and ML-DSA signatures and TLS's hybrid
post-quantum key exchange need 3.5 or later. What a platform's OpenSSL can do is proved at startup by self-tests, not
assumed from its version, and an application that needs a capability requires it then, so that a platform without
it fails at once, with the reason ([`Capability`](usage.md#what-the-platforms-openssl-can-do-capability)). No
operation falls back to a weaker algorithm: without its capability, it is refused. It does set TLS's versions,
ciphers and groups and a minimum security level itself, so a system's OpenSSL configuration does not change them,
except to raise the security level ([Using safe-buffers](usage.md#tls-iodescopedsafetls)).

### With OpenSSL's FIPS provider

Where OpenSSL 3.5's FIPS provider is its only provider for algorithms (an `openssl.cnf` that activates it and sets
`default_properties = fips=yes`), every capability is available except `ARGON2ID`: the FIPS provider has no Argon2id,
so Argon2id is refused and PBKDF2 remains. TLS offers only what the provider has: no X25519 or X448 key exchange and
no ChaCha20-Poly1305, so a server that takes only one of those is refused. The NIST curves, AES-GCM and both hybrids,
X25519MLKEM768 and SecP384r1MLKEM1024, remain. CI runs every test this way, with the provider built from OpenSSL's
source for the system's OpenSSL. That shows how the library behaves. It is not a FIPS 140 validation, which belongs
to the module a platform ships, and safe-buffers makes no FIPS claim.
