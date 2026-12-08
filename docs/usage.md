# Using safe-buffers

## Native access and platforms

Guarded memory, the cryptography and TLS call the C library and OpenSSL through the Foreign Function & Memory API:
no JNI, no bundled native library. The JVM must grant native access to the library's module:

```sh
java --enable-native-access=io.descoped.safe --module-path ... --module your.app/your.app.Main   # module path
java --enable-native-access=ALL-UNNAMED --class-path ... your.app.Main                           # class path
```

Only `io.descoped.safe` makes restricted calls, so no other module needs the flag. Without it,
`SecretMemory.create` refuses with `SafeBuffersException` rather than run unguarded.

- **Java 25** or later.
- **Linux or macOS, on x86_64 or aarch64.** Elsewhere, including Windows, guarded memory refuses.
- **OpenSSL 3**, for the cryptography and TLS only: `libssl.so.3` and `libcrypto.so.3` on Linux (Debian and Ubuntu:
  the `libssl3` package, which minimal and distroless images may lack); `brew install openssl@3` on macOS, where only
  Homebrew's locations (`/opt/homebrew/opt/openssl@3/lib`, `/usr/local/opt/openssl@3/lib`) are searched. It is
  loaded on first use; guarded memory alone does not need it.

An application module `requires io.descoped.safe`. The library has no runtime dependency.

## Guarded memory: `SecretMemory` and `Secret`

`SecretMemory` holds secret values off the Java heap, in memory the garbage collector never sees, moves or copies,
and that is not in heap dumps. A `Secret` is one value in it.

```java
try (SecretMemory memory = SecretMemory.create(Map.of());
     Secret password = memory.fromChars(chars)) {          // copies into guarded memory, wipes chars
    password.withChars(value -> {                          // a heap copy, wiped when the call returns
        dataSource.setPassword(value);
        return null;
    });
}                                                          // wiped, unlocked, unmapped
```

Values get into guarded memory in one of four ways:

- `allocate(length, writer)`: the writer fills the new secret's segment in place, for example by decoding or
  decrypting into it;
- `read(channel, maxLength)`: a file or another channel, read straight into guarded memory (see below);
- `fromBytes(bytes)` and `fromChars(chars)`: a copy of an array the caller already has; the array is wiped.

The value is reached only inside a callback:

- `withSegment` hands over the value itself as a read-only `MemorySegment`, with no copy at all, valid only during the
  call and only in the calling thread;
- `withBytes` and `withChars` hand over a copy on the heap, wiped when the call returns. `withChars` decodes strict
  UTF-8 itself, without the JDK's charset decoders, which keep heap buffers of their own; invalid UTF-8 is a
  `SafeBuffersException`, never replaced with `?`.

`contentEquals` compares two secrets in constant time for their length, without a copy. Closing a secret wipes it;
closing the memory wipes and unmaps everything in it. A secret that becomes unreachable without being closed is wiped
when the garbage collector finds it, and that is logged.

### What guarded memory does

- **Pages of their own.** Secrets share slabs of whole pages with a guard page before and after each slab. The guard
  pages are never accessible, so reading or writing past either end faults instead of reaching other memory. Secrets
  in the same slab are not separated from each other by guard pages.
- **Accessible only while used.** A slab's pages are `PROT_NONE` unless a secret on them is being read, written or
  wiped.
- **Never swapped.** The pages are locked with `mlock`.
- **Not in core dumps, not in a forked child** (Linux): `MADV_DONTDUMP`, and `MADV_WIPEONFORK` (or `MADV_DONTFORK`
  for `memfd_secret` memory).
- **Hidden from the kernel** (Linux 5.14 and later): where the kernel offers `memfd_secret` (on by default since 6.5,
  unless a seccomp filter blocks it), the pages come from it and are removed from the kernel's direct map. Otherwise
  anonymous pages are used, and that is logged once. `SecretMemory.isHiddenFromKernel()` says which. While any
  `memfd_secret` memory exists, Linux refuses to hibernate.

The first slab is mapped when the memory is created, so a missing permission or locked-memory limit is reported at
once.

### Reading files and channels

The kernel cannot pin `memfd_secret` pages, so a read that pins its destination fails on them with `EFAULT` ("Bad
address"): a file served through FUSE or virtiofs (some platforms' secret volumes) and direct I/O. Read files and
other channels with `SecretMemory.read(channel, maxLength)`, which reads such memory through a small buffer of
guarded, locked, ordinary pages, wiped and unmapped before it returns. Elsewhere it reads straight into the secret.

### Configuration

`SecretMemory.create(configuration)` reads two keys and ignores the rest, so an application can pass its own
configuration map:

Key | Values | Default
---|---|---
`secrets.memory.lock` | `required`: memory that cannot be locked is an error; `preferred`: used unlocked, logged once | `required`
`secrets.memory.guard` | `on`: guarded memory; `off`: plain off-heap memory without guard pages, locking, access control or native access, **for tests only** | `on`

If the locked-memory limit is too low, `create` and `allocate` fail with "Cannot lock". Raise the limit
(`ulimit -l`, `docker run --ulimit memlock=...`, or the platform's equivalent) or, accepting swap as a leak path, set
`secrets.memory.lock=preferred`.

A seccomp profile, if the platform filters system calls, must allow what guarded memory calls besides what the JVM
needs: `mmap`, `mprotect`, `mlock`, `munlock`, `munmap`, `madvise`, and on Linux `ftruncate`, `close`, and `syscall`
for `memfd_secret` and `getrandom`. If `memfd_secret` is blocked, guarded memory falls back to anonymous pages.

## Cryptography: `io.descoped.safe.crypto`

`Sha256` computes SHA-256 and HMAC-SHA256 through OpenSSL's `libcrypto`, reading the key and the message where they
are and writing the result into the caller's segment. The JDK's `MessageDigest` and `Mac` copy keys and messages
through heap arrays, which is why they are not used for secrets.

```java
try (Secret tag = memory.allocate(Sha256.LENGTH, out -> key.withSegment(k -> {
    Sha256.hmac(k, message, out);
    return null;
}))) {
    // tag holds HMAC-SHA256(key, message), in guarded memory
}
```

## TLS: `io.descoped.safe.tls`

A TLS client on memory buffers, through OpenSSL's `libssl` rather than the JDK's `SSLEngine`, which copies plaintext
through heap arrays. The caller moves ciphertext between the network and the session (`feed`, `drain`) and plaintext
in and out of it (`write`, `read`); plaintext goes straight between the caller's buffer and OpenSSL. Every buffer
must be direct, and a heap buffer is refused; pass plaintext buffers over guarded memory
(`secret.withSegment(segment -> ... segment.asByteBuffer() ...)`), so it never reaches the heap.

```java
try (TlsContext context = TlsContext.create(null);          // the system's trusted roots
     TlsSession session = context.open("example.com")) {
    while (session.handshake() == TlsSession.Handshake.WANT_READ) {
        // drain() what the session has to send and write it to the socket; feed() what the socket received
    }
    // write(plaintext), drain() and send; feed() what arrives, read(plaintext) into guarded memory
}
```

- TLS 1.3 or 1.2, with AES-GCM or ChaCha20-Poly1305 and ECDHE only; no renegotiation, no compression.
- The server's certificate must chain to a trusted root and match the host name (or the IP address); SNI is sent
  for host names. The trusted roots are the system's (OpenSSL's default locations), or, given a CA file, only the
  certificates in that PEM file. `javax.net.ssl.trustStore` does not apply.
- While a record is decrypted, its plaintext is in OpenSSL's own buffers: native memory, not the Java heap. OpenSSL
  clears it once it is handed over and when the session is freed (`SSL_OP_CLEANSE_PLAINTEXT`).

A `TlsContext` is thread-safe; a `TlsSession` is one connection, used by one thread at a time.

## UTF-8

`Utf8.isValid(segment)` tells whether memory is valid UTF-8, reading it in place: for code that must choose an
encoding for a secret (text or Base64, say) inside its callback.

## Errors

Every failure of the memory, the OpenSSL binding, the cryptography or TLS setup is a `SafeBuffersException`
(unchecked): no native access, an unsupported platform, memory that cannot be mapped or locked, OpenSSL 3 not found,
or an operation OpenSSL refused. TLS failures on a connection are `javax.net.ssl.SSLException`s, a failed handshake
an `SSLHandshakeException`. No message holds a secret value.

## Testing with the canary harness

`safe-buffers-test-support` proves that a code path of yours keeps a secret off the heap. A child JVM (the subject)
reads a random canary only through the code under test, reports a checksum of what it read with `HeapDump.checksum`,
and dumps its heap with `HeapDump.dump`. The dump is then searched for the canary in every encoding a copy could take
(ASCII and UTF-8, UTF-16 in either byte order, hex, Base64 and Base64url), fragments included.

```java
@Test
void readingTheConfigurationKeepsThePasswordOffTheHeap(@TempDir Path dir) throws Exception {
    HeapCanary.create(dir, "password=", "\n")
            .run("com.example.store.test/com.example.store.test.CanaryReader", "read")
            .assertClean();
}
```

The subject is a `main` class in your test module, run from the module path, so the tests must run as a named module.
It gets the canary file, the dump file and the extra arguments, in that order. It runs with native access for
`io.descoped.safe`; a library whose own module makes restricted calls adds it with `nativeAccess(...)`.
`environment(...)` and `withoutEnvironment(prefix)` control what the subject finds in its environment.

For tests that need secrets but not guarded memory, `secrets.memory.guard=off` needs no native access. To test with
guarded memory as in production, give the test JVM the flag, for example through Surefire's `argLine`:

```xml
<plugin>
    <groupId>org.apache.maven.plugins</groupId>
    <artifactId>maven-surefire-plugin</artifactId>
    <configuration>
        <argLine>--enable-native-access=io.descoped.safe</argLine>
    </configuration>
</plugin>
```

Use `--enable-native-access=ALL-UNNAMED` when the tests run on the class path.
