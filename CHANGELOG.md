# Changelog

<!-- One section per release, newest first, headed `## <version>` exactly: the Release workflow (release.yml) takes
     the section as the GitHub release's notes, and stops if it is missing. Write it for users: what changed for them,
     and whether they need to do anything. Links are absolute, so they work on the release page too. Merge the section
     in a pull request before release:prepare, so the tag holds it. -->

All notable changes. All modules share one version.

## 0.1.0

Not released yet. The first release.

### Highlights

- `SecretMemory` and `Secret`: secret values in guarded native memory, with guard pages, `mlock`, no access outside a
  callback, and on Linux no core dumps, nothing in a forked child, and `memfd_secret` memory where the kernel offers
  it. Needs `--enable-native-access=io.descoped.safe`.
- `io.descoped.safe.crypto.Sha256`: SHA-256 and HMAC-SHA256 through OpenSSL, on keys and messages in guarded memory.
- `io.descoped.safe.tls`: a TLS client through OpenSSL on memory buffers, so plaintext never passes through the heap.
- `safe-buffers-test-support`: the canary heap-dump harness, to prove that your own code keeps a secret off the heap.
