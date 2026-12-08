# Security

This library keeps secrets off the Java heap, so a flaw in it can expose them. Please report a vulnerability
privately.

## Reporting

Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/descoped/safe-buffers-project/security/advisories/new). Do not open a public
issue or pull request for it.

Include the version, the platform (OS, architecture, OpenSSL version), what a secret could leak to, and how to
reproduce it. You will get an answer as soon as possible, and the fix is published with an advisory that credits you,
unless you prefer otherwise.

## What counts

Anything that breaks the library's promises about secrets, for example:

- secret bytes on the Java heap on a path the library handles (memory, cryptography, TLS), other than the hand-over
  copy a caller asks for, or that copy not wiped when its callback returns;
- secret bytes in an exception message, `toString`, a cause chain or a log;
- a secret left in memory that the library says it wipes;
- guarded memory that is readable outside a callback, swapped, in a core dump or in a forked child where the library
  says it is not;
- a TLS certificate accepted that should not be, or plaintext that passes through the heap;
- a cryptographic result that differs from the standard (known-answer tests), or a failed decryption that leaves
  plaintext the caller can see;
- a vulnerability in the system's OpenSSL as the library uses it.

## Supported versions

Version | Supported
---|---
0.1.x | yes
