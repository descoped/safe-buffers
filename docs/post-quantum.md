# Post-quantum security

What a quantum computer would break, why the standards bodies ask every system for a plan now, and what in
safe-buffers is ready for it, what is not, and against which standard. The facts on the market are as of
December 2026; the [sources](#sources) are at the end.

## Why it matters now

Shor's algorithm (1994) shows that a large enough quantum computer would break today's public-key cryptography (RSA,
elliptic curves, Diffie-Hellman). Against symmetric cryptography, the best known quantum attack, Grover's algorithm,
at most halves a key's strength, so a 256-bit key keeps about 128 bits. No quantum computer has broken RSA or
elliptic-curve keys of the sizes in use, and nobody can say whether or when one will. Two things make it a question
for today all the same:

- **Harvest now, decrypt later.** Traffic recorded today can be decrypted if such a machine ever exists. Whatever
  must stay confidential for years is exposed now, if its key exchange is classical.
- **The deadlines are set.**
  - **NIST** (IR 8547, final October 2026) deprecates quantum-vulnerable public-key cryptography (RSA, ECDSA, EdDSA,
    Diffie-Hellman) after 2030 and disallows it after 2035. US federal high value assets and high impact systems must
    use post-quantum key establishment by the end of 2030, and post-quantum signatures by the end of 2031
    (OMB M-26-15, as NIST IR 8547 states it).
  - **The EU's coordinated roadmap** (June 2025) asks Member States for national plans by the end of 2026, high-risk
    use cases migrated by the end of 2030, and medium-risk ones by the end of 2035. After those dates,
    quantum-vulnerable public-key mechanisms are not to be used on their own. It recommends standardised, tested
    hybrid solutions, and symmetric methods where they can replace public-key cryptography.
  - **The UK's NCSC** sets 2028 for discovery and a plan, 2031 for the highest-priority migrations, and 2035 for
    completing migration.
  - **The NSA's CNSA 2.0**: under CNSSP 15, as the NSA's FAQ states, it is required in all new acquisitions for US
    national security systems by 1 January 2027. Equipment that cannot support it is to be phased out by
    31 December 2030, and it is mandated by 31 December 2031.

The market has moved with them. About 70% of browser traffic to Cloudflare used post-quantum encryption in
September 2026. F5 Labs found post-quantum key exchange on 54% of the top million websites, but on only 22% of those
that Cloudflare doesn't host: the large networks have moved, most other sites in the top million have not yet.

## What safe-buffers offers

- **Data at rest is quantum-resistant.** `Aes256Gcm` and `XAes256Gcm` take 256-bit keys only: NIST's highest
  post-quantum security category (5), and the cipher CNSA 2.0 names. There is no AES-128, no CBC and no other
  cipher. As far as is known today, data encrypted with them is not exposed by a quantum computer, as long as its
  key was not sent under classical public-key cryptography.
- **No quantum-vulnerable key transport.** `io.descoped.safe.crypto` has no RSA encryption and no Diffie-Hellman:
  keys are made at random (`RandomBytes`), derived from passwords (`Pbkdf2`, `Argon2id`), or established by TLS. The
  only public-key cryptography is the signatures (below). A key derived from a password is as hard to guess as the
  password, with or without a quantum computer.
- **Hybrid post-quantum TLS.** `TlsSession` offers two hybrids, each where its capability is available (OpenSSL
  3.5 or later), both defined for TLS 1.3 by RFC 10024, a Proposed Standard:
  - X25519MLKEM768 (`Capability.HYBRID_TLS`): ML-KEM-768 (FIPS 203, the parameter set NIST recommends as the
    default) combined with X25519.
  - SecP384r1MLKEM1024 (`Capability.HYBRID_TLS_ML_KEM_1024`): ML-KEM-1024 (FIPS 203, security category 5) combined
    with ECDH on P-384, which RFC 10024 intends for high-security environments that require FIPS-approved mechanisms
    with an increased security margin.

  A key from either stays secret as long as either of its two halves holds. Each capability is proved at startup:
  the library's TLS settings must be accepted with the group, and a key of the group must encapsulate and
  decapsulate the same secret. Tests pin them: where a capability is available, a server that accepts only that
  hybrid completes the handshake, and CI runs them with OpenSSL 3.5. The first message carries a key share for
  X25519MLKEM768; SecP384r1MLKEM1024's is 1665 bytes, so a server that wants it asks for it, at the cost of a round
  trip. Classical groups are offered as well, for servers with neither hybrid, and the server chooses. The library
  sets the groups itself, so a system's OpenSSL configuration (`openssl.cnf`, a distribution's crypto policy) does
  not remove them. `TlsContext.KeyExchange.REQUIRE_HYBRID` offers the hybrids alone, and refuses a server with
  neither; `TlsContext.KeyExchange.REQUIRE_ML_KEM_1024` offers SecP384r1MLKEM1024 alone. `TlsContext.Version.TLS_1_3`
  refuses servers that speak only TLS 1.2, which has no hybrid key exchange.
- **Post-quantum signatures.** `SigningKey` signs with ML-DSA (FIPS 204) where `Capability.ML_DSA` is available
  (OpenSSL 3.5 or later), in all three parameter sets: ML-DSA-44, ML-DSA-65 and ML-DSA-87, of NIST security
  categories 2, 3 and 5. A key is generated, or read as PKCS#8 in any of RFC 9881's three forms (the seed, the
  expanded key, or both, which must agree), or as an AKP JWK (RFC 9964), whose `priv` is the seed. It signs the
  message itself (pure ML-DSA, not HashML-DSA) with the empty context, as RFC 9964 requires for JOSE, and hedged,
  FIPS 204's default. The JOSE names are RFC 9964's: `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. The capability is
  proved at startup: for each parameter set, the key of RFC 9964's all-zero seed must have the RFC's public key, and
  its signature must verify with the JDK. The signatures are larger than classical ones: 2420, 3309 and 4627 bytes,
  against Ed25519's 64.
- **256-bit keys first in TLS.** `TlsSession` offers AES-256-GCM and ChaCha20-Poly1305 before AES-128-GCM. A
  server that follows the client's order takes AES-256-GCM; one that goes by its own order may still choose
  AES-128-GCM, which every TLS 1.3 server must support (RFC 9846, section 9.1). Tests check both: the client's
  preference, and that a server that takes only AES-128-GCM is still reached.
- **The JDK's TLS too.** With `ClientKeyManager`, the key exchange is the JDK's, and with its defaults it offers
  X25519MLKEM768: a test reaches a server that takes nothing else, on the JDKs CI runs (25 and 27).
- **Keys off the heap, whatever the algorithm.** Guarded memory and keys held in OpenSSL don't depend on the
  algorithm, and guarded memory holds a secret of any size.
- **Algorithms by name, best first.** `key.algorithms()` lists what a key signs with, best first, and a caller picks
  the first one the other side takes, so its code names no single algorithm. The library defines no stored format,
  so callers version their own.

## What is not post-quantum

- **Classical signatures.** PS256, RS256, ES256, ES384 and EdDSA are classical: NIST deprecates them after 2030 and
  disallows them after 2035. A signature must hold only while it is checked, so recording one gains an attacker
  nothing later. The exception is a signature that must hold for years, such as a signed document or a long-lived
  token: that needs ML-DSA.
- **Signatures on OpenSSL 3.0 to 3.4.** They have no ML-DSA: `Capability.ML_DSA` is not available, and an ML-DSA
  key is refused, generated or read.
- **TLS on OpenSSL 3.0 to 3.4, and TLS 1.2.** The key exchange is classical ECDHE. Ubuntu 24.04 has OpenSSL 3.0;
  Debian 13 and current Homebrew have 3.5.
- **TLS with a server that supports neither hybrid,** or that prefers a classical group. It gets classical ECDHE,
  since the client still offers it to reach such servers.
- **OpenSSL without ML-KEM.** The hybrids need ML-KEM from a provider OpenSSL has loaded: its default provider, or
  its FIPS provider in 3.5 or later. A configuration that loads only providers without it leaves the classical groups.
- **TLS authentication.** The server's and the client's certificates and handshake signatures are classical (RSA,
  ECDSA or Ed25519), as the certificates are issued.

## Against which standard

| What | In safe-buffers | NIST (IR 8547) | CNSA 2.0 |
|---|---|---|---|
| AES-256-GCM | `Aes256Gcm`; TLS's first choice | approved, category 5 | yes |
| XAES-256-GCM | `XAes256Gcm` | not a NIST standard; built from AES-256 and a NIST SP 800-108r1 key derivation (CMAC-AES256) | no |
| HMAC-SHA256, SHA-256 | `Sha256` | approved; symmetric primitives of at least 128 bits meet category 1 or more | no: SHA-384 or SHA-512 |
| PBKDF2-HMAC-SHA256 | `Pbkdf2` | approved (SP 800-132) | no |
| Argon2id | `Argon2id` | not a NIST standard (RFC 9106) | no |
| X25519MLKEM768 | TLS 1.3, OpenSSL 3.5 or later; the JDK's TLS | ML-KEM-768 approved, the recommended default; a hybrid with it is allowed (SP 800-56C) | no: ML-KEM-1024 |
| SecP384r1MLKEM1024 | TLS 1.3, OpenSSL 3.5 or later; alone with `REQUIRE_ML_KEM_1024` | ML-KEM-1024 approved, category 5; a hybrid with it is allowed (SP 800-56C) | ML-KEM-1024 is the parameter set CNSA 2.0 requires, here in a hybrid with CNSA 1.0's ECDH on P-384. CNSA 2.0 does not require a hybrid, and counts one as compliant only where the NSA has identified it |
| ChaCha20-Poly1305 | TLS | not a NIST standard (RFC 8439) | no |
| AES-128-GCM | TLS, last | approved, category 1 | no |
| ECDHE | TLS, besides the hybrids; OpenSSL before 3.5; TLS 1.2 | deprecated after 2030, disallowed after 2035 | no |
| PS256, RS256, ES256, EdDSA | `SigningKey`; mutual TLS with PS256 or RS256 (RSA keys) | deprecated after 2030, disallowed after 2035 | no: a post-quantum signature |
| ES384 | `SigningKey` | deprecated after 2030, disallowed after 2035 | no: ECDSA on P-384 is CNSA 1.0's signature, which CNSA 2.0 replaces with ML-DSA-87 |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | `SigningKey`, OpenSSL 3.5 or later | approved (FIPS 204), categories 2, 3 and 5 | ML-DSA-87 only, for all classification levels (category 5) |

So safe-buffers follows NIST's post-quantum guidance where it is post-quantum, and says where it is not. It does not
meet CNSA 2.0, which only systems under the NSA's rules need: those count as compliant only when they use CNSA 2.0's
algorithms in a manner the NSA approves, such as a product validated against a NIAP Protection Profile, and offering
the right parameter sets is not that. It is not a FIPS 140 validated module, and makes no
FIPS claim: it uses the system's OpenSSL, whatever that is configured with. How it behaves with OpenSSL's FIPS
provider is in [Compatibility](compatibility.md#with-openssls-fips-provider).

## What an application does

- **Run OpenSSL 3.5 or later** wherever `TlsSession` is used, and require it at startup:
  `Capability.require(Capability.HYBRID_TLS)` fails there on a platform without the hybrid key exchange, rather than
  let every connection fall back to a classical one.
- **Use TLS 1.3 only where every server speaks it**: `TlsContext.create(caFile, TlsContext.Version.TLS_1_3)`. Only
  TLS 1.3 has the hybrid key exchange; the default context also reaches servers that speak only TLS 1.2, with a
  classical key exchange.
- **Require a hybrid where every server takes one**: `TlsContext.create(caFile, TlsContext.Version.TLS_1_3,
  TlsContext.KeyExchange.REQUIRE_HYBRID)` offers the hybrids alone, so no connection's keys rest on classical
  cryptography alone. A server with neither is refused at the handshake, and a platform without
  `Capability.HYBRID_TLS` when the context is created.
- **Require ML-KEM-1024 where its strength is wanted**: `TlsContext.KeyExchange.REQUIRE_ML_KEM_1024` instead
  offers SecP384r1MLKEM1024 alone, with `Capability.require(Capability.HYBRID_TLS_ML_KEM_1024)` at startup. A server
  without it is refused at the handshake. ML-KEM-1024 is CNSA 2.0's parameter set, but this does not make a system
  CNSA 2.0 compliant (see [Against which standard](#against-which-standard)).
- **Run a current JDK** for the JDK's own TLS, and keep its default groups.
- **Encrypt what must stay confidential for years** with `Aes256Gcm` or `XAes256Gcm`, and don't send its key under
  classical public-key cryptography.
- **Know which signatures must last.** Short-lived ones (a TLS handshake, a token that expires in minutes) are fine
  classical until the deadlines. Long-lived ones need a post-quantum signature: an ML-DSA `SigningKey`, with
  `Capability.require(Capability.ML_DSA)` at startup, and a verifier that takes ML-DSA. Where CNSA 2.0 applies,
  that is ML-DSA-87, its parameter set; using it does not make a system compliant (see
  [Against which standard](#against-which-standard)).

## Sources

Only primary sources: the papers, the standards bodies and agencies themselves, and the measurements of those who
made them.

- P. W. Shor, *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer*,
  expanded from the paper at FOCS 1994: <https://arxiv.org/abs/quant-ph/9508027>
- L. K. Grover, *A fast quantum mechanical algorithm for database search*, STOC 1996:
  <https://arxiv.org/abs/quant-ph/9605043>
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024 (security categories:
  sections 5 and 8; key and ciphertext sizes: Table 3): <https://doi.org/10.6028/NIST.FIPS.203>
- RFC 10024, K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila, *Post-Quantum Traditional (PQ/T) Hybrid
  Key Agreement Mechanisms for TLS 1.3*, Proposed Standard, August 2026 (X25519MLKEM768 and SecP384r1MLKEM1024: their
  key shares, section 4.1; their codepoints, section 7): <https://www.rfc-editor.org/rfc/rfc10024>
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, August 2024 (security categories: Table 1;
  sizes: Table 2; hedged signing: section 3.4): <https://doi.org/10.6028/NIST.FIPS.204>
- RFC 9881, *Internet X.509 Public Key Infrastructure -- Algorithm Identifiers for the Module-Lattice-Based Digital
  Signature Algorithm (ML-DSA)*, October 2025 (the private key's forms: section 6, Appendix C):
  <https://www.rfc-editor.org/rfc/rfc9881>
- RFC 9964, *ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)*,
  May 2026 (the AKP key type, the seed, the empty context; test vectors: Appendix A):
  <https://www.rfc-editor.org/rfc/rfc9964>
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, October 2026:
  <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- NIST SP 800-56C Rev. 2, *Recommendation for Key-Derivation Methods in Key-Establishment Schemes*, August 2020
  (a hybrid key exchange's shared secrets combined): <https://doi.org/10.6028/NIST.SP.800-56Cr2>
- NIST SP 800-132, *Recommendation for Password-Based Key Derivation: Part 1: Storage Applications*, December 2010:
  <https://doi.org/10.6028/NIST.SP.800-132>
- NIST SP 800-108 Rev. 1, *Recommendation for Key Derivation Using Pseudorandom Functions*, August 2022, updated
  February 2024: <https://doi.org/10.6028/NIST.SP.800-108r1-upd1>
- RFC 9846, E. Rescorla, *The Transport Layer Security (TLS) Protocol Version 1.3*, Proposed Standard, July 2026,
  which obsoletes RFC 8446 (section 9.1: every TLS 1.3 application must implement TLS_AES_128_GCM_SHA256 and
  support key exchange with secp256r1): <https://www.rfc-editor.org/rfc/rfc9846>
- EU Member States with the European Commission, *A Coordinated Implementation Roadmap for the Transition to
  Post-Quantum Cryptography*, June 2025:
  <https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography>
- NCSC, *Timelines for migration to post-quantum cryptography*: <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines>
- NSA, *Announcing the Commercial National Security Algorithm Suite 2.0*, Cybersecurity Advisory PP-22-1338,
  version 1.0, September 2022 (Table V, CNSA 1.0: ECDH and ECDSA on P-384):
  <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- NSA, *Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions*,
  Cybersecurity Information Sheet U/OO/6072712-26, PP-26-3194, version 2.2, October 2026 (the CNSA 2.0 table:
  ML-KEM-1024 and ML-DSA-87 for all classification levels; Timeframe: CNSSP 15's dates; Hybrids and composites:
  hybrids not required, and compliant only where the NSA has identified them; compliance in an NSA-approved manner,
  such as NIAP validation):
  <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF>
- Cloudflare, *Is your domain using post-quantum encryption? Now you can see for yourself*, September 2026:
  <https://blog.cloudflare.com/post-quantum-visibility/>
- F5 Labs, *2026 State of PQC on the Web*, September 2026: <https://www.f5.com/labs/articles/2026-state-of-pqc-on-the-web>
- C2SP, *XAES-256-GCM*: <https://github.com/C2SP/C2SP/blob/main/XAES-256-GCM.md>
