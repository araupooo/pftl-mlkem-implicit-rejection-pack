# Citations

Every measured or specification-derived claim in this pack traces
to one of the sources below. All sources were read or verified live
on 2026-12-04 (WIB), or located in the pinned source checkout by the
harness. Labels in `reports/claim-index.md`: SECONDARY (figure from
the source, not re-measured), COMPUTED-FROM-PUBLISHED (arithmetic
on located formulas and constants), MEASURED (located and counted
by this pack's harness in the pinned source), UNTESTABLE (could not
be verified from the pinned source).

## Pinned source

1. postfiatl1v2, commit `e1bdf889ee4fca04b5008b5d180a9f40c409411d`
   ("Orchard: fix two under-constrained circuit gates, behind an
   activation height (swap v5, private egress v3) (#497)") —
   https://github.com/postfiatorg/postfiatl1v2
   — The pinned source for every MEASURED claim. The harness
   verifies the pin on every run by reading `.git/HEAD` as plain
   text (see `audit/run_audit.py` `read_head_sha`); it never runs
   git. Claims C01–C40, C42, C43 (pipeline results).

## The standard

2. NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism
   Standard, published 13 Aug 2024, DOI 10.6028/NIST.FIPS.203 —
   https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
   (SHA-256 fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac)
   — §6.3 / Alg 18 (Decaps_internal, implicit rejection), §7.1–§7.3
   / Alg 19–21 (KeyGen, Encaps, Decaps input checks), §3.2 Table 1
   (decapsulation-failure rates 2^-138.8 / 2^-164.8 / 2^-174.8),
   §3.3 (implementation requirements), §8 Tables 2–3 (parameters
   and sizes). Claims C14–C16, C38–C40 (via the harness tables),
   C36 (§7.2 modulus check).

## KAT vectors

3. NIST ACVP-Server, ML-KEM test vectors —
   https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203
   (pinned commit c719d09ba78c58c8a2083f0967c23fafb2e088bc; vsId 42,
   revision FIPS203) — The authoritative machine-readable KAT
   vectors. The four needed files are committed under
   `audit/kat_vectors/` with SHA-256s in `outputs/results.json`.
   Claims C06–C13.
4. ACVP ML-KEM draft, draft-celi-acvp-ml-kem-01 —
   https://pages.nist.gov/ACVP/draft-celi-acvp-ml-kem.txt
   — The schema for the ACVP ML-KEM test groups and cases
   (keyGen, encapsulation, decapsulation, key checks). Claim C13.

## The chain's own dependencies (SECONDARY baselines)

5. `fips203` Rust crate 0.4.3 —
   https://docs.rs/crate/fips203/0.4.3/source/src/{lib,ml_kem,helpers,byte_fns,types}.rs
   (tarball SHA-256 c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280)
   — The chain's ML-KEM dependency (rust-prover Cargo.toml:23,
   Cargo.lock:1460). Decapsulation implements FIPS 203 Alg 18 with
   implicit rejection (`k_bar = j(z, ct)`, `conditional_assign`);
   the crate claims constant-time confirmation via dudect/ct_cm4
   (lib.rs:54–55). Verbatim excerpts in
   `audit/fixtures/fips203-0.4.3-excerpts.txt`. Claims C04, C32–C36.
6. Go standard library `crypto/mlkem` —
   https://pkg.go.dev/crypto/mlkem
   — "A ciphertext that is the correct length but otherwise invalid
   will not return an error; instead, it will produce a shared key
   that does not match the sender's, according to FIPS 203." The
   chain's Go verifier relies on exactly this. Claim C28.
7. `@noble/post-quantum` 0.7.1 —
   https://jsr.io/@noble/post-quantum
   — "Instead of throwing an error when the ciphertext is encrypted
   by a different pubkey, `decapsulate` will simply return a
   different shared secret." The chain's X-Wing dependency
   (wallet-proxy package.json:10). Claims C05, C29, C42.
8. BoringSSL `bssl-crypto` ML-KEM —
   https://boringssl.googlesource.com/boringssl/+/09f7078f953362d5c5afdd224118845327b60fb4/src/rust/bssl-crypto/src/mlkem.rs
   — `decapsulate` "only returns `None` if ciphertext is the wrong
   length. For invalid ciphertexts it returns a key that will always
   be the same for the same `ciphertext` and private key, but which
   appears to be random… Any subsequent symmetric encryption using
   the result must use an authenticated encryption scheme in order to
   discover the decapsulation failure." The canonical statement of
   the pattern the chain follows in `try_scan_output`. Baseline for
   F1.
9. X-Wing hybrid KEM, draft-connolly-cfrg-xwing-kem-10 —
   https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10
   — Combiner `SHA3-256(label ‖ ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖
   pk_X25519)`; the ML-KEM ciphertext is deliberately not hashed in
   (§6); security argument in ePrint 2024/039. Baseline for the
   "hybrid inherits implicit rejection" claim. Claims C30, C40.
10. Signal PQXDH, Revision 3 (2023-05-24) —
    https://signal.org/docs/specifications/pqxdh/
    — The deployed precedent for ML-KEM (Kyber-1024) as a long-term
    prekey KEM. §4.12 ("Preventing KEM Re-encapsulation Attacks"):
    Kyber binds the public key into shared-secret generation.
    Baseline for F4.

## Negative examples (why the check matters)

11. RUSTSEC-2026-0290 (`pqc_kyber` AVX2 backend) —
    https://www.ox.security/ox-radar/cve/RUSTSEC-2026-0290/
    — A no-op `cmov` skipped implicit rejection; full ML-KEM-768
    secret-key recovery in 4,272 decapsulation queries against
    static keys. Baseline for F3.
12. liboqs HQC advisory GHSA-gpf4-vrrw-r8v7 / CVE-2024-54137 —
    An indexing error meant the implicit-rejection value `sigma` was
    never used and malformed ciphertexts were accepted. Baseline
    for F1.
13. Hövelmanns & Kudinov, "Treating dishonest ciphertexts in
    post-quantum KEMs – explicit vs. implicit rejection in the FO
    transform" (PQCrypto 2025 slides) —
    https://pqcrypto2025.iis.sinica.edu.tw/slides/27.pdf
    — Implicit rejection "hides the rejection branch", with proofs
    available earlier and tighter than explicit rejection. Baseline
    for F1/F2.
