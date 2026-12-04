# Inventory — PFTL ML-KEM Implicit-Rejection Evidence Pack

Pinned source: postfiatl1v2 @ `e1bdf889` ("Orchard: fix two
under-constrained circuit gates, behind an activation height (swap v5,
private egress v3) (#497)").

All 141 harness checks PASSED (0 failed, 0 skipped); all 56 audit
self-tests PASSED; all 8 mutation tests DETECTED.

## What the pack contains

- `audit/mlkem.py` — a pure-Python, stdlib-only ML-KEM implementation
  (all three parameter sets; FIPS 203 Alg 3–18 plus the §7 wrappers
  with ek/dk input checks; `rejection_key` computes J(z‖c)
  independently of `decaps_internal`). Validated against all 240
  committed ACVP cases: keyGen 75/75, encapsulation 75/75,
  decapsulation 30/30, key checks 60/60.
- `audit/aesgcm.py` — a pure-Python AES-256-GCM implementation
  (authenticated encryption and decryption), validated against the FIPS 197 AES-256 block
  vector and NIST GCM vectors (empty plaintext tag
  `530f8afbc74536b9a963b4f1c4cb738b`; 16 zero bytes).
- `audit/parameters.py` — the pin, the ACVP pin and counts, the fips203
  version and tarball SHA, the FIPS 203 PDF SHA, the 16 files of the
  explicit SOURCE_FILES inventory (additional files are read for the
  scoped tree searches), the no-ML-KEM and key-exchange grep scopes, and
  the EXPECTED tables (FIPS 203 Tables 2–3 sizes and parameters,
  §3.2 failure rates, wire sizes, X-Wing sizes, delivery gap counts,
  crate check expectations).
- `audit/run_audit.py` — the harness: pin checks, table checks, 240
  ACVP KAT checks, 9 corrupted-ciphertext rejection trials, 8
  chain-level scan cases, static source checks at exact file:line
  positions, fips203 0.4.3 crate checks, and the key-exchange
  inventory. Writes `outputs/results.json`, `outputs/inventory.txt`,
  and `outputs/provenance.json`. Deterministic: no timestamps, no
  randomness, no absolute paths; `PYTHONHASHSEED=0`.
- `audit/selftest.py` — 56 self-tests for the harness primitives
  (NTT round-trip, ByteEncode/ByteDecode round-trips, Compress/
  Decompress round-trips, ML-KEM round-trips per parameter set,
  AES-256-GCM vectors, HMAC-SHA-384 RFC 4231 test case 1, the AEAD
  derivation and coin-commitment helpers, `read_head_sha` fixtures).
- `audit/kat_vectors/` — the four committed ACVP JSON files at pinned
  commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (vsId 42, revision
  FIPS203): keyGen prompt/expectedResults, encapDecap
  prompt/expectedResults.
- `audit/fixtures/fips203-0.4.3-excerpts.txt` — 7 verbatim excerpts from
  the fips203 0.4.3 crate source (SHA-256
  `dd6e4797d30177bbc27f8dbb26f25b37f61beb1e797f08a5a6bdcc3faa4ae290`),
  with a provenance header. The full crate is NOT vendored.
- `research/research-report.md` — the research-first report this pack
  was built from, with two harness corrections recorded (§2d and §6).
- `reports/claim-index.md` — 47 claims (C01–C47), 4 UNTESTABLE claims
  (C44, C45, C46, C47).
- `reports/failure-modes.md` — 8 failure modes (F1–F8).
- `reports/gap-analysis.md` — 12 gaps.
- `reports/remediation-guide.md` — 8 severity-ranked remediations (R1–R8).

## ML-KEM inventory (measured)

ML-KEM is used in exactly two subsystems, both off-consensus. There
are 2 ML-KEM sites: shielded payments (ML-KEM-1024, Rust `fips203`
0.4.3) and X-Wing message envelopes (ML-KEM-768, JS
`@noble/post-quantum` 0.7.1). No ML-KEM symbol occurs in
`crates/consensus_cobalt`, `crates/network`, `crates/crypto_provider`,
or `programs` (0 hits).

240 ACVP cases match (75 keyGen, 75 encapsulation, 30 decapsulation,
60 key checks). Each decapsulation VAL group mixes 5 valid vectors
with 5 implicitly-rejected ones (5 valid + 5 implicitly-rejected per
parameter set); the rejected vectors differ from the re-encryption of
the decrypted message by exactly one bit in the last byte.

9/9 corrupted-ciphertext trials return Kbar == J(z‖c'), Kbar != K,
deterministically. 8/8 scan cases pass: a valid envelope opens; a
KEM-ciphertext-corrupted envelope returns `None` at bytes 0, 700, and
1567; an AEAD-tail-corrupted envelope returns `None`; wrong key, wrong
coin, and a foreign note all return `None`.

The delivery.rs gap: the only corruption the existing tests exercise
is the AEAD tail — `delivery.rs` flips exactly 1 byte (the last
envelope byte) and never flips a byte inside the 1568-byte KEM
ciphertext. Its page test runs 256 outputs × 16 passes = 4096 trials,
all `None`.

Key-exchange inventory: 10 hits, all classified (3 X-Wing internal,
6 Monero EcdhInfo, 1 Ed25519 point handling); 0 Diffie-Hellman calls.
No key-exchange protocol was identified by the documented search in the inventoried trees (not a full transport audit).

Crate findings: the fips203 0.4.3 tarball SHA-256 matches the workspace
Cargo.lock:1460 checksum exactly
(`c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280`).
The crate implements implicit rejection (`k_bar = J(z‖c)`,
`conditional_assign`), verifies the dk hash, and DOES perform the
FIPS 203 §7.2 modulus check on ek ingest (`byte_decode(12)?` plus the
`ensure!` range validation): a non-canonical ek (first 12-bit
coefficient 4095 ≥ 3329) is rejected with Err, and the pack's §7.2
check agrees. (Corrected 4 Dec 2026 — an earlier version of this pack
wrongly claimed the check was missing.)

Zeroization is split: payment.rs and keys.rs contain no `Zeroize`
usage, while unified_kdf.rs stores `scan_kem_seed` as
`Zeroizing<[u8; 64]>`.

## Deterministic outputs

- `outputs/results.json` — the full harness result (141 checks).
- `outputs/inventory.txt` — the one-page inventory (this file's
  machine-readable twin).
- `outputs/provenance.json` — pin, ACVP pin, fips203 version, KAT
  totals, rejection trials, scan cases, crate checks.
- `outputs/selftest.log` — the 56 self-test transcript.
- `outputs/audit.log` — the 141-check harness transcript.

All five reproduce byte-for-byte across runs (see
`scripts/clean_reproduce.sh`).
