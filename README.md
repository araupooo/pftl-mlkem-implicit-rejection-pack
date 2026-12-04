# PFTL ML-KEM Implicit-Rejection Evidence Pack

Evidence, from the pack's Python model and static inspection of the
pinned call sites, that the chain's two ML-KEM uses decapsulate with
implicit rejection exactly as FIPS 203 §6.3 requires — and that no
identified in-tree test covers the KEM-ciphertext corruption case.
Method: a pure-Python ML-KEM model validated against the committed ACVP
vectors, plus static inspection of the pinned call sites. The chain code
itself was never run; scan outcomes are model results, not deployed
behavior.

Pinned source: postfiatl1v2 @ `e1bdf889` ("Orchard: fix two
under-constrained circuit gates, behind an activation height (swap v5,
private egress v3) (#497)").

All 141 harness checks PASSED (0 failed, 0 skipped); all 56 audit
self-tests PASSED; all 8 mutation tests DETECTED.

## Headline findings

- ML-KEM is used in exactly two subsystems, both off-consensus:
  shielded payments (ML-KEM-1024, Rust `fips203` 0.4.3) and X-Wing
  message envelopes (ML-KEM-768, JS `@noble/post-quantum` 0.7.1). No
  ML-KEM symbol occurs in consensus, network, crypto_provider, or
  programs (0 hits).
- 240 ACVP cases match (75 keyGen, 75 encapsulation, 30 decapsulation,
  60 key checks) against the pack's own pure-Python ML-KEM
  implementation. Each decapsulation VAL group mixes 5 valid vectors
  with 5 implicitly-rejected ones (5 valid + 5 implicitly-rejected
  per parameter set); the rejected vectors differ from the
  re-encryption of the decrypted message by exactly one bit in the
  last byte.
- 9/9 corrupted-ciphertext trials return Kbar == J(z‖c'), Kbar != K,
  deterministically. 8/8 scan cases pass: a valid envelope opens; a
  KEM-ciphertext-corrupted envelope returns `None`; wrong key, wrong
  coin, and a foreign note all return `None` (indistinguishable).
- The delivery.rs gap: the only corruption the existing tests exercise
  is the AEAD tail — `delivery.rs` flips exactly 1 byte (the last
  envelope byte) and never flips a byte inside the 1568-byte KEM
  ciphertext. That is the pack's R1: add KEM-ciphertext-corruption
  coverage to `delivery.rs` and the Go verifier tests.
- The crate DOES perform the FIPS 203 §7.2 modulus check: `fips203` 0.4.3
  `EncapsKey::try_from_bytes` rejects a non-canonical ek (first
  12-bit coefficient 4095 ≥ 3329) with Err. The dk hash check IS
  performed. What is missing is an in-tree test asserting the seal
  path rejects a non-canonical ek. That is R3 (LOW).
- No standalone Diffie-Hellman call was found by the pack's symbol search
  in the inventoried trees: 10 X25519/ECDH hits, all classified; 0
  Diffie-Hellman calls (this is not a full transport audit). Both ML-KEM
  uses are one-way, static-key, per-message/note encapsulations with no
  rotation for shielded stealth keys (message keys rotate by epoch via
  `rotateMessageKeyBinding`) and no forward secrecy. That is R2 (HIGH).

## Contents

- `research/research-report.md` — the research-first report, with two
  harness corrections recorded (§2d, §6). (47 claims, 12 gaps,
  8 failure modes, 8 severity-ranked remediations.)
- `reports/claim-index.md` — 47 claims (C01–C47), 4 UNTESTABLE claims
  (C44, C45, C46, C47).
- `reports/inventory.md` — the pack inventory.
- `reports/failure-modes.md` — 8 failure modes (F1–F8).
- `reports/gap-analysis.md` — 12 gaps.
- `reports/remediation-guide.md` — 8 severity-ranked remediations
  (R1–R8), R1 cited as a commit-anchored permalink.
- `audit/` — the stdlib-only harness (`run_audit.py`, `mlkem.py`,
  `aesgcm.py`, `parameters.py`, `selftest.py`), the committed ACVP
  vectors (`kat_vectors/`, 240 cases), and the fips203 0.4.3 source
  excerpts (`fixtures/`).
- `outputs/` — the deterministic outputs (`results.json`,
  `inventory.txt`, `provenance.json`, `selftest.log`, `audit.log`).
- `scripts/` — the pipeline (`run_all.sh`, `clean_reproduce.sh`,
  `make_manifests.sh`, `verify_digests.sh`, `check_claims.py`,
  `check_narrative.py`, `sync_narrative.py`, `mutation_tests.py`).

## Reproduce

```sh
bash scripts/run_all.sh          # full pipeline (needs the pinned checkout)
bash scripts/clean_reproduce.sh  # fresh-temp-copy proof (REPRODUCIBLE)
sh scripts/verify_digests.sh     # verify the three SHA-256 manifests
```

The harness reads the pinned checkout as text only (never runs git,
never builds or imports chain code). Resolve it via `MLKEM_SOURCE_DIR`,
`.source/postfiatl1v2`, or `/tmp/pftl1v2` at pin `e1bdf889`. If `/tmp`
is full, set `MLKEM_TMPDIR` to a scratch directory with room before
running `clean_reproduce.sh` (the mutation fixture is ~45 MB).
