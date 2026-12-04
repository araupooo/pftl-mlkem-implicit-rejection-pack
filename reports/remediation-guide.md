# Remediation Guide — PFTL ML-KEM Implicit Rejection

Pinned source: postfiatl1v2 @ `e1bdf889`. There are 8 severity-ranked
remediations (R1–R8). R1 is the top remediation: it is the one the
harness evidence most directly supports, and its justification is
cited as a commit-anchored permalink below. All 141 harness checks
PASSED (0 failed, 0 skipped); all 56 audit self-tests PASSED; all 8
mutation tests DETECTED.

## R1 HIGH — Add KEM-ciphertext-corruption coverage to `delivery.rs` and the Go verifier tests

- **Fixes:** F1, G-S1, G-S2, G-D1
- **Justification:** the only corruption the existing tests exercise
  is the AEAD tail. `delivery.rs` flips exactly 1 byte — the last
  envelope byte — and never flips a byte inside the 1568-byte KEM
  ciphertext (C22):
  https://github.com/postfiatorg/postfiatl1v2/blob/e1bdf889ee4fca04b5008b5d180a9f40c409411d/crates/privacy_binius_wallet/tests/delivery.rs#L33
  No identified in-tree test flips a byte inside the KEM ciphertext of a
  recipient-valid envelope, or asserts the returned rejection key directly.
  The pack's harness runs a model of the missing test instead and it passes: 9/9 corrupted-ciphertext
  trials return Kbar == J(z‖c'), and 8/8 scan cases pass, including
  KEM-ciphertext corruption at bytes 0, 700, and 1567 returning `None`
  (C14, C18). The test to add mirrors the existing shape: seal a valid
  envelope, flip one byte inside `env[..1568]` at three offsets (0,
  middle, last), assert `try_scan_output` returns `None` — and, at the
  crate level, assert `try_decaps` on the corrupted ciphertext returns
  `Ok(K̄)` with `K̄ == SHAKE256(z‖c')` computed independently and
  `K̄ != K`. Add the same three-offset case to the Go verifier's
  `wallet_test.go` (G-S2). This is the highest-ranked remediation
  because it is the only one that tests the property FIPS 203 §6.3
  exists to guarantee, on the path that actually deploys it.

## R2 HIGH — Rotate static stealth keys / add forward secrecy

- **Fixes:** F3, G-K1, G-K2, G-K3
- **Justification:** both ML-KEM uses are static long-term keys
  (C27): shielded `kem_seed` is deterministically derived from the
  wallet seed (keys.rs:67) and X-Wing keys from master entropy, with
  no rotation for shielded stealth keys. A compromised stealth key
  stays valid for the wallet's lifetime and decrypts every past note.
  RUSTSEC-2026-0290 shows the consequence class: a skipped implicit
  rejection plus static keys gave full ML-KEM-768 key recovery in
  4,272 queries. The mitigation today is only F1/F2 holding. Add a
  key-rotation design for stealth keys (epoch-bound `kem_seed`
  derivation, with the epoch in the PQ address), or record an explicit
  decision that static-key stealth receive is the intended terminal
  state — with the residual risk stated, not silently inherited.

## R3 LOW — Add an in-tree test asserting seal rejects a non-canonical ek

- **Fixes:** F5, G-C1
- **Justification:** the `fips203` 0.4.3 crate DOES perform the
  modulus check (C36): `EncapsKey::try_from_bytes` calls
  `byte_decode(12, ...)?` per block and `byte_decode` validates every
  coefficient is below q, so a non-canonical ek is rejected with Err
  — and `seal_stealth_envelope` propagates that failure
  (payment.rs:149–151). But no in-tree test asserts it: add a test
  that seals to a non-canonical ek (first 12-bit coefficient 4095)
  and asserts `Err`, alongside the existing wrong-length rejection.
  The test exists to pin the behavior, so a future crate change that
  silently dropped the check is caught in-tree. (An earlier version
  of this remediation said "enforce the check" on the false premise
  that the crate skipped it; the check exists — only the test is
  missing.)

## R4 MEDIUM — Close the `encaps_from_seed` misuse surface

- **Fixes:** F4, F6, G-R1
- **Justification:** `seal_stealth_envelope` calls the derandomized
  `encaps_from_seed(&m_seed)` (payment.rs:153) with a fresh 32-byte
  `m_seed` per seal (C24). FIPS 203 §3.3 says internal functions
  "should not be made available to applications other than for testing
  purposes". Nothing in the API shape stops a future caller from
  reusing `m_seed` across seals (same `m` ⇒ same `(K, c)` for the same
  `ek`). Prefer the crate's randomized APIs where they fit —
  `try_encaps` / `try_encaps_with_rng` (traits.rs) — over the
  derandomized `encaps_from_seed`, and strengthen the RNG bound to
  `CryptoRngCore`. Note the current seal helper already hides `m_seed`
  from callers (it takes a caller RNG and fills `m_seed` internally at
  payment.rs:151–153); the residual risk is a future caller reusing a
  seed through a new `encaps_from_seed` call site, not through
  `seal_stealth_envelope` itself. Record the RBG approval status for
  the seal path (C45 UNTESTABLE today).

## R5 MEDIUM — Document the dead SEALED try/catch (do not remove it)

- **Fixes:** F1, G-X1
- **Justification:** the SEALED scanner wraps `decapWrap` in try/catch
  (message-protocol.js:1758–1781), but ML-KEM decapsulation of a
  correctly-sized invalid ciphertext on the default @noble path does not
  throw — it returns a different shared secret (C42). The `catch` is dead
  code for KEM failures on that path; mismatches are filtered by the
  `computeSealedRecipientTag` comparison instead. Do not remove the catch:
  a caller-supplied `xwingDecapFn` can still throw and is caught. Add a
  comment stating the rejection signal is the tag check, so a future
  reader does not mistake the `catch` for the rejection path.

## R6 LOW — Record the X-Wing `ct_M` assumption explicitly

- **Fixes:** F4, G-X2
- **Justification:** the X-Wing combiner does not hash in the ML-KEM
  ciphertext (draft-10 §6); the chain inherits the draft's
  "ciphertext collision resistance" justification via @noble without
  stating it anywhere in-tree (C30, C40). Add a comment at the seal
  site (message-protocol.js:1569–1571, the X-Wing encapsulation inside
  `sealEnvelope`) and in the spec (§4.2) recording
  that the combiner omits `ct_M` by design per draft-10 §6 / ePrint
  2024/039, and re-assess if the draft's argument changes.

## R7 LOW — Zeroize `kem_seed` / `dk_bytes` on drop

- **Fixes:** F7, G-Z1
- **Justification:** the `(d, z)` seed is as sensitive as the
  decapsulation key (FIPS 203 §3.3), but payment.rs and keys.rs
  contain no `Zeroize` usage (C37); only unified_kdf.rs stores
  `scan_kem_seed` as `Zeroizing<[u8; 64]>`. Derive `ZeroizeOnDrop`
  (or an explicit `zeroize` on drop) for `ShieldedWallet`'s
  `kem_seed` and `dk_bytes` so the seed material does not linger in
  memory after the wallet struct is dropped.

## R8 INFORMATIONAL — Keep the KAT suite as a regression gate

- **Fixes:** F2, F8, G-C2
- **Justification:** the pack's pure-Python ML-KEM implementation
  matches all 240 ACVP cases (75 keyGen, 75 encapsulation, 30
  decapsulation, 60 key checks), including the 5 valid + 5
  implicitly-rejected decapsulation vectors per parameter set (C06,
  C11). Keep the committed ACVP vectors and the harness as a CI
  regression gate for the pack's model and the pinned call sites:
  any change to the ML-KEM dependency, the seal/scan call sites, or
  the parameter sets must re-run the 240 cases plus the 9 rejection
  trials and the 8 scan cases. This gate re-validates the Python model
  and the pinned sites statically; it does not execute a changed
  Rust/JS dependency, so a dependency change still needs its own
  behavioral test. Re-run the crate's
  dudect/ct_cm4 constant-time evidence in CI if the `fips203` version
  changes (G-C2).
