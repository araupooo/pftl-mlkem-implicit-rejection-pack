# Failure Modes — PFTL ML-KEM Implicit Rejection

Pinned source: postfiatl1v2 @ `e1bdf889`. There are 8 failure modes
(F1–F8). Each one names the standard or literature it comes from, the
pinned-code status, and the remediation that fixes it (see
`reports/remediation-guide.md`).

## F1 Decryption oracle (attacker learns success vs failure)

A chosen-ciphertext attacker submits crafted ciphertexts and observes
whether the receiver's behaviour differs. FIPS 203 §3.2/§6.3: implicit
rejection exists precisely so Decaps never signals failure; the reject
flag must be destroyed. The FO transform gives IND-CCA2 only if the
flag is unobservable. Hövelmanns & Kudinov (PQCrypto 2025 slides):
implicit rejection "hides the rejection branch", with proofs available
earlier and tighter than explicit rejection.

Pinned-code status: **mitigated at the KEM layer, inherited at the app
layer.** `try_decaps` returns `Ok` either way (fips203 ml_kem.rs:132
conditional select); `try_scan_output` returns the same `None` for a
rejected ciphertext, a wrong key, a wrong coin, or an AEAD-tag failure
(payment.rs:87–118). No branch distinguishes them. Harness evidence:
9/9 rejection trials return Kbar == J(z‖c'), and the scan model
returns `None` for every failure kind (8/8 scan cases pass).

Fixed by: R1 (add KEM-ciphertext-corruption coverage — the property has
no in-tree test today), R5 (SEALED try/catch dead code).

## F2 Timing oracle on the reject branch

The KEM must select `K'` vs `K̄` in constant time (`subtle` conditional
select, not `==` + branch). Same sources as F1.

Pinned-code status: **mitigated at the KEM layer** (`conditional_assign`,
`ct_ne` over the full ciphertext; the crate claims dudect/ct_cm4
verification, lib.rs:54–55). **Not claimed** for the surrounding scan
loop (early-return `None`s) — the loop's observable is "not my note",
and trial decryption is over public on-chain data, but that does not
make the private key's ownership/matching predicate public, and the
compiled build's side-channel behavior was not measured. The pack
scopes the constant-time claim to the KEM call, not the whole scan.

Fixed by: R8 (keep the KAT suite as a regression gate; re-run dudect/
ct_cm4 in CI if the crate version changes).

## F3 Static long-term keys (no rotation, no forward secrecy)

Long-term decapsulation keys decapsulate many attacker-chosen
ciphertexts; any rejection leak compounds into full key recovery.
RUSTSEC-2026-0290 (`pqc_kyber` AVX2 backend): a no-op `cmov` skipped
implicit rejection; invalid ciphertext returned a plaintext-dependent
key; full ML-KEM-768 secret-key recovery in 4,272 decapsulation
queries. "Any protocol reusing a Kyber key pair across decapsulations
(static or long-term KEM keys…) is exposed; ephemeral-only key shares
are not."

Pinned-code status: **exposed by design, protected only by F1/F2
holding.** Both chain uses are static long-term keys: shielded
`kem_seed` is deterministically derived from the wallet seed
(keys.rs:67) and X-Wing keys from master entropy
(message-protocol-v1.md §4.3). There is no key rotation for shielded
stealth keys. The pack's strongest testable claim is therefore:
"corrupted-ciphertext decapsulation returns the implicit-rejection key
and is indistinguishable" — verified in the pack's Python model
(`decaps_internal` against independently computed `SHAKE256(z‖c)`); the
Rust call sites were inspected statically, the chain code was never run.

Fixed by: R2 (rotate static stealth keys / forward secrecy).

## F4 Ciphertext malleability / re-encapsulation (and the `encaps_from_seed` misuse surface)

An attacker re-encapsulates a captured shared secret under a different
public key, or malleates `c` to a related `c'` with the same shared
secret. Signal PQXDH §4.12: "The Kyber KEM incorporates the KEM public
key into the generation of the shared secret, preventing this attack"
(via `G(m‖H(ek))` binding `m` to `ek`). X-Wing draft §6: omitting
`ct_M` from the combiner is justified only by ML-KEM's FO "ciphertext
collision resistance" (ePrint 2024/039).

Pinned-code status: **mitigated in site 1** by the FO binding (`K'`
derives from `G(m'‖H(ek))`) and by the AEAD layer binding `(ss,
ct_kem, coin)` under HMAC-SHA-384 with distinct labels
(payment.rs:123–140) plus `coin` as AEAD AAD — a re-encapsulated note
cannot open under a different coin. **Assumed, not re-proven, in site
2** (X-Wing combiner omits `ct_M`; the chain inherits the draft's
assumption via @noble). Separately, `seal_stealth_envelope` calls the
derandomized `encaps_from_seed(&m_seed)` (payment.rs:153) with a fresh
32-byte `m_seed` per seal; nothing in the API shape stops a future
caller from reusing `m_seed` across seals (same `m` ⇒ same `(K, c)`
for the same `ek`).

Fixed by: R4 (encaps_from_seed misuse surface), R6 (X-Wing `ct_M`
assumption).

## F5 Invalid public keys / modulus check untested in-tree

Encapsulating to a malformed `ek` (coefficients ≥ q) can produce
predictable or attacker-influenced shared secrets. FIPS 203 §7.2: ek
must pass the modulus check before Encaps; §7.3: dk hash check before
Decaps.

Pinned-code status: **mitigated by the crate (corrected 4 Dec 2026).**
`EncapsKey::try_from_bytes` DOES perform the modulus check —
`byte_decode(12)?` per block plus the `ensure!` range validation
(byte_fns.rs:107–108) — so a non-canonical ek is rejected with Err
(C36). An earlier version of this pack claimed the check was missing;
that reading stopped at byte_decode :103 and misread `let _ek_hat =
...?` as discarding the failure. The dk hash check IS performed
(`DecapsKey::try_from_bytes` verifies `H(ek)`), and
`try_scan_output` calls `DecapsKey::try_from_bytes` (payment.rs:94) and
`CipherText::try_from_bytes` (:95) and propagates failure as `None`. Go: `NewEncapsulationKey1024`/`NewDecapsulationKey1024`
return errors on invalid keys. X-Wing: @noble validates lengths;
invalid-length keys throw. Residual: no in-tree test asserts the seal
path rejects a non-canonical ek (the check exists in the crate,
untested in-tree). Severity LOW.

Fixed by: R3 (enforce the §7.2 modulus check on ek ingest).

## F6 Randomness failure (`m` reuse / bad RNG)

Same `m` for the same `ek` ⇒ same `(K, c)`; predictable `m` ⇒
predictable `K`. FIPS 203 §3.3: fresh random bytes per invocation from
an approved RBG of the required strength (256 bits for ML-KEM-1024).

Pinned-code status: **partially auditable, not provable from the code.**
`seal_stealth_envelope` draws `m_seed` from caller-supplied `RngCore`
(payment.rs:151–153); the prover/demo and the delivery tests use
  deterministically seeded ChaCha20Rng, and the wallet transaction path
  uses OsRng. The chain never audits the RNG's approval status
(C45 UNTESTABLE). The pack asserts the call shape (fresh 32-byte draw
per seal), not RBG approval.

Fixed by: R4 (the `encaps_from_seed` misuse surface — the same call
shape that draws `m_seed`). RBG approval itself is UNTESTABLE from
the tree and is recorded as such (C45).

## F7 Implicit-rejection value `z` leakage / seed handling

`z` (and the `(d,z)` seed) is as sensitive as the decapsulation key;
anyone with `z` can compute the rejection key for any `c` and
distinguish rejections. FIPS 203 §7.1/§3.3: the `(d, z)` seed "shall
be treated with the same safeguards as a decapsulation key";
intermediate values must be destroyed.

Pinned-code status: **seed is long-lived by design.** `kem_seed`
(64 bytes = `d‖z`) is derived deterministically from the 48-byte
wallet PQ seed and stored in `ShieldedWallet.kem_seed` (payment.rs:47)
and `scan_kem_seed` (unified_kdf.rs:275,313, `Zeroizing`). The `fips203`
crate zeroizes `SharedSecretKey` (`ZeroizeOnDrop`); the chain's wallet
structs do not zeroize `kem_seed`/`dk_bytes` on drop — verified by the
harness: payment.rs and keys.rs contain no `Zeroize` usage, while
unified_kdf.rs stores `scan_kem_seed` as `Zeroizing<[u8; 64]>`.

Fixed by: R7 (zeroize `kem_seed`/`dk_bytes` on drop).

## F8 Wrong parameter set / cross-parameter confusion

Decapsulating a 768 ct with a 1024 key or vice versa. FIPS 203 §7:
"the parameter set used in any particular invocation of ML-KEM.Encaps
or ML-KEM.Decaps [must match] the parameter set associated to the
provided inputs."

Pinned-code status: **structurally prevented.** Fixed-size types:
`ml_kem_1024::{EK_LEN, DK_LEN, CT_LEN}` and `wire.rs` constants (1568)
are compile-time; `try_from_bytes` enforces exact lengths. The two
sites use different parameter sets in different languages (Rust 1024
vs JS X-Wing 768) with no shared code path, so confusion would require
a deliberate cross-site misuse, not a runtime mix-up.

Fixed by: R8 (keep the KAT suite as a regression gate — the key-check
cases validate key well-formedness within each parameter set; they do not
test cross-parameter keys).
