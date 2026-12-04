# Gap Analysis — PFTL ML-KEM Implicit Rejection

Pinned source: postfiatl1v2 @ `e1bdf889`. There are 12 gaps (G-S1–G-S2,
G-K1–G-K3, G-C1–G-C2, G-Z1, G-X1–G-X2, G-D1, G-R1). A gap is a missing
test, a missing check, or a missing protocol layer — something the
pinned code does not have, stated with the evidence for its absence.

## Scan / delivery gaps

### G-S1 No KEM-ciphertext-corruption test in `delivery.rs`

`delivery.rs` flips exactly 1 byte — the last envelope byte, i.e. the
AEAD tail — and never flips a byte inside the 1568-byte KEM
ciphertext (harness: `src/delivery-corrupt` finds the flip at :33;
`src/delivery-no-kem-flip` finds 0 flips inside the KEM ciphertext).
No identified in-tree test flips a byte inside the KEM ciphertext of a
recipient-valid envelope, or asserts the returned rejection key directly:
the one property FIPS 203 §6.3 exists to guarantee is untested in that
exact form where it is deployed (the existing negative paths scan with a
wrong key or foreign ciphertexts, which exercises rejection indirectly). The pack's
harness runs the missing test instead (9/9 rejection trials, 8/8 scan
cases). Fixed by R1.

### G-S2 No KEM-ciphertext-corruption test in the Go verifier

The Go verifier's `wallet_test.go:66–85` asserts the same shapes as
Rust (valid opens; wrong opening rejected; wrong key rejected;
last-byte-corrupted envelope rejected) and has the same gap: no test
corrupts the KEM ciphertext portion specifically. The Go path is the
chain's own cross-check, so the gap is a second instance of G-S1 in
the verification tooling. Fixed by R1.

## Key-exchange / key-management gaps

### G-K1 No key-exchange protocol identified in the inventoried trees

No general key-exchange layer was identified in the inventoried trees — no session
establishment, no forward-secret ratchet, no transport KEM found by the documented search. Its two
ML-KEM uses are both one-way, static-key, per-message/note
encapsulations. The harness key-exchange inventory classifies all 10
X25519/ECDH hits (3 X-Wing internal, 6 Monero EcdhInfo, 1 Ed25519
point handling) and finds 0 Diffie-Hellman calls. Fixed by R2 (or by
an explicit statement that static-key stealth receive is the intended
terminal state).

### G-K2 No key rotation for shielded stealth keys

`kem_seed` is derived deterministically from the wallet seed
(keys.rs:67) and never rotated: the same `(d, z)` every time a wallet
is restored. A compromised stealth key stays valid for the wallet's
lifetime, and every note ever sealed to it stays readable. Fixed by R2.

### G-K3 No forward secrecy

Because the keys are static and long-term (G-K2), a future compromise
of `kem_seed`/`dk_bytes` decrypts every past note, not just future
ones. No session/ratchet design was found in the inventoried trees to
bound the exposure window. Fixed by R2.

## Crate / conformance gaps

### G-C1 No in-tree test asserts the §7.2 modulus check on the seal path

`fips203` 0.4.3 `EncapsKey::try_from_bytes` DOES perform the modulus
check (C36): `byte_decode(12)?` per block plus the `ensure!` range
validation (byte_fns.rs:107–108), so a non-canonical ek is rejected
with Err — the chain's `seal_stealth_envelope` inherits the check
(payment.rs:149–151). But no in-tree test feeds a non-canonical ek to
seal, so a future crate change that silently dropped the check would
not be caught in-tree. (An earlier version of this pack listed this
as "the crate skips the check"; that was wrong — see C36.) Severity
LOW. Fixed by R3.

### G-C2 The crate's constant-time claim is not independently re-verified

The crate claims dudect/ct_cm4 verification (lib.rs:54–55). No timing
measurement was run here, and none may be run on the checkout under
the execution-risk notice. The pack records the claim as SECONDARY
(C34) and scopes it to the KEM call, not the whole scan loop. Fixed
by R8 (re-run dudect/ct_cm4 in CI if the crate version changes).

## Zeroization gap

### G-Z1 No zeroization of `kem_seed` / `dk_bytes` on drop

payment.rs and keys.rs contain no `Zeroize` usage; `ShieldedWallet`
derives `Clone` only and does not zeroize `kem_seed`/`dk_bytes` on
drop. Only unified_kdf.rs stores `scan_kem_seed` as
`Zeroizing<[u8; 64]>`. The `(d, z)` seed is as sensitive as the
decapsulation key (FIPS 203 §3.3), so the seed material lingers in
memory after the wallet struct is dropped. Fixed by R7.

## X-Wing gaps

### G-X1 The SEALED scanner's try/catch is dead code for KEM failures on the default path

message-protocol.js:1758–1781 wraps `decapWrap` in try/catch, but
ML-KEM decapsulation of a correctly-sized invalid ciphertext on the
default @noble path does not throw — it returns a different shared
secret. Mismatches are filtered by the `computeSealedRecipientTag`
comparison instead, so the `catch` never fires for KEM failures on that
path. A caller-supplied `xwingDecapFn` can still throw and is caught.
The code suggests the author expected explicit rejection; the actual
rejection signal is the tag check. Fixed by R5.

### G-X2 The X-Wing combiner does not bind the ML-KEM ciphertext

The combiner is `SHA3-256(label ‖ ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖
pk_X25519)`; `ct_M` is deliberately not hashed in (draft-10 §6). The
combiner's omission of `ct_M` relies on the draft's cited X-Wing security
argument (ML-KEM's FO "ciphertext collision resistance", ePrint 2024/039);
that argument and the dependency implementation were not independently
evaluated here, and no related-secret attack is demonstrated. The chain
inherits the assumption wholesale via @noble. Fixed by R6 (record the assumption
explicitly; re-assess if the draft's argument changes).

## Deployment / process gaps

### G-D1 Live-devnet exercise of `try_scan_output` unverified

Whether the live devnet/testnet has ever exercised `try_scan_output`
against real on-chain envelopes (vs test fixtures) could not be
verified from the tree (C44 UNTESTABLE). The in-tree evidence is the
prover demo plus the wallet tests. The harness models `try_scan_output`
in pure Python instead of running the chain code. Fixed by R1 (the
same test coverage, run against the live path when a devnet exercise
is possible).

### G-R1 RNG approval unverified

The `RngCore` feeding `seal_stealth_envelope` (`m_seed`) and
`ShieldedWallet::from_seed` is deterministically seeded ChaCha20Rng in
the prover/demo and in the delivery tests, and OsRng on the wallet
transaction path; the chain never audits the RNG's approval status
(C45 UNTESTABLE). FIPS 203 §3.3 requires an approved RBG of the
required strength (256 bits for ML-KEM-1024). The pack asserts the
call shape (fresh 32-byte draw per seal), not RBG approval. Fixed by
R4 (the `encaps_from_seed` call shape) for the misuse surface; RBG
approval itself needs an audit outside this pack.
