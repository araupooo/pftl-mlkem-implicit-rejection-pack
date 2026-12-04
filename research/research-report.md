# ML-KEM Implicit-Rejection Research — postfiatl1v2 @ e1bdf889

Research-first report for the PFTL ML-KEM implicit-rejection evidence
pack. Pinned source: postfiatl1v2 @
`e1bdf889ee4fca04b5008b5d180a9f40c409411d` ("Orchard: fix two
under-constrained circuit gates, behind an activation height (swap v5,
private egress v3) (#497)"). Date: 4 Dec 2026.

Harness outcome (the numbers this report is checked against):
141 harness checks PASSED (0 failed, 0 skipped); all 56 audit
self-tests PASSED; all 8 mutation tests DETECTED; 240 ACVP KAT cases
match (75 keyGen, 75 encapsulation, 30 decapsulation, 60 key checks);
9/9 corrupted-ciphertext rejection trials return Kbar == J(z‖c');
8/8 chain-level scan cases pass. The harness is stdlib-only Python
(`audit/run_audit.py`); it reads the pinned checkout as text and never
runs, builds, or imports chain code.

Two corrections to the pre-build research note are recorded here,
because the harness disproved them:
1. The pre-build note claimed `fips203` 0.4.3 `EncapsKey::try_from_bytes`
   performs the FIPS 203 §7.2 modulus check. It does not: the crate's
   `try_from_bytes` calls `byte_decode(12, ...)` and discards the
   result; `byte_decode` masks 12-bit values and stores them with no
   modular reduction and no range check, and there is no ByteEncode12
   re-check. A non-canonical ek (a 12-bit coefficient >= 3329) is
   accepted by the crate. The dk hash check IS performed. See §2d.
2. The pre-build note said ACVP `encapDecap` vectors test only valid
   encaps/decaps. The decapsulation VAL groups in fact mix 5 valid
   vectors with 5 implicitly-rejected ones per parameter set: the
   rejected vectors are valid encapsulations with exactly one bit
   flipped in the last byte, and their expected k is J(z‖c'). See §6.

## 0. Pinned source

- **Pin:** postfiatl1v2 @ `e1bdf889ee4fca04b5008b5d180a9f40c409411d`
  ("Orchard: fix two under-constrained circuit gates, behind an activation height
  (swap v5, private egress v3) (#497)"). Verified by the harness reading
  `.git/HEAD` as plain text (`pin/head`).
- **Checkout:** `/tmp/pftl1v2` (507 MB). All file:line citations below were verified
  with `grep -n` on this checkout, never from memory or a browser fetch.
- **Delta from ee0d559 (pin of the ML-DSA and governance packs):** one commit (#497).
  Per the commit message, it fixes two under-constrained Orchard circuit gates
  behind an activation height (swap v5, private egress v3). Local corroboration:
  the only "private egress v3" marker in the tree is
  `crates/privacy_orchard/src/asset_orchard_circuit_tests.rs:2628`
  (`TODO_PRIVATE_EGRESS_V3_RUNTIME_PINNED_VK_FINGERPRINT`); no ML-KEM symbol
  occurs anywhere under `crates/privacy_orchard/`, `crates/consensus_cobalt/`,
  `crates/network/`, `crates/crypto_provider/` or `programs/`
  (verified: the harness `src/no-mlkem-consensus` check greps
  `crates/consensus_cobalt/`, `crates/network/`,
  `crates/crypto_provider/` and `programs/` and finds 0 hits; a separate
  search of `crates/privacy_orchard/` with the same symbol pattern also
  found 0 hits). [ANALISIS] The delta is therefore almost certainly
  ML-KEM-neutral — but the file-level diff itself was **not** independently
  verified: the GitHub compare API returned HTTP 403 for this checkout's egress
  IP and was not retried.
- **Compliance:** checkout read as text only (grep/read). No git commands inside
  it, nothing executed/built/imported, no files copied out.

## 1. ML-KEM inventory — YES, the chain uses ML-KEM (two live uses, both off-consensus)

[FAKTA] ML-KEM is used in exactly two subsystems. There is **no** ML-KEM in
consensus, networking, validator authentication, RPC, or transaction signing.
Those layers use ML-DSA-65 signatures only. The harness `src/no-mlkem-consensus`
check greps `crates/consensus_cobalt`, `crates/network`,
`crates/crypto_provider`, `programs` for ML-KEM/Kyber symbols and finds 0 hits.

| # | Site | Param set | Crate / impl | What it protects | Files |
|---|------|-----------|--------------|-------------------|-------|
| 1 | Shielded-payment stealth receive ("Peel-Binius-Shielded", PFSH02/03) | **ML-KEM-1024** | Rust `fips203` 0.4.3 (crates.io) | One-way per-note stealth envelope: sender encapsulates a fresh shared secret to the recipient's long-term encapsulation key; the secret seeds AES-256-GCM that encrypts `(value, r_blind)`; the coin commitment is the AAD | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs`, `src/wire.rs`; `crates/privacy_binius_wallet/src/{keys,wallet}.rs`; `crates/types/src/pq_address.rs`; `crates/wallet_wasm/src/{lib,unified_kdf}.rs`; `tools/pft-binius-shielded-pq/go-verifier/cmd/delivery/main.go` |
| 2 | Canonical Message Protocol v1 (wallet-proxy / wallet messaging envelopes) | **ML-KEM-768 inside X-Wing** (`ml_kem768_x25519`) | JS `@noble/post-quantum` 0.7.1 (`hybrid.ml_kem768_x25519`) | Per-recipient wrap of a fresh 32-byte CEK (HKDF-SHA256 → XChaCha20-Poly1305) for PRIVATE/SEALED envelopes | `wallet-proxy/message-protocol.js`, `wallet-proxy/package.json:10`; `docs/specs/message-protocol-v1.md` §4.2–4.3; `proto/postfiat/message/v1/message.proto` (`XWingEncryptionHeader`, `RecipientWrap`) |

Dependency pins [FAKTA]:
- `tools/pft-binius-shielded-pq/rust-prover/Cargo.toml:23` — `fips203 = { version = "0.4.3", optional = true }`;
  workspace `Cargo.lock:1460` — `fips203` 0.4.3, crates.io, checksum
  `c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280`
  (deps: `rand_core 0.6.4`, `sha3 0.10.9`, `subtle`, `zeroize`).
  The fips203 0.4.3 tarball fetched from crates.io has SHA-256
  `c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280`,
  which matches the workspace Cargo.lock:1460 checksum exactly.
  The workspace `Cargo.toml` itself does **not** list `fips203` — only the
  shielded-prover sub-crate depends on it. No `ml-kem`, `pqcrypto`, or `liboqs`
  dependency exists anywhere in the tree (verified by Cargo.toml/Cargo.lock grep).
- `wallet-proxy/package.json:10` — `"@noble/post-quantum": "0.7.1"`.
- `third_party/` vendors only `fips204` and `halo2_proofs` — `fips203` is **not**
  vendored; it comes from crates.io.

Searches run (whole-tree, excluding `target/`):
- `grep -riIn -E 'ml[-_ ]?kem|MLKEM|ML-KEM|kyber|KYBER'` over `*.rs *.toml *.md *.py *.ts *.js *.go *.c *.h *.json` —
  hits only in: `tools/pft-binius-shielded-pq/`, `wallet-proxy/`, `wallet-web/`,
  `wallet-extension/` (generated wasm bindings), `crates/wallet_wasm/`,
  `crates/types/`, `crates/privacy_binius_wallet/`, `crates/node/` (one comment),
  `docs/`, `big_milestone/feedback/`.
- `grep -rnE 'try_decaps|decaps|encaps'` over `crates/ tools/ programs/ wallet-proxy/` — 12 matching lines across 5 files. Classified: the implementation sites are `payment.rs` (Rust: `try_decaps` at :96, `encaps_from_seed` at :153) and `message-protocol.js` (JS X-Wing calls); `wallet-proxy/test_message_protocol.js` (tests exercising trial-decapsulation); a doc comment plus an error string in `crates/wallet_wasm/src/lib.rs` (:1070, :1084 — a mention, no KEM call); and a doc mention in `crates/privacy_binius_wallet/README.md:55`.
- `grep -rnE 'fips203|ml_kem'` over `crates/ tools/ programs/ wallet-proxy/ Cargo.toml Cargo.lock` — 18 matching lines across 7 files. Classified: the dependency declarations are `tools/pft-binius-shielded-pq/rust-prover/Cargo.toml` (:9, :23), `tools/pft-binius-shielded-pq/rust-prover/Cargo.lock` (fips203 entry) and the workspace `Cargo.lock` entry (:1460); the use-sites are `payment.rs` (`fips203` imports), `go-verifier/cmd/delivery/main.go:124` (error string), `message-protocol.js` (:6, :172) and `wallet-proxy/test_message_protocol.js:4`.

### 1a. Site 1 detail — shielded payments (the primary decapsulation site)

Key generation [FAKTA] — `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:66`:
```rust
let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(d, z);
```
with `d = kem_seed[0..32]`, `z = kem_seed[32..64]` (payment.rs:64–65). The 64-byte
`kem_seed` is itself deterministically derived from the wallet's 48-byte PQ seed
via HMAC-SHA384 expand with label `postfiat/pq-wallet/v1/kem`
(`crates/privacy_binius_wallet/src/keys.rs:67`; `crates/wallet_wasm/src/unified_kdf.rs:313`
derives the same `scan_kem_seed` byte-for-byte identically). [ANALISIS] Keys are
therefore **static, long-term, deterministic** stealth keys — the same `(d, z)`
every time a wallet is restored. Static-key reuse is exactly the setting where
implicit rejection carries the IND-CCA2 security (see §4).

Sizes [FAKTA] — payment.rs:32–33 `KEM_EK_BYTES = ml_kem_1024::EK_LEN`,
`KEM_DK_BYTES = ml_kem_1024::DK_LEN`; `src/wire.rs:27` `KEM_CT_BYTES = 1568`;
`wire.rs:28–30` `NOTE_PT_BYTES = 86`, `NOTE_CT_BYTES = 102`, `ENV_BYTES = 1670`.
These match FIPS 203 Table 3 for ML-KEM-1024 (EK 1568, DK 3168, CT 1568, SSK 32).
The harness `tables/sizes-024` and `tables/params-024` checks confirm the
implementation tables against FIPS 203 Tables 2–3 for all three parameter sets.

Encapsulation [FAKTA] — payment.rs:149–153 (`seal_stealth_envelope`):
```rust
let ek = ml_kem_1024::EncapsKey::try_from_bytes(*recipient_ek)
    .map_err(|e| format!("invalid ML-KEM-1024 encaps key: {e}"))?;
let mut m_seed = [0u8; 32];
rng.fill_bytes(&mut m_seed);
let (ss, ct) = ek.encaps_from_seed(&m_seed);
```
[ANALISIS] `encaps_from_seed` is the **derandomized internal** Encaps (FIPS 203
Alg 17, `ML-KEM.Encaps_internal`) exposed as a public API by the `fips203`
crate. FIPS 203 §3.3 says internal functions "should not be made available to
applications other than for testing purposes" and that randomness "shall be
performed by the cryptographic module". Here the caller draws `m_seed` from its
own `RngCore` and passes it in. With a fresh, uniformly random `m_seed` per seal
the output is equivalent to `ML-KEM.Encaps`; the risk is API-shape, not output:
a caller could reuse `m_seed` across seals (same `m` ⇒ same `(K, c)` for the
same `ek`), and the compiler cannot prevent it. No reuse was found in-tree
(the only caller passes a fresh RNG draw each time), but the pack records
it as a misuse surface (failure mode F4). Note also the `ek` input check:
`try_from_bytes` does **not** perform the FIPS 203 §7.2 modulus check — see §2d.

Address encoding [FAKTA] — the 1568-byte `ek` is published inside the PQ address:
`crates/types/src/pq_address.rs:17` `encode(network, owner: &[u8; 48], kem: &[u8; 1568])`;
`crates/wallet_wasm/src/lib.rs:1070–1084` `pq_encode_address` (rejects a wrong-length
ek with "invalid encapsulation key"). The node stores envelopes opaquely:
`crates/node/src/pq_pool_state.rs:66` ("The two ML-KEM envelopes precede
spend_auth0/1 and proof_len") — the node never decapsulates.

### 1b. Site 2 detail — X-Wing message envelopes

[FAKTA] `wallet-proxy/message-protocol.js:27–28`:
```js
const XWING_PUBKEY_BYTES = 1216; // 1184B ML-KEM-768 ek || 32B X25519 pk
const XWING_CIPHERTEXT_BYTES = 1120; // 1088B ML-KEM-768 ct || 32B X25519 epk
```
Key generation: `generateRotatableXWingKeypair` (message-protocol.js:1430);
sealing per §4.2 of `docs/specs/message-protocol-v1.md:226–258` (fresh CEK →
X-Wing encaps → HKDF-SHA256 KEK with `info = "postfiat-l1-v2/xwing-wrap/v1\0" ||
recipient_key_id` → XChaCha20-Poly1305 wrap). Key bootstrap is deterministic
HKDF-SHA256 from wallet master entropy (`docs/specs/message-protocol-v1.md:263–272`,
§4.3) — again static long-term keys. The "rotatable" name refers to key epochs
(`key_epoch`, `MessageKeyBinding`), not per-message ephemerality.
Decapsulation is at message-protocol.js:1742–1745 (see §2c).

## 2. Decapsulation and implicit rejection — the central findings

### 2a. Shielded payments: `try_scan_output` (Rust)

[FAKTA] `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:87–118`
(`try_scan_output`; decapsulation at :96 `dk.try_decaps(&ct)`):
```rust
pub fn try_scan_output(
    &self,
    coin: &[u8; COIN_BYTES],
    env: &[u8; ENV_BYTES],
) -> Option<(u64, [u8; BLIND_SECRET_BYTES])> {
    let ct_bytes: [u8; KEM_CT_BYTES] = env[..KEM_CT_BYTES].try_into().ok()?;
    let ct_aead = &env[KEM_CT_BYTES..];
    let dk = ml_kem_1024::DecapsKey::try_from_bytes(self.dk_bytes).ok()?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_bytes).ok()?;
    let ss = dk.try_decaps(&ct).ok()?.into_bytes();
    let (key, nonce) = derive_aead_key_nonce(&ss, &ct_bytes, coin);
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce),
                 Payload { msg: ct_aead, aad: coin.as_slice() })
        .ok()?;
    if pt.len() != NOTE_PT_BYTES { return None; }
    let value = u64::from_le_bytes(pt[0..8].try_into().ok()?);
    let mut r_blind = [0u8; BLIND_SECRET_BYTES];
    r_blind.copy_from_slice(&pt[8..NOTE_PT_BYTES]);
    if &coin_commit(&self.addr, value, &r_blind) != coin { return None; }
    Some((value, r_blind))
}
```

**The implicit-rejection path, step by step:**

1. **Decapsulation itself never signals failure.** `dk.try_decaps(&ct)` is the
   `fips203` 0.4.3 implementation of FIPS 203 Alg 21. In the crate source
   (verified excerpts in `audit/fixtures/fips203-0.4.3-excerpts.txt`,
   `src/ml_kem.rs:100–135`):
   ```rust
   let k_bar = j(z.try_into().unwrap(), ct);            // J(z||c) = SHAKE256(z||c, 256)
   // ... re-encrypt m' -> c' ...
   k_prime.conditional_assign(&k_bar, ct.ct_ne(&c_prime)); // constant-time select
   ```
   On re-encryption mismatch (`c' ≠ c`) the returned key is
   `K̄ = J(z‖c) = SHAKE256(z‖c, 256)` (`helpers.rs:188–196`, `fn j`),
   selected with `subtle::conditional_assign` — no branch, no error. `Err` is
   returned only for internal K-PKE errors, which cannot occur for well-formed
   fixed-length inputs. The crate's own doc comment (ml_kem.rs:233–236) says:
   "Implements implicit rejection for invalid ciphertexts."
2. **The caller collapses every failure to the same `None`.** payment.rs:96
   `.ok()?` converts a (practically unreachable) `Err` into `None`; but the
   implicit-rejection key flows through as an ordinary 32-byte `ss` into
   `derive_aead_key_nonce` (payment.rs:123–140), which binds it with
   HMAC-SHA-384 under labels `PFT-SH-KEM-KEY-V2` / `PFT-SH-KEM-NONCE-V2` over
   `(ss, ct_kem, coin)`. The AES-256-GCM decrypt (payment.rs:100–107) then fails
   its tag check with overwhelming probability, and the function returns `None`
   — **byte-identical in outcome to** a wrong key, a non-matching coin, a
   corrupted AEAD tail, or a valid decapsulation of someone else's note.
   No log, no error string, no boolean distinguishes "ML-KEM rejected this
   ciphertext" from "not my note". [ANALISIS] This is exactly the behaviour
   FIPS 203 §6.3 demands (the reject flag "shall be destroyed prior to
   ML-KEM.Decaps_internal terminating… returning the value of the flag as an
   output in any form is not permitted"). The KEM implements implicit
   rejection by selecting Kbar and returning no reject flag; the AEAD
   authentication is a subsequent application-level check, not what
   implements the KEM's flag non-exposure requirement.
3. **Timing:** the rejection selection uses constant-time primitives
   (`conditional_assign` over the full ciphertext; crate lib.rs:54–55 claims
   "confirmed as constant-time (outside of rho) via manual inspection,
   ./fips203/dudect and ./fips203/ct_cm4"). [ANALISIS] The *scanning loop* is
   not constant-time across outputs — it early-returns `None` at the first
   failing check — and the compiled build and surrounding scanner's
   side-channel behavior were not measured; uniform return values do not
   establish timing indistinguishability. The pack scopes the constant-time
   claim to the KEM call, not the whole scan, and claims the crate's
   broader constant-time verification only as the crate's own claim (G-C2).
4. **Who calls it in production code:** `crates/privacy_binius_wallet/src/wallet.rs:393`
   (wallet rescan: `if let Some((value, blind)) = k.try_scan_output(&coin, &envelope)`)
   and test/rehearsal code `crates/node/src/tests/pq_payment_accounting.rs:299`,
   `crates/node/src/main_parts/tests/pq_payment_rehearsal_tests.rs:36`, plus the
   prover demo `tools/pft-binius-shielded-pq/rust-prover/src/main.rs:156,159,229,234,291`.
   The consensus/node verification path (`LedgerState::verify_tx`) never calls it.
5. **Existing negative tests (ready-made harness evidence):**
   `crates/privacy_binius_wallet/tests/delivery.rs:33–37`:
   ```rust
   *corrupt.last_mut().unwrap() ^= 1;                    // last byte flipped
   assert!(wallet.try_scan_output(&coin, &valid) == Some((123, [7; 78])));
   assert!(wallet.try_scan_output(&coin, &false_opening).is_none());
   assert!(wallet.try_scan_output(&coin, &corrupt).is_none());   // last byte flipped
   assert!(wrong.try_scan_output(&coin, &valid).is_none());      // wrong key
   ```
   and `scan_a_page_of_nonmatching_outputs_on_one_key` (delivery.rs:40–57):
   256 foreign outputs × 16 passes = 4096 non-matching trials, all `None`.
   [ANALISIS] Note the gap: `corrupt` flips the **last byte of the envelope**,
   i.e. the AEAD tail, not the KEM ciphertext. No identified in-tree test flips a byte
   **inside the 1568-byte KEM ciphertext** and asserts `None` — that is the
   precise implicit-rejection test the pack's harness models instead: the
   harness models the full `try_scan_output` (fixed deterministic seeds,
   value 123 mirroring delivery.rs) and shows a KEM-ciphertext-corrupted
   envelope returns `None` at bytes 0, 700 and 1567, with the corrupted
   decapsulation demonstrably returning `K̄ = J(z‖c') ≠ K` at the KEM layer
   (9/9 rejection trials; 8/8 scan cases).

### 2b. Go cross-check verifier: same semantics, explicit in docs

[FAKTA] `tools/pft-binius-shielded-pq/go-verifier/cmd/delivery/main.go:53–58`
(`tryOpen`):
```go
ctKem := env[:1568]
ss, err := dk.Decapsulate(ctKem)
if err != nil { return 0, nil, false }
```
Go stdlib `crypto/mlkem` (pkg.go.dev/crypto/mlkem, verified live):
"Decapsulate generates a shared key… If the ciphertext is not the correct
length, Decapsulate returns an error. A ciphertext that is the correct length
but otherwise invalid will not return an error; instead, it will produce a
shared key that does not match the sender's, according to FIPS 203."
The Go scanner then fails at the AES-GCM `Open` or the coin-commitment check
(main.go:69–78) and returns `false` — same indistinguishability as Rust.
`wallet_test.go:66–85` asserts: valid opens; `bad` (wrong opening) rejected;
wrong key rejected; last-byte-corrupted envelope rejected. Same gap as Rust:
no test corrupts the KEM ciphertext portion specifically. The Go verifier
also cross-checks the Rust EK (main.go:124, "Go stdlib FIPS-203 ML-KEM-1024
EK mismatch with Rust fips203") — an existing, runnable two-implementation
agreement check.

### 2c. X-Wing envelopes: decapsulation failure is invisible by construction

[FAKTA] `wallet-proxy/message-protocol.js:1742–1745`:
```js
const decapWrap = async (ct) =>
  xwingDecapFn
    ? asBuf(await xwingDecapFn(ct))
    : Buffer.from(xwing.decapsulate(ct, asBuf(recipientXWingSecretKey)));
```
`@noble/post-quantum` documents (jsr.io/@noble/post-quantum, verified live):
"Instead of throwing an error when the ciphertext is encrypted by a different
pubkey, `decapsulate` will simply return a different shared secret" — and its
worked example shows `ml_kem768.decapsulate(cipherText, malloryKeys.secretKey)`
returning "No error!" with a different key. The X-Wing draft
(`draft-connolly-cfrg-xwing-kem-10`, verified live) defines the combiner as
`ss = SHA3-256(label ‖ ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519)` and
deliberately does **not** hash in the ML-KEM ciphertext (§6 of the draft).
Consequences for this codebase:
- In `openEnvelope`, a wrong/corrupted ML-KEM component yields a wrong
  `sharedSecret` → wrong KEK → XChaCha20-Poly1305 unwrap fails → throw
  `MessageProtocolError` (message-protocol.js:1790s, CEK unwrap). The caller
  learns only "envelope did not open", never which component failed.
- In SEALED mode (message-protocol.js:1758–1781) the scanner trial-decapsulates
  every wrap and catches decaps errors (`try { ss = await decapWrap(...) }
  catch { continue; }`) — but since ML-KEM decapsulation does not throw on
  invalid ciphertexts, the `catch` is effectively dead code for KEM failures;
  mismatches are filtered by the `computeSealedRecipientTag` comparison instead.
  [ANALISIS] Worth one claim row: the try/catch suggests the author expected
  explicit rejection; the actual rejection signal is the tag check.
- **Cross-component subtlety:** because the X-Wing combiner does not bind the
  ML-KEM ciphertext, the omission relies on the draft's cited security
  argument (ML-KEM's "ciphertext collision resistance" from the FO transform,
  draft §6; ePrint 2024/039). That argument and the dependency implementation
  were not independently evaluated here, and no related-secret attack is
  demonstrated. The chain inherits this assumption wholesale via @noble. The
  pack records it as a stated assumption, not re-proven.

### 2d. CORRECTED (twice): the crate DOES perform the §7.2 modulus check

[FAKTA] The pre-build research note claimed `fips203` 0.4.3
`EncapsKey::try_from_bytes` performs the FIPS 203 §7.2 modulus check. The
first harness version then claimed the opposite — that the crate skips
the check — and the pack shipped that claim as C36/G-C1/R3. The second
pre-publish review (Hermes, 4 Dec 2026) showed the first harness version
was wrong, twice over: it stopped reading `byte_decode` at
`src/byte_fns.rs:103`, just before the trailing range validation at
:107–108 (`ensure!(integers_f.iter().all(|e| e.get_u32() < m), "Alg 6:
integers out of range")`, with `m = q` for d=12), and it misread
`let _ek_hat = byte_decode(12, ...)?` (lib.rs:246) as "discards the
result" — the decoded *value* is discarded, but the *error* propagates
via `?`. The code even states the intent in its own comment (lib.rs:241–244,
"Validation per pg 36 #2 ... the integers encoded in the public key are
in the valid range [0, q − 1]"). Verified excerpts in
`audit/fixtures/fips203-0.4.3-excerpts.txt` (excerpt 5: lib.rs:240–280;
excerpt 6: byte_fns.rs:73–110, now including the validation).

The corrected finding: the crate DOES perform the modulus check. A
non-canonical ek (a 12-bit coefficient ≥ 3329) is REJECTED with Err by
`EncapsKey::try_from_bytes`, and the pack's own `ek_valid` (§7.2 check)
agrees (`crate/noncanonical-ek-rejected`,
`crate/noncanonical-ek-spec-rejects`). The dk hash check IS performed
(`lib.rs:258–280`, `h(ek)` compared against the stored hash;
`crate/dk-hash-check`).

Consequence: there is no crate conformance gap here. The chain's
`seal_stealth_envelope` (payment.rs:149–151) inherits the check, not a
gap. What is missing is an in-tree test asserting the seal path rejects
a non-canonical ek (G-C1, test-coverage gap, LOW). Remediation R3 (add
an in-tree test asserting seal rejects a non-canonical ek) covers it.

## 3. FIPS 203 conformance anchors

Source: NIST FIPS 203, published 13 Aug 2024, DOI 10.6028/NIST.FIPS.203
(fetched live from https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf;
SHA-256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac`).

- **§6.3 / Algorithm 18 — `ML-KEM.Decaps_internal(dk, c)`** (the implicit-rejection
  algorithm). Steps: parse `dk` into `dkPKE`, `ekPKE`, `h = H(ek)`, `z` (the
  32-byte implicit-rejection value, `dk[768k+64 : 768k+96]`); `m' ← K-PKE.Decrypt`;
  `(K', r') ← G(m'‖h)` with `G = SHA3-512` (§4.1); `K̄ ← J(z‖c)` with
  `J = SHAKE256(·, 256)` (§4.1, eq. 4.4); `c' ← K-PKE.Encrypt(ekPKE, m', r')`;
  `if c ≠ c' then K' ← K̄`; `return K'`. Informal text (§6.3): "If it does not
  [match], the algorithm performs an 'implicit rejection': the value of K' is
  changed to a hash of c together with the random value z stored in the ML-KEM
  secret key." And: "The 'implicit reject' flag computed in step 9… is a secret
  piece of intermediate data… this flag shall be destroyed prior to
  ML-KEM.Decaps_internal terminating. In particular, returning the value of the
  flag as an output in any form is not permitted."
- **§7.3 / Algorithm 21 — `ML-KEM.Decaps(dk, c)`**: thin wrapper over
  Decaps_internal; always outputs a 32-byte shared secret; **never explicitly
  fails** for well-formed inputs. Input checks (mandatory, §7.3): ciphertext
  length `32(du·k+dv)`; dk length `768k+96`; hash check `H(dk[384k : 768k+32]) ==
  dk[768k+32 : 768k+64]`. "Ciphertext checking shall be performed with every
  execution of ML-KEM.Decaps."
- **§7.2 / Algorithm 20 — `ML-KEM.Encaps(ek)`**: ek type check (length
  `384k+32`) + modulus check `ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]`;
  "ML-KEM.Encaps shall not be run with an encapsulation key that has not been
  checked as above."
- **§7.1 / Algorithm 19 — `ML-KEM.KeyGen()`**: draws `d, z ←$ 𝔹32`. The seed
  `(d, z)` "can be stored for later expansion using ML-KEM.KeyGen_internal" and
  "shall be treated with the same safeguards as a decapsulation key" (FIPS 203 §3.3, which states the retention rule).
- **§3.2 — decapsulation failures**: "Provided that all inputs are well-formed
  and randomness generation is successful, the key establishment procedure of
  ML-KEM will never explicitly fail… The event that K' ≠ K under these
  conditions is called a decapsulation failure." Table 1 failure rates:
  ML-KEM-512 `2^-138.8`, ML-KEM-768 `2^-164.8`, ML-KEM-1024 `2^-174.8`.
- **§3.3 — implementation requirements** (checklist for the pack): K-PKE shall
  not be used standalone; internal functions should not be exposed to
  applications except for testing; randomness via an approved RBG with strength
  ≥128/192/256 bits for 512/768/1024; input checking before Encaps/Decaps;
  destruction of intermediate values (only the designated output retained);
  no floating-point arithmetic; approved usage of the shared secret (SP 800-108
  / SP 800-56C for further derivation); combined-KEM caution (a hybrid
  containing ML-KEM "might not meet IND-CCA2 security" — assess it; see
  SP 800-227).
- **§8, Tables 2–3**: parameters — ML-KEM-1024: `k=4, η1=2, η2=2, du=11, dv=5`,
  RBG strength 256 bits, category 5; sizes: EK 1568 / DK 3168 / CT 1568 / SSK 32.
  ML-KEM-768: `k=3, η1=2, η2=2, du=10, dv=4`, RBG 192 bits, category 3;
  EK 1184 / DK 2400 / CT 1088 / SSK 32. ML-KEM-512: EK 800 / DK 1632 / CT 768.
  "NIST recommends using ML-KEM-768 as the default parameter set."

## 4. Failure modes

| # | Failure mode | What the standard/literature says | Pinned-code status |
|---|--------------|-----------------------------------|--------------------|
| F1 | **Attacker learns success vs failure (decryption oracle).** Chosen-ciphertext attacker submits crafted `c`, observes whether the receiver's behaviour differs. | FIPS 203 §3.2/§6.3: implicit rejection exists precisely so Decaps never signals failure; the reject flag must be destroyed. The FO transform gives IND-CCA2 only if the flag is unobservable. Hövelmanns & Kudinov, "Treating dishonest ciphertexts in post-quantum KEMs – explicit vs. implicit rejection in the FO transform" (PQCrypto 2025 slides, https://pqcrypto2025.iis.sinica.edu.tw/slides/27.pdf): implicit rejection "hides the rejection branch", proofs available earlier and tighter than explicit rejection. | **Mitigated at the KEM layer, inherited at the app layer.** `try_decaps` returns `Ok` either way (fips203 ml_kem.rs:132 conditional select); `try_scan_output` returns the same `None` for rejected ct, wrong key, wrong coin, or AEAD-tag failure (payment.rs:87–118). No branch distinguishes them. Harness: 9/9 rejection trials return Kbar == J(z‖c'), and the scan model returns `None` for every failure kind. |
| F2 | **Timing oracle on the reject branch.** | Same sources; implementations must select `K'` vs `K̄` in constant time (`subtle` conditional select, not `==` + branch). | **Mitigated at the KEM layer** (`conditional_assign`, `ct_ne` over full ct; crate claims dudect/ct_cm4 verification, lib.rs:54–55). **Not claimed** for the surrounding scan loop (early-return `None`s) — but the loop's observable is only "not my note", and trial decryption is over public on-chain data. Pack scopes the constant-time claim to the KEM call, not the whole scan. |
| F3 | **Key reuse / static keys.** Long-term decapsulation keys decapsulate many attacker-chosen ciphertexts; any rejection leak compounds into full key recovery. | RUSTSEC-2026-0290 (`pqc_kyber` AVX2 backend, https://www.ox.security/ox-radar/cve/RUSTSEC-2026-0290/): a no-op `cmov` skipped implicit rejection; invalid ct returned a plaintext-dependent key; full ML-KEM-768 secret-key recovery in 4,272 decapsulation queries. "Any protocol reusing a Kyber key pair across decapsulations (static or long-term KEM keys…) is exposed; ephemeral-only key shares are not." | **Exposed by design, protected only by F1/F2 holding.** Both chain uses are static long-term keys: shielded `kem_seed` is deterministically derived from the wallet seed (keys.rs:67) and X-Wing keys from master entropy (message-protocol-v1.md §4.3). There is no key rotation for shielded stealth keys. The pack's strongest testable claim is therefore: "corrupted-ct decapsulation returns the implicit-rejection key and is indistinguishable" — verified in the pack's Python model (`decaps_internal` against independently computed `SHAKE256(z‖c)`); the Rust call sites were inspected statically, the chain code was never run. |
| F4 | **Ciphertext malleability / re-encapsulation.** Attacker re-encapsulates a captured shared secret under a different public key; or malleates `c` to a related `c'` with the same ss. | Signal PQXDH spec §4.12 (https://signal.org/docs/specifications/pqxdh/): "The Kyber KEM incorporates the KEM public key into the generation of the shared secret, preventing this attack" (via `G(m‖H(ek))` binding `m` to `ek`). X-Wing draft §6: omitting `ct_M` from the combiner is justified only by ML-KEM's FO "ciphertext collision resistance" (ePrint 2024/039). | **Mitigated in site 1** by the FO binding (`K'` derives from `G(m'‖H(ek))`) and by the AEAD layer binding `(ss, ct_kem, coin)` under HMAC-SHA-384 with distinct labels (payment.rs:123–140) plus `coin` as AEAD AAD — a re-encapsulated note cannot open under a different coin. **Assumed, not re-proven, in site 2** (X-Wing combiner omits `ct_M`; chain inherits the draft's assumption via @noble). The `encaps_from_seed` API shape (§1a) is an additional misuse surface: a future caller could reuse `m_seed`. |
| F5 | **Invalid public keys / modulus check untested in-tree.** Encapsulating to a malformed `ek` (coefficients ≥ q) can produce predictable or attacker-influenced shared secrets. | FIPS 203 §7.2: ek must pass the modulus check before Encaps; §7.3: dk hash check before Decaps. | **Mitigated by the crate (corrected 4 Dec 2026 — see §2d).** `EncapsKey::try_from_bytes` DOES perform the modulus check (`byte_decode(12)?` plus the `ensure!` range validation), so a non-canonical ek is rejected with Err. The dk hash check IS performed (`DecapsKey::try_from_bytes` verifies `H(ek)`), and `try_scan_output` calls `DecapsKey::try_from_bytes` (payment.rs:94) and `CipherText::try_from_bytes` (:95) and propagates failure as `None`. Go: `NewEncapsulationKey1024`/`NewDecapsulationKey1024` return errors on invalid keys (pkg.go.dev/crypto/mlkem). X-Wing: @noble validates lengths; invalid-length keys throw. Residual: no in-tree test asserts the seal path rejects a non-canonical ek. Severity LOW. |
| F6 | **Randomness failure (`m` reuse / bad RNG).** Same `m` for the same `ek` ⇒ same `(K, c)`; predictable `m` ⇒ predictable `K`. | FIPS 203 §3.3: fresh random bytes per invocation from an approved RBG of the required strength (256 bits for ML-KEM-1024). | **Partially auditable, not provable from the code.** `seal_stealth_envelope` draws `m_seed` from caller-supplied `RngCore` (payment.rs:151–153); the prover/demo and the delivery tests use deterministically seeded ChaCha20Rng, and the wallet transaction path uses OsRng. The chain never audits the RNG's approval status. The pack asserts the call shape (fresh 32-byte draw per seal), not RBG approval. |
| F7 | **Implicit-rejection value `z` leakage / seed handling.** `z` (and the `(d,z)` seed) is as sensitive as the decapsulation key; anyone with `z` can compute the rejection key for any `c` and distinguish rejections. | FIPS 203 §7.1/§3.3: the `(d, z)` seed "shall be treated with the same safeguards as a decapsulation key"; intermediate values must be destroyed. | **Seed is long-lived by design.** `kem_seed` (64 bytes = `d‖z`) is derived deterministically from the 48-byte wallet PQ seed and stored in `ShieldedWallet.kem_seed` (payment.rs:47) and `scan_kem_seed` (unified_kdf.rs:275,313, `Zeroizing`). The `fips203` crate zeroizes `SharedSecretKey` (`ZeroizeOnDrop` derive at lib.rs:95, struct at :96); the chain's wallet structs do not zeroize `kem_seed`/`dk_bytes` on drop — verified by the harness: payment.rs and keys.rs contain no `Zeroize` usage (`src/pay-no-zeroize`, `src/keys-no-zeroize`), while unified_kdf.rs stores `scan_kem_seed` as `Zeroizing` (`src/kdf-zeroizing`). |
| F8 | **Wrong parameter set / cross-parameter confusion.** Decapsulating a 768 ct with a 1024 key or vice versa. | FIPS 203 §7: "the parameter set used in any particular invocation of ML-KEM.Encaps or ML-KEM.Decaps [must match] the parameter set associated to the provided inputs." | **Structurally prevented.** Fixed-size types: `ml_kem_1024::{EK_LEN, DK_LEN, CT_LEN}` and `wire.rs` constants (1568) are compile-time; `try_from_bytes` enforces exact lengths. The two sites use different parameter sets in different languages (Rust 1024 vs JS X-Wing 768) with no shared code path, so confusion would require a deliberate cross-site misuse, not a runtime mix-up. |

## 5. Published baselines (citable, verified live)

1. **The `fips203` Rust crate 0.4.3 (the chain's own dependency).**
   Source: https://docs.rs/crate/fips203/0.4.3/source/src/ml_kem.rs (and
   `src/lib.rs`, `src/helpers.rs`). Decapsulation implements FIPS 203 Alg 18
   with implicit rejection: `k_bar = j(z, ct)` (SHAKE256 over `z‖ct`) and
   `k_prime.conditional_assign(&k_bar, ct.ct_ne(&c_prime))` — constant-time
   selection, `Ok` returned in both branches. The crate claims constant-time
   confirmation "via manual inspection, ./fips203/dudect and ./fips203/ct_cm4"
   (lib.rs:54–55). This is the reference against which the chain's use is
   judged — and the chain calls exactly this API, so the pack's conformance
   harness models the chain's *use* of the crate with its own pure-Python
   ML-KEM implementation validated against NIST ACVP vectors. It does not
   execute the chain's Rust/JS, so it establishes model behavior, not
   deployed behavior.
2. **Go standard library `crypto/mlkem` (the chain's own cross-check).**
   https://pkg.go.dev/crypto/mlkem — "A ciphertext that is the correct length
   but otherwise invalid will not return an error; instead, it will produce a
   shared key that does not match the sender's, according to FIPS 203." The
   chain's Go verifier (`go-verifier/cmd/delivery/main.go:53–58`) relies on
   exactly this, and its test vectors cross-check Rust-vs-Go EK equality
   (main.go:124) — an existing, runnable two-implementation agreement check
   the pack cites and extends to the rejection case.
3. **BoringSSL `bssl-crypto` ML-KEM (Rust wrapper over the C implementation).**
   https://boringssl.googlesource.com/boringssl/+/09f7078f953362d5c5afdd224118845327b60fb4/src/rust/bssl-crypto/src/mlkem.rs —
   `decapsulate` "only returns `None` if ciphertext is the wrong length. For
   invalid ciphertexts it returns a key that will always be the same for the
   same `ciphertext` and private key, but which appears to be random… These
   alternatives occur in constant time. Any subsequent symmetric encryption
   using the result must use an authenticated encryption scheme in order to
   discover the decapsulation failure." This is the canonical statement of the
   pattern the chain follows in `try_scan_output` (AEAD tag as the failure
   detector) — the pack quotes it as the industry-standard shape.
4. **X-Wing hybrid KEM, draft-connolly-cfrg-xwing-kem-10** (the chain's
   message-envelope KEM). https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10 —
   combiner `SHA3-256(label ‖ ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519)`,
   ML-KEM ciphertext deliberately not hashed in; security argument in
   ePrint 2024/039. Baseline for the "hybrid inherits implicit rejection"
   claim: for the ML-KEM component, implicit rejection supplies a
   replacement secret, so X-Wing decapsulation cannot fail at the KEM layer
   either. PRIVATE/direct-wrap processing can fail at AEAD unwrap; blinded
   SEALED scanning normally filters nonmatching secrets with the
   recipient-tag comparison before unwrap.
5. **Signal PQXDH, Revision 3 (2023-05-24).**
   https://signal.org/docs/specifications/pqxdh/ — the deployed precedent for
   ML-KEM (Kyber-1024) as a long-term prekey KEM in an asynchronous messaging
   protocol. §4.12 ("Preventing KEM Re-encapsulation Attacks") records that
   Kyber binds the public key into shared-secret generation, preventing
   re-encapsulation; §4.3/§4.6 cover replay, key reuse and compromise. The
   chain's message-envelope design is the same shape (static KEM prekeys +
   AEAD), so PQXDH is the closest deployed analogue for the failure-mode
   analysis.
6. **Negative examples (why the check matters).**
   - RUSTSEC-2026-0290 / CVE-adjacent `pqc_kyber` AVX2 bug
     (https://www.ox.security/ox-radar/cve/RUSTSEC-2026-0290/): no-op `cmov`
     skipped implicit rejection; full ML-KEM-768 key recovery in 4,272 queries
     against static keys. Directly motivates testing that the chain's
     `try_decaps` path really returns the rejection key (not a
     plaintext-dependent one) for corrupted ciphertexts.
   - liboqs HQC advisory GHSA-gpf4-vrrw-r8v7 / CVE-2024-54137: an indexing
     error meant the implicit-rejection value `sigma` was never used and
     malformed ciphertexts were accepted — same failure class, different KEM.
     (Source: GitHub advisory text as mirrored at cve.imfht.com; the liboqs
     fix is in 0.12.0+.)

## 6. NIST KAT (known-answer test) sources — fetched and counted

[FAKTA] There is no single "KAT file" shipped inside FIPS 203. The
authoritative machine-readable vectors are NIST's ACVP test vectors,
fetched at pinned commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
(vsId 42, revision FIPS203) from https://github.com/usnistgov/ACVP-Server —
`gen-val/json-files/ML-KEM-keyGen-FIPS203/` and
`gen-val/json-files/ML-KEM-encapDecap-FIPS203/`. The pack commits the four
needed files under `audit/kat_vectors/` with SHA-256s recorded in
`outputs/results.json` (`acvp.files`).

**Counts (counted by the harness, not quoted from a secondary source):**
75 keyGen + 75 encapsulation + 30 decapsulation + 60 key checks = 240 cases.
Per parameter set: keyGen 25, encapsulation 25, decapsulation 10,
decapsulationKeyCheck 10 (5 expected True / 5 False),
encapsulationKeyCheck 10 (5 True / 5 False). The harness validates its own
pure-Python ML-KEM implementation against all 240: 240/240 match.

**Schema:** defined by `draft-celi-acvp-ml-kem-01`
(https://pages.nist.gov/ACVP/draft-celi-acvp-ml-kem.txt, IETF draft,
Nov 2026): `keyGen` test groups/cases (seed `d, z` → `ek, dk`) and
`encapDecap` groups/cases (`encapsulation` with `ek, m` → `k, c`;
`decapsulation` with `dk, c` → `k`; key checks with `dk`/`ek` →
`testPassed`). Test types: keyGen AFT, encapDecap AFT, encapDecap validation.

**The decapsulation VAL groups mix valid and rejected vectors (harness
finding).** Each decapsulation VAL group (10 vectors per parameter set)
contains 5 valid encapsulations and 5 implicitly-rejected ones. The
rejected vectors are valid encapsulations with exactly one bit flipped in
the last byte of the ciphertext; their expected k is J(z‖c'). The
harness proves this per vector: re-encrypting the decrypted message
reproduces the given c for the 5 valid vectors, and for the 5 rejected
vectors the re-encryption differs from the given c by exactly one bit in
the last byte (ct_len-1) while J(z‖c) equals the expected k. Rejected
tcIds: ML-KEM-512: 76, 78, 79, 82, 83; ML-KEM-768: 87, 90, 91, 93, 95;
ML-KEM-1024: 97, 100, 102, 103, 105. This matters for the pack's own
negative test: a decap VAL vector is the wrong baseline for a
corruption trial (corrupting it can accidentally un-corrupt it), so the
harness builds its known-valid baseline from ACVP keyGen vectors plus its
own encapsulation of a fixed message instead.

**Usability for the pack harness (stdlib-only):** the JSON files are plain
hex strings; the stdlib harness parses them with `json` — no ACVP server
interaction needed, just the pinned commit. The harness pins the
ACVP-Server commit and records SHA-256s of all four files.
**Alternative KAT source:** NIST "example values"
(https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values,
referenced by FIPS 203 announcement §7) — mentioned for completeness;
the ACVP JSON files are the practical source and were the ones verified live.

## 7. Key-exchange inventory (the "gap" framing)

[FAKTA] What the chain actually does for key exchange today. The harness
`kex` checks classify every X25519/ECDH hit in `crates`, `tools`,
`wallet-proxy`, `wallet-web/src` (10 hits: 3 X-Wing internal, 6 Monero
EcdhInfo, 1 Ed25519 point handling; 0 Diffie-Hellman calls):

| Mechanism | Where | Status |
|-----------|-------|--------|
| ML-KEM-1024 (one-way, per-note) | Shielded payments (§1a) | Live in code; stealth receive only — not a session/transport key exchange |
| X-Wing ML-KEM-768 + X25519 (hybrid, per-recipient) | Message envelopes (§1b) | Live in code; off-chain wallet messaging only |
| ML-DSA-65 signatures (auth, not key exchange) | Consensus, tx auth, envelopes, mint auth | Live; the only PQ primitive in consensus |
| X25519 standalone / ECDH / secp256k1 ECDH | — | **Not found.** Whole-tree grep for `x25519|curve25519|ECDH|ecdh|key_exchange|key-exchange` over `crates/ tools/ wallet-proxy/ wallet-web/src/` returns only: X-Wing internals, a `LEGACY_X25519_XCHACHA20_POLY1305` cipher-suite enum value (message-protocol.js:127, legacy marker — no implementation found behind it in the same file's seal/open paths), `curve25519_dalek` Ed25519 point handling in `crates/execution/src/nav_vault_asset_execution.rs:8049` (wallet-owner point validation, not DH), and Monero `EcdhInfo` parsing in `tools/nav-reserve-proof/.../monero_reserve.rs:588–612` (reading Monero tx data, not chain key exchange). |
| secp256k1 / Ed25519 as key *encodings* | `crates/types/src/genesis_registry.rs:48–49` (compressed SEC1 / `0xED` master-key encodings); Solana-exit owner checks (`crates/execution/src/solana_bridge.rs:1301`, `solana_exit_first_release_cases.rs:104`) | Key formats only; no DH performed |
| TLS / transport key exchange for validators / RPC | — | **Not found** in the pinned tree (no TLS KEM, no Noise, no libp2p KEX inventoried; the network/consensus crates contain no KEM calls — see §1 searches). Mark as NOT FOUND, not as "does not exist": the search covered KEM/X25519/ECDH symbols, not a full transport audit. |

[ANALISIS] The honest "gap" framing for the pack: no general
key-exchange layer was identified in the inventoried trees — no session establishment, no forward-secret
ratchet, no transport KEM found by the documented search. Its two ML-KEM uses are both *one-way, static-key,
per-message/note* encapsulations with no session state, no forward secrecy,
and no key rotation for the shielded keys. The gap is therefore not "ML-KEM
is missing" (it is present, twice) but "ML-KEM is present only as a
store-and-forward primitive, and no key-exchange *protocol* (sessions,
rotation, forward secrecy) was found in the inventoried trees". The pack frames
remediation around that: rotation for stealth keys, a session/ratchet design,
or an explicit statement that static-key stealth receive is the intended
terminal state.

## 8. Unverified / not found

1. **The ee0d559→e1bdf889 diff** was not independently verified (GitHub compare
   API 403 on this egress IP; not retried). The "ML-KEM-neutral" delta claim
   rests on the commit message + absence of ML-KEM symbols in
   `privacy_orchard/`. A pack claim depending on the diff needs a re-check
   from a non-blocked network path.
2. **Whether the live devnet/testnet has ever exercised `try_scan_output`
   against real on-chain envelopes** (vs test fixtures) — not verifiable from
   the tree; the in-tree evidence is the prover demo + wallet tests. The
   harness models `try_scan_output` in pure Python instead of running the
   chain code (the checkout is read as text only under the execution-risk
   notice).
3. **RNG approval status** for the `RngCore` feeding `seal_stealth_envelope`
   (`m_seed`) and `ShieldedWallet::from_seed` — call shape verified, RBG
   approval not verifiable from the tree.
4. **Constant-time status of the `fips203` 0.4.3 build as compiled in this
   workspace** — the crate *claims* dudect/ct_cm4 verification (lib.rs:54–55);
   no timing measurement was run here (and none may be run on the checkout
   under the execution-risk notice; the pack's CI-side harness can run it).
5. **RustCrypto `ml-kem` crate's decapsulate API** — not verified live in this
   pass (search returned `itzmeanjan/ml-kem` C++ and `mlkem_selkie` instead);
   it is therefore cited nowhere as a baseline above. Do not add it without
   a live docs.rs check.
6. **The `LEGACY_X25519_XCHACHA20_POLY1305` cipher suite** (message-protocol.js:127)
   — enum value exists; whether any live seal/open path still implements it
   was not traced beyond the harness's classification (10 KEX hits, all
   classified; no standalone DH call found).
7. **NIST "example values" page contents** for ML-KEM — referenced, not
   fetched; ACVP JSON is the verified source.
8. **`@noble/post-quantum` 0.7.1 X-Wing implementation internals** — behaviour
   verified from the package's own published docs (no-throw decapsulate);
   the installed `node_modules` were **not** present in the checkout, so no
   local source read was possible. The pack's JS-side claims rest on the
   published docs plus the chain's own call sites.
9. **Zeroization of `dk_bytes` on drop in the Go verifier / prover demo** —
   out of scope for the harness (the Rust wallet structs were checked:
   payment.rs and keys.rs carry no Zeroize usage; unified_kdf.rs stores
   `scan_kem_seed` as `Zeroizing`).

## 9. Harness outcome (built from this research)

- Pure-Python ML-KEM (all 3 parameter sets, FIPS 203 Alg 3–18 + §7 wrappers)
  validated against all 240 committed ACVP cases: keyGen 75/75,
  encapsulation 75/75, decapsulation 30/30, key checks 60/60.
- Rejection trials: 9/9 — for each parameter set, a known-valid ciphertext
  corrupted at bytes 0, middle, and last decapsulates to Kbar == J(z‖c')
  computed independently, Kbar != K, deterministically. A wrong-length
  ciphertext is rejected by the §7.3 length check.
- Chain-level scan simulation: 8/8 — a valid envelope opens with the sealed
  value; KEM-ciphertext corruption at bytes 0, 700, 1567 returns `None`;
  AEAD-tail corruption returns `None`; wrong key, wrong coin, and foreign
  note all return `None` (indistinguishable); a corrupted KEM ciphertext
  yields a different shared secret and a different AEAD key.
- Static source checks: 16 source files at their exact cited lines
  (payment.rs:32–33, :47, :66, :87, :96, :123, :136–137, :142, :153;
  wire.rs:27–30; keys.rs:67; wallet.rs:393; unified_kdf.rs:27, :313;
  pq_address.rs:17; pq_pool_state.rs:66; Cargo.toml:23; Cargo.lock:1460;
  delivery.rs:33; go-verifier main.go:53, :56; message-protocol.js:27–28,
  :127, :1430, :1742, :1756, :1768, :1773–1774; package.json:10;
  message-protocol-v1.md:226; message.proto:176, :194).
- Crate checks: implicit rejection implemented (`k_bar = J(z‖c)`,
  `conditional_assign`); dk hash check performed; §7.2 modulus check
  performed (a non-canonical ek is rejected — the corrected F5, see §2d).
- Key-exchange inventory: 10 hits, all classified; no Diffie-Hellman call.
- Claim-label guidance: KAT matches = MEASURED (harness output);
  `K̄ == J(z‖c)` = MEASURED (computed from committed vectors);
  scan-simulation outcomes = COMPUTED-FROM-PUBLISHED (a model of the
  chain code, not the chain running); FIPS 203 requirements = SECONDARY
  (cited standard text); constant-time = SECONDARY (crate's own claim +
  code shape) unless dudect/ctgrind is run in CI; RNG approval =
  UNTESTABLE from the tree.
- Top remediation (R1, chosen from the harness evidence): add
  KEM-ciphertext-corruption coverage to `delivery.rs` and the Go verifier
  tests — the only corruption the existing tests exercise is the AEAD tail.
  No identified in-tree test flips a byte inside the KEM ciphertext of a
  recipient-valid envelope, or asserts the returned rejection key directly
  (the existing negative paths scan with a wrong key or foreign
  ciphertexts, which exercises rejection indirectly but never the exact
  Kbar property).

## Sources (all fetched live 4 Dec 2026 unless noted)

- Pinned tree `/tmp/pftl1v2` @ e1bdf889 (local grep/read; `.git/HEAD`).
- NIST FIPS 203, https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
  (DOI 10.6028/NIST.FIPS.203; SHA-256 fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac).
- `fips203` 0.4.3 source, https://docs.rs/crate/fips203/0.4.3/source/src/{lib,ml_kem,helpers,byte_fns,types}.rs
  (tarball SHA-256 c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280).
- Go `crypto/mlkem`, https://pkg.go.dev/crypto/mlkem
- ACVP-Server, https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203
  (pinned commit c719d09ba78c58c8a2083f0967c23fafb2e088bc).
- ACVP ML-KEM draft, https://pages.nist.gov/ACVP/draft-celi-acvp-ml-kem.txt
- X-Wing draft-10, https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10
- Signal PQXDH Rev 3, https://signal.org/docs/specifications/pqxdh/
- @noble/post-quantum docs, https://jsr.io/@noble/post-quantum
- BoringSSL mlkem.rs, https://boringssl.googlesource.com/boringssl/+/09f7078f953362d5c5afdd224118845327b60fb4/src/rust/bssl-crypto/src/mlkem.rs
- RUSTSEC-2026-0290, https://www.ox.security/ox-radar/cve/RUSTSEC-2026-0290/
- Hövelmanns & Kudinov, PQCrypto 2025 slides, https://pqcrypto2025.iis.sinica.edu.tw/slides/27.pdf
- A3E9 ACVP conformance report, https://www.a3e9.com/evidence/conformance (self-reported)
