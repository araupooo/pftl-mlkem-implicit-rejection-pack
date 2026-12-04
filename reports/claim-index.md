# Claim-to-Evidence Index

Every claim in this pack, with its label, the script or scenario
that produces it, the exact output that contains it, and its
source. Labels: **MEASURED** (located and counted by this pack's
harness in the pinned source — a check passes only if the pattern
is found as stated), **COMPUTED-FROM-PUBLISHED** (arithmetic on
located formulas and located constants — not a new measurement),
**SECONDARY** (figure from a named standard, paper, or published
baseline, not re-measured here), **UNTESTABLE** (could not be
verified from the pinned source). There is no separate UNVERIFIED
label in this pack: statements whose primary-source check was not
completed are recorded as UNTESTABLE with the reason stated. There
are 47 claims: C01–C47.

> Numbers in this index are of three kinds, never mixed without a
> label: harness-measured counts and line numbers from the pinned
> source (C01–C15, C22–C31, C33, C35–C38, C40, C43), arithmetic on
> located formulas and constants (C16–C21), and published baseline
> figures plus research-report statements (C32, C34, C39, C41, C42). Four claims
> (C44–C47) are UNTESTABLE. The deterministic outputs
> (`outputs/results.json`, `outputs/inventory.txt`,
> `outputs/provenance.json`, `outputs/selftest.log`,
> `outputs/audit.log`) reproduce byte-for-byte.

All 141 harness checks PASSED (0 failed, 0 skipped); all 56 audit
self-tests PASSED; all 8 mutation tests DETECTED.

Output pointers use JSON Pointer form for JSON files
(`/kat/total_passed`) or dotted key paths (`kat.total_passed`); `*`
matches exactly one key level and must match at least one key, and a
trailing `*` on a key prefix matches all keys with that prefix. A
bare word is a key that must exist somewhere in the JSON document.
In text files a backticked token is a literal substring (`*` is a
`.*` wildcard). "section X.Y" after a `.md` file token is a heading
in that file. Rows whose Output cell says "No output" are
UNTESTABLE by design. Every pointer is machine-checked by
`scripts/check_claims.py`.

Pinned source for every claim: postfiatl1v2 @
`e1bdf889ee4fca04b5008b5d180a9f40c409411d` ("Orchard: fix two
under-constrained circuit gates, behind an activation height (swap v5,
private egress v3) (#497)"). The harness verifies the pin on every run by
reading `.git/HEAD` as plain text (see `audit/run_audit.py`
`read_head_sha`); it never runs git.

## Pinned source and chain facts

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C01 | The pinned source is postfiatl1v2 @ e1bdf889; the harness verifies the pin by reading `.git/HEAD` as plain text | MEASURED | `audit/run_audit.py` `run_pin_checks` | `outputs/results.json` `/pin/commit_short`, `/pin/head_verified`; `outputs/inventory.txt` `pinned source: postfiatorg/postfiatl1v2 @ e1bdf889` | postfiatl1v2 repo @ e1bdf889 |
| C02 | The explicit SOURCE_FILES inventory contains 16 required files, all present in the pinned tree (additional files are read for the scoped tree searches) | MEASURED | `audit/run_audit.py` `run_pin_checks` | `outputs/results.json` `/pin/source_files`, `/pin/source_files_total`; `outputs/audit.log` `CHECK pin/source-files PASS` | `audit/parameters.py` `SOURCE_FILES` (16 entries) |
| C03 | ML-KEM is used in exactly two subsystems, both off-consensus; no ML-KEM symbol occurs in `crates/consensus_cobalt`, `crates/network`, `crates/crypto_provider`, or `programs` (0 hits) | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `/source/no_mlkem_hits`; `outputs/audit.log` `CHECK src/no-mlkem-consensus PASS` | pinned tree grep for `ml[-_ ]?kem|MLKEM|ML-KEM|kyber|KYBER` over the four trees |
| C04 | Shielded payments use ML-KEM-1024 via Rust `fips203` 0.4.3: `keygen_from_seed(d, z)` at payment.rs:66; `fips203 = { version = "0.4.3" }` at rust-prover Cargo.toml:23; workspace Cargo.lock:1460 pins fips203 0.4.3 with the tarball checksum | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/pay-keygen`, `source.lines.src/cargo-fips203`, `source.lines.src/cargo-lock`; `outputs/audit.log` `CHECK src/cargo-lock PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:66`; `tools/pft-binius-shielded-pq/rust-prover/Cargo.toml:23`; `Cargo.lock:1460` |
| C05 | Message envelopes use ML-KEM-768 inside X-Wing: `XWING_PUBKEY_BYTES = 1216` and `XWING_CIPHERTEXT_BYTES = 1120` at message-protocol.js:27–28; `@noble/post-quantum` 0.7.1 at wallet-proxy package.json:10 | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/js-xwing-pk`, `source.lines.src/js-xwing-ct`, `source.lines.src/js-noble`; `outputs/audit.log` `CHECK src/js-noble PASS` | `wallet-proxy/message-protocol.js:27-28`; `wallet-proxy/package.json:10` |

## KAT: the pure-Python ML-KEM implementation against NIST ACVP vectors

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C06 | 240 ACVP cases match (75 keyGen, 75 encapsulation, 30 decapsulation, 60 key checks) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `/kat/total_passed`, `/kat/total`; `outputs/audit.log` `CHECK kat/total PASS` | ACVP-Server @ c719d09, vsId 42, revision FIPS203; `audit/kat_vectors/` (4 JSON files) |
| C07 | keyGen KAT: 75/75 match (25 per parameter set) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `kat.keygen.ML-KEM-512.passed`, `kat.keygen.ML-KEM-768.passed`, `kat.keygen.ML-KEM-1024.passed`; `outputs/audit.log` `CHECK kat/keygen-512 PASS` | `audit/kat_vectors/ML-KEM-keyGen-FIPS203_prompt.json`, `ML-KEM-keyGen-FIPS203_expectedResults.json` |
| C08 | Encapsulation KAT: 75/75 match (25 per parameter set) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `kat.encapsulation.*.passed`; `outputs/audit.log` `CHECK kat/encapsulation-512 PASS` | `audit/kat_vectors/ML-KEM-encapDecap-FIPS203_prompt.json`, `ML-KEM-encapDecap-FIPS203_expectedResults.json` |
| C09 | Decapsulation KAT: 30/30 match (10 per parameter set) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `kat.decapsulation.*.passed`; `outputs/audit.log` `CHECK kat/decapsulation-512 PASS` | `audit/kat_vectors/ML-KEM-encapDecap-FIPS203_prompt.json`, `ML-KEM-encapDecap-FIPS203_expectedResults.json` |
| C10 | Key checks KAT: 60/60 match (decapsulationKeyCheck 30 + encapsulationKeyCheck 30; 5 True / 5 False each per parameter set) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `kat.key_checks.*.passed`; `outputs/audit.log` `CHECK kat/decapsulationKeyCheck-512 PASS` | `audit/kat_vectors/ML-KEM-encapDecap-FIPS203_prompt.json`, `ML-KEM-encapDecap-FIPS203_expectedResults.json` |
| C11 | Each decapsulation VAL group mixes 5 valid vectors with 5 implicitly-rejected ones (5 valid + 5 implicitly-rejected per parameter set) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `/kat/decap_classification/ML-KEM-512/valid`, `/kat/decap_classification/ML-KEM-512/rejected`, `/kat/decap_classification/ML-KEM-768/valid`, `/kat/decap_classification/ML-KEM-768/rejected`, `/kat/decap_classification/ML-KEM-1024/valid`, `/kat/decap_classification/ML-KEM-1024/rejected`; `outputs/audit.log` `CHECK kat/decap-mix-512 PASS` | ACVP decapsulation VAL groups tgId 4–6 |
| C12 | The 5 rejected vectors per parameter set differ from the re-encryption of the decrypted message by exactly one bit in the last byte (byte ct_len-1); their expected k is J(z‖c). Rejected tcIds: ML-KEM-512: 76, 78, 79, 82, 83; ML-KEM-768: 87, 90, 91, 93, 95; ML-KEM-1024: 97, 100, 102, 103, 105 | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `/kat/decap_classification/ML-KEM-512/one_bit_last_byte`, `/kat/decap_classification/ML-KEM-512/rejected_tcids`; `outputs/audit.log` `CHECK kat/decap-onebit-512 PASS` | ACVP decapsulation VAL groups tgId 4–6 |
| C13 | The committed ACVP vectors are vsId 42, revision FIPS203 (read from the files by the harness); the four files are SHA-pinned in `outputs/results.json` `/acvp/files`. They were fetched at ACVP-Server commit c719d09ba78c58c8a2083f0967c23fafb2e088bc (fetch provenance) | MEASURED | `audit/run_audit.py` `run_kat_checks` | `outputs/results.json` `/acvp/vsid`, `/acvp/revision`, `/acvp/files`; `outputs/audit.log` `CHECK kat/meta-ML-KEM-keyGe PASS` | https://github.com/usnistgov/ACVP-Server `gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/` |

## Implicit rejection

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C14 | 9/9 corrupted-ciphertext trials return Kbar == J(z‖c'), Kbar != K, deterministically: for each parameter set, a known-valid ciphertext corrupted at bytes 0, middle, and last | MEASURED | `audit/run_audit.py` `run_rejection_checks` | `outputs/results.json` `/rejection/trials_passed`, `/rejection/trials_total`, `/rejection/deterministic`; `outputs/audit.log` `CHECK rejection/512-off0 PASS` | FIPS 203 §6.3 Alg 18; `audit/mlkem.py` `decaps_internal`, `rejection_key` |
| C15 | A wrong-length ciphertext is rejected by the §7.3 length check | MEASURED | `audit/run_audit.py` `run_rejection_checks` | `outputs/results.json` `/rejection/wrong_length_rejected`; `outputs/audit.log` `CHECK rejection/wrong-length PASS` | FIPS 203 §7.3; `audit/mlkem.py` `decaps` |
| C16 | The rejection key Kbar = J(z‖c) = SHAKE256(z‖c, 256) is computed independently of `decaps_internal` (z read from dk[768k+64 : 768k+96]) and agrees with the decapsulation output on every corrupted trial | COMPUTED-FROM-PUBLISHED | `audit/run_audit.py` `run_rejection_checks` | `audit/mlkem.py` `def rejection_key`; `outputs/results.json` `/rejection/trials_passed` | FIPS 203 §4.1 eq. 4.4, §6.3 Alg 18 |

## Chain-level scan simulation

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C17 | A valid envelope opens in the scan model with the sealed value (123) and blinding factor (8/8 scan cases pass) | COMPUTED-FROM-PUBLISHED | `audit/run_audit.py` `run_scan_checks` | `outputs/results.json` `/scan/passed`, `/scan/total`; `outputs/audit.log` `CHECK scan/valid-opens PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:87-118` (`try_scan_output`), modelled step by step |
| C18 | A KEM-ciphertext-corrupted envelope returns `None` at bytes 0, 700, and 1567 | COMPUTED-FROM-PUBLISHED | `audit/run_audit.py` `run_scan_checks` | `outputs/audit.log` `CHECK scan/kem-ct-corrupt-byte0 PASS`, `CHECK scan/kem-ct-corrupt-byte700 PASS`, `CHECK scan/kem-ct-corrupt-byte1567 PASS` | payment.rs:87–118; the test `delivery.rs` never runs |
| C19 | An AEAD-tail-corrupted envelope returns `None` (the only corruption `delivery.rs` tests) | COMPUTED-FROM-PUBLISHED | `audit/run_audit.py` `run_scan_checks` | `outputs/audit.log` `CHECK scan/aead-tail-corrupt PASS` | `crates/privacy_binius_wallet/tests/delivery.rs:33-37` |
| C20 | Wrong key, wrong coin, and a foreign note all return `None` — indistinguishable from a rejected ciphertext | COMPUTED-FROM-PUBLISHED | `audit/run_audit.py` `run_scan_checks` | `outputs/audit.log` `CHECK scan/wrong-key PASS`, `CHECK scan/wrong-coin PASS`, `CHECK scan/foreign-note PASS` | payment.rs:87–118 |
| C21 | A corrupted KEM ciphertext yields a different shared secret (equal to J(z‖c')) and therefore a different AEAD key, so the AEAD tag is the failure detector | COMPUTED-FROM-PUBLISHED | `audit/run_audit.py` `run_scan_checks` | `outputs/results.json` `/scan/kem_corrupt_changes_ss`, `/scan/kem_corrupt_changes_aead_key`; `outputs/audit.log` `CHECK scan/kem-corrupt-changes-ss PASS` | payment.rs:96, :123–140 (`derive_aead_key_nonce`) |
| C22 | `delivery.rs` tests only the AEAD tail: it flips exactly 1 byte (the last envelope byte) and never flips a byte inside the 1568-byte KEM ciphertext; its page test runs 256 outputs × 16 passes = 4096 trials | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `/source/delivery_flips`, `/source/delivery_kem_ct_flips`; `outputs/audit.log` `CHECK src/delivery-no-kem-flip PASS` | `crates/privacy_binius_wallet/tests/delivery.rs:33`, `:40-57` |

## Static source checks

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C23 | The decapsulation site is payment.rs:96 `dk.try_decaps(&ct)` | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/pay-try-decaps`; `outputs/audit.log` `CHECK src/pay-try-decaps PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:96` |
| C24 | Sealing is `seal_stealth_envelope` at payment.rs:142, encapsulating with `encaps_from_seed(&m_seed)` at payment.rs:153 (a fresh 32-byte `m_seed` drawn from the caller's `RngCore` per seal) | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/pay-seal-fn`, `source.lines.src/pay-encaps-seed`; `outputs/audit.log` `CHECK src/pay-encaps-seed PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:142`, `:153` |
| C25 | The AEAD key/nonce derivation binds `(ss, ct_kem, coin)` under HMAC-SHA-384 with labels `PFT-SH-KEM-KEY-V2` (payment.rs:136) and `PFT-SH-KEM-NONCE-V2` (payment.rs:137) | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/pay-key-label`, `source.lines.src/pay-nonce-label`; `outputs/audit.log` `CHECK src/pay-key-label PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs:123-140` |
| C26 | Wire sizes are `KEM_CT_BYTES = 1568`, `NOTE_PT_BYTES = 86`, `NOTE_CT_BYTES = 102`, `ENV_BYTES = 1670` (wire.rs:27–30) | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/wire-ct`, `source.lines.src/wire-env`; `outputs/audit.log` `CHECK src/wire-env PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/wire.rs:27-30` |
| C27 | Stealth keys are static and deterministic: `kem_seed` (64 bytes) is derived from the wallet seed with the `postfiat/pq-wallet/v1/kem` label (keys.rs:67; unified_kdf.rs:27 role, :313 expand); there is no key rotation for shielded stealth keys | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/keys-kem-label`, `source.lines.src/kdf-role`, `source.lines.src/kdf-expand`; `outputs/audit.log` `CHECK src/keys-kem-label PASS` | `crates/privacy_binius_wallet/src/keys.rs:67`; `crates/wallet_wasm/src/unified_kdf.rs:27`, `:313` |
| C28 | The Go verifier cross-checks the Rust EK: `tryOpen` at go-verifier main.go:53, `Decapsulate(ctKem)` at :56, and the EK mismatch error string at :124 | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/go-tryopen`, `source.lines.src/go-decaps`; `outputs/audit.log` `CHECK src/go-ek-crosscheck PASS` | `tools/pft-binius-shielded-pq/go-verifier/cmd/delivery/main.go:53`, `:56`, `:124` |
| C29 | X-Wing decapsulation is `decapWrap` at message-protocol.js:1742, called at :1756 (open) and :1768 (SEALED trial); the SEALED scanner wraps it in try/catch and filters mismatches by the sealed-recipient-tag comparison at :1773–1774 (expectedTag computed at :1773, compared at :1774) | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/js-decapwrap`, `source.lines.src/js-sealed-decap`, `source.lines.src/js-sealed-tag`; `outputs/audit.log` `CHECK src/js-sealed-trycatch PASS` | `wallet-proxy/message-protocol.js:1742`, `:1756`, `:1768`, `:1773–1774` |
| C30 | The X-Wing sealing spec is §4.2 at docs/specs/message-protocol-v1.md:226; the KEK is bound to `recipient_key_id`; the wire types are `RecipientWrap` (message.proto:176) and `XWingEncryptionHeader` (message.proto:194) | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/results.json` `source.lines.src/spec-xwing`, `source.lines.src/proto-wrap`, `source.lines.src/proto-header`; `outputs/audit.log` `CHECK src/spec-kek-info PASS` | `docs/specs/message-protocol-v1.md:226`; `proto/postfiat/message/v1/message.proto:176`, `:194` |
| C31 | No standalone Diffie-Hellman / key-exchange call exists in the inventoried trees: 10 X25519/ECDH hits, all classified (3 X-Wing internal, 6 Monero EcdhInfo, 1 Ed25519 point handling), 0 DiffieHellman hits | MEASURED | `audit/run_audit.py` `run_kex_checks` | `outputs/results.json` `/kex/hits`, `/kex/unclassified`; `outputs/audit.log` `CHECK kex/no-dh-call PASS` | whole-tree grep over `crates/`, `tools/`, `wallet-proxy/`, `wallet-web/src/` |
| C32 | The fips203 0.4.3 tarball downloaded from crates.io hashes to SHA-256 `c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280` (computed at fetch time; recorded in `audit/parameters.py`); the pinned tree's Cargo.lock:1460 carries the same checksum (verified by the harness) | SECONDARY | `audit/run_audit.py` `run_crate_checks` | `outputs/results.json` `/crate/tarball_sha256`; `outputs/audit.log` `CHECK src/cargo-lock PASS` | https://crates.io/api/v1/crates/fips203/0.4.3/download; `Cargo.lock:1460` |
| C33 | The crate implements implicit rejection: `k_bar = j(z, ct)` (ml_kem.rs:116), `conditional_assign` selection (ml_kem.rs:132), `fn j` is SHAKE256(z‖c) (helpers.rs:188–196), and the Alg 21 doc states "Implements implicit rejection for invalid ciphertexts" (ml_kem.rs:233–236) | MEASURED | `audit/run_audit.py` `run_crate_checks` | `outputs/audit.log` `CHECK crate/rejection-select PASS`, `CHECK crate/rejection-kbar PASS`, `CHECK crate/j-fn PASS` | `fips203` 0.4.3 source excerpts in `audit/fixtures/fips203-0.4.3-excerpts.txt` |
| C34 | The crate claims constant-time decapsulation, "confirmed as constant-time (outside of rho) via manual inspection, ./fips203/dudect and ./fips203/ct_cm4" (lib.rs:54–55) — the crate's own claim, not independently measured here | SECONDARY | `audit/run_audit.py` `run_crate_checks` | `outputs/audit.log` `CHECK crate/constant-time PASS` | `fips203` 0.4.3 `src/lib.rs:54-55` |
| C35 | The crate's `DecapsKey::try_from_bytes` verifies `H(ek)` against the stored hash (lib.rs:258–280) | MEASURED | `audit/run_audit.py` `run_crate_checks` | `outputs/audit.log` `CHECK crate/dk-hash-check PASS` | `fips203` 0.4.3 `src/lib.rs:258-280` |
| C36 | The crate DOES perform the FIPS 203 §7.2 modulus check: `EncapsKey::try_from_bytes` calls `byte_decode(12, ...)?` per 384-byte block (lib.rs:245–246, with the pg-36 validation comment at :241–244), and `byte_decode` validates every decoded coefficient is below q via `ensure!` (byte_fns.rs:107–108) — a non-canonical ek (first 12-bit coefficient 4095 ≥ 3329) is REJECTED with Err, and the pack's §7.2 check agrees. (Corrected 4 Dec 2026: an earlier version of this pack wrongly claimed the check was missing, having stopped reading `byte_decode` before its trailing validation and misread `let _ek_hat = ...?` as discarding the failure.) | MEASURED | `audit/run_audit.py` `run_crate_checks` | `outputs/results.json` `/crate/crate_ek_modulus_check`, `/crate/noncanonical_ek/crate_accepts`, `/crate/noncanonical_ek/spec_rejects`; `outputs/audit.log` `CHECK crate/ek-modulus-check PASS`, `CHECK crate/noncanonical-ek-rejected PASS` | `fips203` 0.4.3 `src/lib.rs:240-248`, `src/byte_fns.rs:73-110`; FIPS 203 §7.2 |
| C37 | Zeroization is split: payment.rs and keys.rs contain no `Zeroize` usage, while unified_kdf.rs stores `scan_kem_seed` as `Zeroizing<[u8; 64]>` | MEASURED | `audit/run_audit.py` `run_source_checks` | `outputs/audit.log` `CHECK src/pay-no-zeroize PASS`, `CHECK src/keys-no-zeroize PASS`, `CHECK src/kdf-zeroizing PASS` | `tools/pft-binius-shielded-pq/rust-prover/src/payment.rs`; `crates/privacy_binius_wallet/src/keys.rs`; `crates/wallet_wasm/src/unified_kdf.rs:275`, `:313` |

## Tables

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C38 | FIPS 203 Tables 2–3 sizes and parameters match the implementation for all three parameter sets (EK/DK/CT/SSK and k/η1/η2/du/dv) | MEASURED | `audit/run_audit.py` `run_table_checks` | `outputs/results.json` `/tables/sizes_ok`; `outputs/audit.log` `CHECK tables/sizes-024 PASS`, `CHECK tables/params-024 PASS` | FIPS 203 §8 Tables 2–3; `audit/parameters.py` `EXPECTED` |
| C39 | Decapsulation-failure rates are 2^-138.8 (ML-KEM-512), 2^-164.8 (ML-KEM-768), 2^-174.8 (ML-KEM-1024) | SECONDARY | `audit/run_audit.py` `run_table_checks` | `outputs/audit.log` `CHECK tables/failure-rates PASS` | FIPS 203 §3.2 Table 1 |
| C40 | X-Wing sizes are 1216-byte public key (1184 ML-KEM-768 ek + 32 X25519 pk) and 1120-byte ciphertext (1088 ML-KEM-768 ct + 32 X25519 epk) | MEASURED | `audit/run_audit.py` `run_table_checks` | `outputs/audit.log` `CHECK tables/xwing PASS` | `wallet-proxy/message-protocol.js:27-28`; X-Wing draft-10 §6 |

## Gaps and untestable items

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C41 | No key-exchange protocol was found in the inventoried trees: both ML-KEM uses are one-way, static-key, per-message/note encapsulations with no session state, no forward secrecy, and no rotation for shielded stealth keys | SECONDARY | `research/research-report.md` section 7 | `research/research-report.md` section 7 | `research/research-report.md` §7 (key-exchange inventory) |
| C42 | On the default @noble path, the SEALED scanner's try/catch around `decapWrap` is effectively dead code for KEM failures: ML-KEM decapsulation of a correctly-sized invalid ciphertext returns a different shared secret instead of throwing, so mismatches are filtered by the sealed-recipient-tag comparison instead. A caller-supplied `xwingDecapFn` can still throw and is caught | SECONDARY | `audit/run_audit.py` `run_source_checks` | `outputs/audit.log` `CHECK src/js-sealed-trycatch PASS`, `CHECK src/js-no-throw-decap PASS` | `wallet-proxy/message-protocol.js:1742-1781`; @noble/post-quantum docs (no-throw decapsulate) |
| C43 | No standalone Diffie-Hellman call was found by the pack's symbol search in the inventoried trees: the 10 X25519/ECDH hits are all classified as X-Wing internals, Monero EcdhInfo parsing, or Ed25519 point handling (see `research/research-report.md` §7 for the search scope; this is not a full transport audit) | MEASURED | `audit/run_audit.py` `run_kex_checks` | `outputs/results.json` `/kex/hits`; `outputs/audit.log` `CHECK kex/all-classified PASS` | whole-tree grep over `crates/`, `tools/`, `wallet-proxy/`, `wallet-web/src/` |
| C44 | Whether the live devnet/testnet has ever exercised `try_scan_output` against real on-chain envelopes (vs test fixtures) could not be verified from the tree | UNTESTABLE | No output — see `research/research-report.md` section 8 | No output — see `research/research-report.md` section 8 | `research/research-report.md` §8 item 2 |
| C45 | The RNG approval status for the `RngCore` feeding `seal_stealth_envelope` (`m_seed`) and `ShieldedWallet::from_seed` could not be verified from the tree | UNTESTABLE | No output — see `research/research-report.md` section 8 | No output — see `research/research-report.md` section 8 | `research/research-report.md` §8 item 3 |
| C46 | The RustCrypto `ml-kem` crate's decapsulate API was not verified live in this pass and is cited nowhere as a baseline | UNTESTABLE | No output — see `research/research-report.md` section 8 | No output — see `research/research-report.md` section 8 | `research/research-report.md` §8 item 5 |
| C47 | The `@noble/post-quantum` 0.7.1 X-Wing implementation internals were not audited: behaviour verified from the package's published docs only, since `node_modules` was not present in the checkout | UNTESTABLE | No output — see `research/research-report.md` section 8 | No output — see `research/research-report.md` section 8 | `research/research-report.md` §8 item 8 |
