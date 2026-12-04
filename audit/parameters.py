"""Expected values and source inventory for the ML-KEM
implicit-rejection harness.

Every value in EXPECTED was established from the pinned source
(postfiatl1v2 @ e1bdf889), from FIPS 203, or from the NIST ACVP
vectors during the research phase (see
research/research-report.md) and is CHECKED against the source by
audit/run_audit.py — the harness counts and locates the actual
values in the code and compares them with this table, so a drifted
source fails the audit instead of silently agreeing with stale
expectations.

Usage: imported by audit/run_audit.py and audit/selftest.py.
Stdlib only. No network access.
"""

from __future__ import annotations

REPO = "postfiatorg/postfiatl1v2"
REPO_URL = "https://github.com/postfiatorg/postfiatl1v2"
PIN = "e1bdf889ee4fca04b5008b5d180a9f40c409411d"
PIN_SHORT = "e1bdf889"
PIN_SUBJECT = ("Orchard: fix two under-constrained circuit gates, "
               "behind an activation height (swap v5, private egress "
               "v3) (#497)")

# Provenance of the pin facts above (established 4 Dec 2026 by the
# operator: fresh clone, HEAD == PIN, subject match). The harness
# verifies the pin on every run by reading .git/HEAD as plain text
# (see audit/run_audit.py read_head_sha); it never runs git.
# The ee0d559 -> e1bdf889 diff was NOT independently verified
# (GitHub compare API returned 403 on the egress IP, not retried);
# the pack pins e1bdf889 and records that limitation in
# research/research-report.md section 8, item 1 (it is not one of
# the numbered UNTESTABLE claims C44-C47). The absence of ML-KEM
# symbols in the consensus / network / crypto-provider / programs
# trees IS a measured grep result (claim C03).

# NIST ACVP vectors (audit/kat_vectors/), fetched 4 Dec 2026 from
# https://github.com/usnistgov/ACVP-Server at commit
# c719d09ba78c58c8a2083f0967c23fafb2e088bc (vsId 42, revision
# FIPS203). Counts are tallied by the harness at run time from
# the committed files; the numbers below are the values the
# tallies must equal.
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_VSID = 42
ACVP_REVISION = "FIPS203"
ACVP_COUNTS = {
    "keygen": {"ML-KEM-512": 25, "ML-KEM-768": 25, "ML-KEM-1024": 25},
    "encapsulation": {"ML-KEM-512": 25, "ML-KEM-768": 25,
                      "ML-KEM-1024": 25},
    "decapsulation": {"ML-KEM-512": 10, "ML-KEM-768": 10,
                      "ML-KEM-1024": 10},
    # Key-check groups: 10 cases each, 5 expected True / 5 False.
    "decapsulationKeyCheck": {"ML-KEM-512": 10, "ML-KEM-768": 10,
                              "ML-KEM-1024": 10},
    "encapsulationKeyCheck": {"ML-KEM-512": 10, "ML-KEM-768": 10,
                              "ML-KEM-1024": 10},
}

# fips203 crate 0.4.3 (the chain's ML-KEM dependency). Tarball
# SHA-256 verified 4 Dec 2026 against the workspace Cargo.lock
# entry (Cargo.lock:1460, checksum c8bdb645...). The harness
# checks the committed source excerpts
# (audit/fixtures/fips203-0.4.3-excerpts.txt) for the
# implicit-rejection markers; the full crate is NOT vendored.
FIPS203_VERSION = "0.4.3"
FIPS203_TARBALL_SHA256 = (
    "c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899"
    "ec4443a280")
FIPS203_CARGO_LOCK_CHECKSUM = FIPS203_TARBALL_SHA256

# FIPS 203 (DOI 10.6028/NIST.FIPS.203), fetched 4 Dec 2026.
FIPS203_PDF_SHA256 = (
    "fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234d"
    "c6f7923b6cac")

# Explicit source-file inventory (relative to the pinned checkout).
# The pin check requires these 16 files; a missing file fails its
# check. Additional files are read for the scoped tree searches
# (grep_tree over NO_MLKEM_SCOPE / KEX_SCOPE).
SOURCE_FILES = [
    "tools/pft-binius-shielded-pq/rust-prover/src/payment.rs",
    "tools/pft-binius-shielded-pq/rust-prover/src/wire.rs",
    "tools/pft-binius-shielded-pq/rust-prover/src/shake256.rs",
    "tools/pft-binius-shielded-pq/rust-prover/Cargo.toml",
    "Cargo.lock",
    "crates/privacy_binius_wallet/src/keys.rs",
    "crates/privacy_binius_wallet/src/wallet.rs",
    "crates/privacy_binius_wallet/tests/delivery.rs",
    "crates/types/src/pq_address.rs",
    "crates/wallet_wasm/src/unified_kdf.rs",
    "crates/node/src/pq_pool_state.rs",
    "tools/pft-binius-shielded-pq/go-verifier/cmd/delivery/main.go",
    "wallet-proxy/message-protocol.js",
    "wallet-proxy/package.json",
    "docs/specs/message-protocol-v1.md",
    "proto/postfiat/message/v1/message.proto",
]

# Directories the no-ML-KEM grep covers (must return zero hits for
# ml-kem / kyber symbols).
NO_MLKEM_SCOPE = [
    "crates/consensus_cobalt",
    "crates/network",
    "crates/crypto_provider",
    "programs",
]

# Directories the standalone-key-exchange grep covers (X25519 /
# ECDH outside the X-Wing internals and the Monero/Ed25519
# point-handling sites the harness classifies).
KEX_SCOPE = [
    "crates",
    "tools",
    "wallet-proxy",
    "wallet-web/src",
]

EXPECTED = {
    # FIPS 203 Table 3 sizes (bytes) per parameter set.
    "sizes": {
        "ML-KEM-512": {"ek": 800, "dk": 1632, "ct": 768, "ssk": 32},
        "ML-KEM-768": {"ek": 1184, "dk": 2400, "ct": 1088, "ssk": 32},
        "ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1568, "ssk": 32},
    },
    # FIPS 203 Table 2 parameters.
    "params": {
        "ML-KEM-512": {"k": 2, "eta1": 3, "eta2": 2, "du": 10, "dv": 4},
        "ML-KEM-768": {"k": 3, "eta1": 2, "eta2": 2, "du": 10, "dv": 4},
        "ML-KEM-1024": {"k": 4, "eta1": 2, "eta2": 2, "du": 11, "dv": 5},
    },
    # FIPS 203 §3.2 Table 1 decapsulation-failure rates
    # (log2, i.e. 2^-138.8 etc.).
    "decap_failure_log2": {
        "ML-KEM-512": -138.8, "ML-KEM-768": -164.8,
        "ML-KEM-1024": -174.8,
    },
    # Chain wire sizes (wire.rs).
    "wire": {"kem_ct_bytes": 1568, "note_pt_bytes": 86,
             "note_ct_bytes": 102, "env_bytes": 1670},
    # X-Wing sizes (message-protocol.js:27-28).
    "xwing": {"pubkey_bytes": 1216, "ciphertext_bytes": 1120,
              "mlkem768_ek": 1184, "mlkem768_ct": 1088, "x25519": 32},
    # The delivery.rs negative-test gap: the only corrupted-envelope
    # test flips the LAST byte (the AEAD tail). The harness counts
    # the byte-flip sites in delivery.rs and expects exactly this
    # shape (1 flip, at the last byte, 0 flips inside the KEM ct).
    "delivery_corrupt_flips": 1,
    # delivery.rs scan_a_page: 256 foreign outputs x 16 passes.
    "delivery_page_outputs": 256,
    "delivery_page_passes": 16,
    "delivery_page_trials": 4096,
    # Negative-case design (harness scan simulation): how many
    # corrupted-ciphertext trials, and at which byte offsets.
    "negative_ct_trials": 3,
    # FIPS 203 §7.2/§7.3 input-check expectations for the crate
    # model: EncapsKey::try_from_bytes DOES perform the §7.2 modulus
    # check (byte_decode(12) with `?` propagation + the ensure!
    # range validation at byte_fns.rs:107-108); DecapsKey::
    # try_from_bytes DOES verify H(ek). Corrected 4 Dec 2026: an
    # earlier version of this pack wrongly claimed the crate skipped
    # the modulus check. See audit/run_audit.py run_crate_checks.
    "crate_ek_modulus_check": True,
    "crate_dk_hash_check": True,
}
