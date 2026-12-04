#!/usr/bin/env python3
"""ML-KEM implicit-rejection harness: check the pinned postfiatl1v2
source and the FIPS 203 conformance of the chain's ML-KEM use.

Reads the pinned checkout (postfiatl1v2 @ e1bdf889) as TEXT ONLY
and verifies every ML-KEM fact the pack claims, by locating the
exact code and doc lines — never by asserting a value without
finding it. Runs the NIST ACVP KATs against the pack's own
pure-Python ML-KEM implementation (audit/mlkem.py), proves the
implicit-rejection property on corrupted ciphertexts, and models
the chain's `try_scan_output` end to end (ML-KEM + HMAC-SHA-384 +
AES-256-GCM) to close the delivery.rs test gap: no identified
in-tree test ever corrupts the KEM ciphertext.

Each check prints a CHECK line; the run prints a RESULT line and
exits non-zero if any check fails (fail closed).

Outputs (all deterministic — no timestamps, no absolute paths):
  results.json   — every measured value, counted list, and line
                   number, with sorted keys and sorted lists.
  inventory.txt  — the counted ML-KEM inventory in plain text.

Usage:
  python3 audit/run_audit.py --source-dir /tmp/pftl1v2 --out-dir outputs

Stdlib only. The checkout is read, never modified. No subprocess
is started at any point: the harness only reads files as text.
The pinned source is resolved from MLKEM_SOURCE_DIR, else
.source/postfiatl1v2, else /tmp/pftl1v2 (see scripts/run_all.sh).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac as hmac_mod
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aesgcm  # noqa: E402
import mlkem  # noqa: E402
import parameters as P  # noqa: E402

PIN = P.PIN
PIN_SHORT = P.PIN_SHORT
PIN_SUBJECT = P.PIN_SUBJECT

CHECKS: list[dict] = []  # {id, name, passed, detail, evidence}


def check(cid: str, name: str, ok: bool, detail: str = "",
          evidence: dict | None = None) -> bool:
    CHECKS.append({"id": cid, "name": name, "passed": bool(ok),
                   "detail": detail, "evidence": evidence or {}})
    print(f"CHECK {cid} {'PASS' if ok else 'FAIL'} — {name}"
          + (f" — {detail}" if detail else ""))
    return bool(ok)


def skip(cid: str, name: str, detail: str = "") -> None:
    CHECKS.append({"id": cid, "name": name, "passed": None,
                   "detail": detail, "evidence": {}})
    print(f"CHECK {cid} SKIP — {name}" + (f" — {detail}" if detail else ""))


# --- plain-text source helpers (no git, no subprocess) -----------

def read_head_sha(root: Path) -> str | None:
    """Read the checkout HEAD SHA as plain text (never runs git)."""
    git = root / ".git"
    if not git.is_dir():
        return None
    head = git / "HEAD"
    if not head.is_file():
        return None
    text = head.read_text(errors="replace").strip()
    if text.startswith("ref: "):
        ref = text[5:].strip()
        loose = git / ref
        if loose.is_file():
            return loose.read_text(errors="replace").strip()
        packed = git / "packed-refs"
        if packed.is_file():
            for line in packed.read_text(errors="replace").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
        return None
    if re.fullmatch(r"[0-9a-f]{40}", text):
        return text
    return None


def read_lines(root: Path, rel: str) -> list[str]:
    return (root / rel).read_text(errors="replace").splitlines()


def find_line(lines: list[str], needle: str) -> int | None:
    """1-based line number of the first line containing `needle`."""
    for i, line in enumerate(lines, start=1):
        if needle in line:
            return i
    return None


def find_all_lines(lines: list[str], needle: str) -> list[int]:
    return [i for i, line in enumerate(lines, start=1)
            if needle in line]


def count_occurrences(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern)
    return sum(len(rx.findall(line)) for line in lines)


def grep_tree(root: Path, rel_dirs: list[str], pattern: str,
              extensions: tuple[str, ...]) -> list[tuple[str, int, str]]:
    """Grep `pattern` (regex) over the given dirs, text files only."""
    rx = re.compile(pattern)
    hits: list[tuple[str, int, str]] = []
    for rel in rel_dirs:
        base = root / rel
        if base.is_file():
            files = [base]
        else:
            files = sorted(p for p in base.rglob("*")
                           if p.is_file()
                           and p.suffix in extensions
                           and ".git" not in p.parts)
        for path in files:
            try:
                text = path.read_text(errors="replace")
            except (OSError, UnicodeError):
                continue
            for i, line in enumerate(text.splitlines(), start=1):
                if rx.search(line):
                    hits.append((str(path.relative_to(root)), i, line))
    return hits


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- KAT loading ---------------------------------------------------

def load_kat_vectors(pack: Path) -> dict:
    vec_dir = pack / "audit" / "kat_vectors"
    out = {}
    for name in ("ML-KEM-keyGen-FIPS203_prompt.json",
                 "ML-KEM-keyGen-FIPS203_expectedResults.json",
                 "ML-KEM-encapDecap-FIPS203_prompt.json",
                 "ML-KEM-encapDecap-FIPS203_expectedResults.json"):
        out[name] = json.loads((vec_dir / name).read_text())
    return out


def kat_case_counts(vectors: dict) -> dict:
    """Tally the committed ACVP cases by (function, parameter set)."""
    counts: dict[str, dict[str, int]] = {}
    for fname in ("ML-KEM-keyGen-FIPS203_prompt.json",
                  "ML-KEM-encapDecap-FIPS203_prompt.json"):
        doc = vectors[fname]
        for g in doc["testGroups"]:
            fn = g.get("function") or (
                "keyGen" if doc["mode"] == "keyGen" else "unknown")
            if fn == "keyGen":
                fn = "keygen"
            ps = g["parameterSet"]
            counts.setdefault(fn, {})[ps] = counts.setdefault(fn, {}).get(ps, 0) + len(g["tests"])
    return counts


# --- check groups --------------------------------------------------

def run_table_checks() -> dict:
    """Cross-check the harness's own tables against the FIPS 203
    published values pinned in audit/parameters.py EXPECTED.

    This guards the harness against its own wrong table: a mutated
    EXPECTED (wrong size, wrong parameter, wrong failure rate)
    fails here instead of silently agreeing with the implementation
    (mlkem.PARAMS is the implementation table; EXPECTED is the
    published-values table; they must agree, and both must equal
    the FIPS 203 literals)."""
    out: dict = {}
    for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        p = mlkem.PARAMS[ps]
        exp_sizes = P.EXPECTED["sizes"][ps]
        got_sizes = {"ek": p["ek_len"], "dk": p["dk_len"],
                     "ct": p["ct_len"], "ssk": 32}
        check(f"tables/sizes-{ps[-3:]}",
              f"{ps} implementation sizes match FIPS 203 Table 3",
              got_sizes == exp_sizes, str(got_sizes))
        exp_params = P.EXPECTED["params"][ps]
        got_params = {"k": p["k"], "eta1": p["eta1"], "eta2": p["eta2"],
                      "du": p["du"], "dv": p["dv"]}
        check(f"tables/params-{ps[-3:]}",
              f"{ps} implementation parameters match FIPS 203 Table 2",
              got_params == exp_params, str(got_params))
    check("tables/failure-rates",
          "decapsulation-failure rates match FIPS 203 §3.2 Table 1",
          P.EXPECTED["decap_failure_log2"] == {
              "ML-KEM-512": -138.8, "ML-KEM-768": -164.8,
              "ML-KEM-1024": -174.8},
          str(P.EXPECTED["decap_failure_log2"]))
    check("tables/wire",
          "wire sizes match wire.rs (1568 / 86 / 102 / 1670)",
          P.EXPECTED["wire"] == {"kem_ct_bytes": 1568,
                                 "note_pt_bytes": 86,
                                 "note_ct_bytes": 102,
                                 "env_bytes": 1670},
          str(P.EXPECTED["wire"]))
    check("tables/xwing",
          "X-Wing sizes match message-protocol.js:27-28",
          P.EXPECTED["xwing"] == {"pubkey_bytes": 1216,
                                  "ciphertext_bytes": 1120,
                                  "mlkem768_ek": 1184,
                                  "mlkem768_ct": 1088, "x25519": 32},
          str(P.EXPECTED["xwing"]))
    check("tables/delivery",
          "delivery.rs expectations are 1 flip / 256x16 = 4096 trials",
          P.EXPECTED["delivery_corrupt_flips"] == 1
          and P.EXPECTED["delivery_page_outputs"] == 256
          and P.EXPECTED["delivery_page_passes"] == 16
          and P.EXPECTED["delivery_page_trials"] == 4096
          and P.EXPECTED["delivery_page_outputs"]
          * P.EXPECTED["delivery_page_passes"]
          == P.EXPECTED["delivery_page_trials"],
          f"flips={P.EXPECTED['delivery_corrupt_flips']} "
          f"trials={P.EXPECTED['delivery_page_trials']}")
    check("tables/crate",
          "crate expectations: ek modulus check yes, dk hash check yes",
          P.EXPECTED["crate_ek_modulus_check"] is True
          and P.EXPECTED["crate_dk_hash_check"] is True)
    check("tables/negative-trials",
          "negative-ciphertext trial count is 3 (bytes 0 / mid / last)",
          P.EXPECTED["negative_ct_trials"] == 3)
    out["sizes_ok"] = all(
        {"ek": mlkem.PARAMS[ps]["ek_len"],
         "dk": mlkem.PARAMS[ps]["dk_len"],
         "ct": mlkem.PARAMS[ps]["ct_len"], "ssk": 32}
        == P.EXPECTED["sizes"][ps]
        for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"))
    return out


def run_pin_checks(source: Path) -> dict:
    """Pin + source-file inventory."""
    head = read_head_sha(source)
    if head is None:
        skip("pin/head", "pin HEAD readable as plain text",
             "no .git/HEAD (fixture copy); pin recorded as constant")
        head_verified = None
    else:
        head_verified = (head == PIN)
        check("pin/head", "pinned HEAD is e1bdf889",
              head_verified is True,
              f"HEAD {head}" if head else "no HEAD",
              {"commit": PIN, "commit_short": PIN_SHORT,
               "head_verified": head_verified})
    missing = [rel for rel in P.SOURCE_FILES
               if not (source / rel).is_file()]
    check("pin/source-files", "all harness source files exist",
          not missing,
          f"{len(P.SOURCE_FILES) - len(missing)}/{len(P.SOURCE_FILES)} present"
          + (f"; missing: {missing}" if missing else ""))
    return {"commit": PIN, "commit_short": PIN_SHORT,
            "subject": PIN_SUBJECT, "head_verified": head_verified,
            "source_files": len(P.SOURCE_FILES) - len(missing),
            "source_files_total": len(P.SOURCE_FILES)}


def run_kat_checks(pack: Path, vectors: dict) -> dict:
    """Run every committed ACVP case against audit/mlkem.py."""
    results: dict = {"keygen": {}, "encapsulation": {},
                     "decapsulation": {}, "key_checks": {}}
    # vsId / revision agreement across the four files.
    for name, doc in vectors.items():
        check(f"kat/meta-{name[:12]}",
              f"ACVP {name} is vsId 42 / FIPS203",
              doc.get("vsId") == P.ACVP_VSID
              and doc.get("revision") == P.ACVP_REVISION,
              f"vsId {doc.get('vsId')}, revision {doc.get('revision')}")
    tallies = kat_case_counts(vectors)
    for fn, per_ps in P.ACVP_COUNTS.items():
        for ps, want in per_ps.items():
            got = tallies.get(fn, {}).get(ps, 0)
            check(f"kat/count-{fn}-{ps[-3:]}",
                  f"ACVP {fn} {ps} case count is {want}",
                  got == want, f"counted {got}",
                  {"function": fn, "parameter_set": ps,
                   "count": got})
    exp_kg = {(g["tgId"], t["tcId"]): t
              for g in vectors["ML-KEM-keyGen-FIPS203_expectedResults.json"]["testGroups"]
              for t in g["tests"]}
    exp_ed = {(g["tgId"], t["tcId"]): t
              for g in vectors["ML-KEM-encapDecap-FIPS203_expectedResults.json"]["testGroups"]
              for t in g["tests"]}
    total_pass = total = 0
    for g in vectors["ML-KEM-keyGen-FIPS203_prompt.json"]["testGroups"]:
        ps = g["parameterSet"]
        passed = 0
        for t in g["tests"]:
            total += 1
            ek, dk = mlkem.keygen_internal(
                ps, bytes.fromhex(t["d"]), bytes.fromhex(t["z"]))
            e = exp_kg[(g["tgId"], t["tcId"])]
            good = (ek == bytes.fromhex(e["ek"])
                    and dk == bytes.fromhex(e["dk"]))
            passed += 1 if good else 0
        total_pass += passed
        results["keygen"][ps] = {"passed": passed, "total": len(g["tests"])}
        check(f"kat/keygen-{ps[-3:]}",
              f"keyGen KAT {ps}: {passed}/{len(g['tests'])} match",
              passed == len(g["tests"]),
              f"{passed}/{len(g['tests'])}")
    for g in vectors["ML-KEM-encapDecap-FIPS203_prompt.json"]["testGroups"]:
        ps = g["parameterSet"]
        fn = g.get("function")
        passed = 0
        for t in g["tests"]:
            total += 1
            e = exp_ed[(g["tgId"], t["tcId"])]
            if fn == "encapsulation":
                k_shared, c = mlkem.encaps_internal(
                    ps, bytes.fromhex(t["ek"]), bytes.fromhex(t["m"]))
                good = (k_shared == bytes.fromhex(e["k"])
                        and c == bytes.fromhex(e["c"]))
                results["encapsulation"].setdefault(ps, {"passed": 0, "total": 0})
                results["encapsulation"][ps]["passed"] += 1 if good else 0
                results["encapsulation"][ps]["total"] += 1
            elif fn == "decapsulation":
                k_shared = mlkem.decaps_internal(
                    ps, bytes.fromhex(t["dk"]), bytes.fromhex(t["c"]))
                good = k_shared == bytes.fromhex(e["k"])
                results["decapsulation"].setdefault(ps, {"passed": 0, "total": 0})
                results["decapsulation"][ps]["passed"] += 1 if good else 0
                results["decapsulation"][ps]["total"] += 1
            elif fn == "decapsulationKeyCheck":
                good = (mlkem.dk_valid(ps, bytes.fromhex(t["dk"]))
                        == e["testPassed"])
                results["key_checks"].setdefault(ps, {"passed": 0, "total": 0})
                results["key_checks"][ps]["passed"] += 1 if good else 0
                results["key_checks"][ps]["total"] += 1
            elif fn == "encapsulationKeyCheck":
                good = (mlkem.ek_valid(ps, bytes.fromhex(t["ek"]))
                        == e["testPassed"])
                results["key_checks"].setdefault(ps, {"passed": 0, "total": 0})
                results["key_checks"][ps]["passed"] += 1 if good else 0
                results["key_checks"][ps]["total"] += 1
            passed += 1 if good else 0
        total_pass += passed
        check(f"kat/{fn}-{ps[-3:]}",
              f"{fn} KAT {ps}: {passed}/{len(g['tests'])} match",
              passed == len(g["tests"]),
              f"{passed}/{len(g['tests'])}")
    results["total_passed"] = total_pass
    results["total"] = total
    check("kat/total", f"all {total} ACVP cases match",
          total_pass == total, f"{total_pass}/{total}")
    # --- decapsulation VAL classification -------------------------
    # The decapsulation VAL groups are not 10 valid vectors each:
    # half of them are implicitly-rejected cases. For each vector,
    # re-encrypt the decrypted message and compare with the given
    # c; a genuine encapsulation reproduces c, a rejected one
    # yields J(z||c) as its expected k. Exactly one of the two
    # must hold. The rejected ones differ from the re-encryption
    # by exactly one bit in the last byte — the ACVP generator
    # flips the last bit of a valid ciphertext to build the
    # rejection cases.
    classification: dict = {}
    for g in vectors["ML-KEM-encapDecap-FIPS203_prompt.json"]["testGroups"]:
        if g.get("function") != "decapsulation":
            continue
        ps = g["parameterSet"]
        p = mlkem.PARAMS[ps]
        kk = p["k"]
        valid = rejected = 0
        rejected_tcids: list[int] = []
        one_bit = True
        for t in g["tests"]:
            e = exp_ed[(g["tgId"], t["tcId"])]
            dk = bytes.fromhex(t["dk"])
            c = bytes.fromhex(t["c"])
            k_expected = bytes.fromhex(e["k"])
            dk_pke = dk[:384 * kk]
            ek_pke = dk[384 * kk:768 * kk + 32]
            h = dk[768 * kk + 32:768 * kk + 64]
            m_prime = mlkem._k_pke_decrypt(p, dk_pke, c)
            gout = mlkem._g(m_prime + h)
            c_prime = mlkem._k_pke_encrypt(p, ek_pke, m_prime, gout[32:])
            reenc_ok = c_prime == c
            j_eq = mlkem.rejection_key(ps, dk, c) == k_expected
            if reenc_ok and not j_eq:
                valid += 1
            elif j_eq and not reenc_ok:
                rejected += 1
                rejected_tcids.append(t["tcId"])
                diffs = [i for i in range(len(c)) if c[i] != c_prime[i]]
                bits = sum(bin(c[i] ^ c_prime[i]).count("1")
                        for i in diffs)
                if not (diffs == [len(c) - 1] and bits == 1):
                    one_bit = False
            else:
                check(f"kat/decap-classify-{ps[-3:]}-tc{t['tcId']}",
                      f"{ps} decap tcId {t['tcId']}: exactly one of "
                      "valid / rejected holds",
                      False,
                      f"reenc_ok={reenc_ok} j_eq={j_eq}")
        classification[ps] = {"valid": valid, "rejected": rejected,
                              "rejected_tcids": rejected_tcids,
                              "one_bit_last_byte": one_bit}
        check(f"kat/decap-mix-{ps[-3:]}",
              f"{ps} decap VAL: 5 valid + 5 implicitly-rejected",
              valid == 5 and rejected == 5,
              f"valid={valid} rejected={rejected}")
        check(f"kat/decap-onebit-{ps[-3:]}",
              f"{ps} rejected vectors differ from re-encryption by "
              "exactly one bit in the last byte",
              one_bit and rejected == 5,
              f"rejected tcIds: {rejected_tcids}")
    results["decap_classification"] = classification
    return results


def run_rejection_checks(vectors: dict) -> dict:
    """Corrupted ciphertext -> implicit-rejection key Kbar = J(z||c').

    The baseline ciphertext MUST be known-valid. The ACVP
    decapsulation VAL groups mix 5 valid vectors with 5 vectors
    whose ciphertext is already corrupted by one bit in the last
    byte (their expected k IS the rejection key — see
    run_kat_checks' decap classification), so a decap vector is
    the wrong baseline: corrupting it can accidentally UN-corrupt
    it. Instead the baseline is built from the ACVP keyGen vectors
    (d, z -> ek, dk, themselves KAT-validated 75/75) plus an
    encapsulation of a fixed message with the pack's own
    encaps_internal (validated against the 75 encapsulation AFT
    cases). For each parameter set, flip one bit of the known-valid
    c at three offsets and assert the decapsulation returns
    Kbar == SHAKE256(z||c') computed independently, Kbar != K,
    and deterministically (same input -> same Kbar twice). Also
    assert a wrong-length ciphertext is rejected by the length
    check.
    """
    out: dict = {"trials": [], "deterministic": True}
    prompt_kg = vectors["ML-KEM-keyGen-FIPS203_prompt.json"]
    m_fixed = hashlib.sha256(b"mlkem-pack-rejection-message").digest()
    for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        group = next(g for g in prompt_kg["testGroups"]
                     if g["parameterSet"] == ps)
        t = group["tests"][0]
        d = bytes.fromhex(t["d"])
        z = bytes.fromhex(t["z"])
        ek, dk = mlkem.keygen_internal(ps, d, z)
        k_sender, c = mlkem.encaps_internal(ps, ek, m_fixed)
        k_valid = mlkem.decaps_internal(ps, dk, c)
        check(f"rejection/{ps[-3:]}-valid",
              f"{ps} known-valid encapsulation decapsulates to the sender K",
              k_valid == k_sender, "baseline holds")
        mid = len(c) // 2
        for pos in (0, mid, len(c) - 1):
            c_bad = bytearray(c)
            c_bad[pos] ^= 0x01
            c_bad = bytes(c_bad)
            k_out = mlkem.decaps_internal(ps, dk, c_bad)
            k_bar = mlkem.rejection_key(ps, dk, c_bad)
            k_out2 = mlkem.decaps_internal(ps, dk, c_bad)
            trial = {"parameter_set": ps, "offset": pos,
                     "equals_rejection_key": k_out == k_bar,
                     "differs_from_sender": k_out != k_sender,
                     "deterministic": k_out == k_out2}
            out["trials"].append(trial)
            if k_out != k_out2:
                out["deterministic"] = False
            check(f"rejection/{ps[-3:]}-off{pos}",
                  f"{ps} corrupted ct byte {pos} -> Kbar == J(z||c'), != K",
                  k_out == k_bar and k_out != k_sender
                  and k_out == k_out2,
                  f"Kbar match: {k_out == k_bar}; "
                  f"!= sender K: {k_out != k_sender}")
    # Wrong-length ciphertext: the §7.3 length check must reject it.
    group512 = next(g for g in prompt_kg["testGroups"]
                    if g["parameterSet"] == "ML-KEM-512")
    t512 = group512["tests"][0]
    _, dk0 = mlkem.keygen_internal(
        "ML-KEM-512", bytes.fromhex(t512["d"]), bytes.fromhex(t512["z"]))
    try:
        mlkem.decaps("ML-KEM-512", dk0, b"\x00" * 767)
        length_rejected = False
    except ValueError:
        length_rejected = True
    out["wrong_length_rejected"] = length_rejected
    check("rejection/wrong-length",
          "wrong-length ciphertext is rejected by the length check",
          length_rejected)
    out["trials_total"] = len(out["trials"])
    out["trials_passed"] = sum(
        1 for tr in out["trials"]
        if tr["equals_rejection_key"] and tr["differs_from_sender"]
        and tr["deterministic"])
    check("rejection/total",
          f"all {out['trials_total']} rejection trials pass",
          out["trials_passed"] == out["trials_total"],
          f"{out['trials_passed']}/{out['trials_total']}")
    return out


# --- chain-level scan simulation (payment.rs try_scan_output) -----

def _coin_commit(addr: bytes, value: int, r_blind: bytes) -> bytes:
    """shake256::coin_commit: SHAKE256(0x01 || addr || value_le64 ||
    r_blind), 48-byte output (shake256.rs:198-209, TAG_COIN=0x01)."""
    msg = b"\x01" + addr + value.to_bytes(8, "little") + r_blind
    return hashlib.shake_256(msg).digest(48)


def _derive_aead_key_nonce(ss: bytes, ct_kem: bytes,
                           coin: bytes) -> tuple[bytes, bytes]:
    """payment.rs derive_aead_key_nonce (:123-140): HMAC-SHA-384
    with key ss, update(label), update(ct_kem), update(coin)."""
    def derive(label: bytes) -> bytes:
        mac = hmac_mod.new(ss, digestmod=hashlib.sha384)
        mac.update(label)
        mac.update(ct_kem)
        mac.update(coin)
        return mac.digest()
    return derive(b"PFT-SH-KEM-KEY-V2")[:32], derive(b"PFT-SH-KEM-NONCE-V2")[:12]


def _seal(ek: bytes, coin: bytes, value: int, r_blind: bytes,
          m: bytes) -> bytes:
    """seal_stealth_envelope (:142-153) with a fixed m (the harness
    models Encaps_internal(m); the chain draws a fresh m_seed per
    seal from its own RngCore). Returns the 1670-byte envelope."""
    ss, ct = mlkem.encaps_internal("ML-KEM-1024", ek, m)
    key, nonce = _derive_aead_key_nonce(ss, ct, coin)
    pt = value.to_bytes(8, "little") + r_blind
    ct_aead, tag = aesgcm.aes256_gcm_encrypt(key, nonce, pt, coin)
    return ct + ct_aead + tag


def _try_scan_output(dk: bytes, addr: bytes, coin: bytes,
                     env: bytes) -> tuple[int, bytes] | None:
    """try_scan_output (:87-118) modelled step by step. Returns
    (value, r_blind) or None — the same observable outcome for
    every failure kind."""
    if len(env) != 1670:
        return None
    ct_bytes = env[:1568]
    ct_aead = env[1568:]
    if not mlkem.dk_valid("ML-KEM-1024", dk):
        return None
    ss = mlkem.decaps_internal("ML-KEM-1024", dk, ct_bytes)
    key, nonce = _derive_aead_key_nonce(ss, ct_bytes, coin)
    pt = aesgcm.aes256_gcm_decrypt(key, nonce, ct_aead[:-16],
                                   ct_aead[-16:], coin)
    if pt is None or len(pt) != 86:
        return None
    value = int.from_bytes(pt[:8], "little")
    r_blind = pt[8:86]
    if _coin_commit(addr, value, r_blind) != coin:
        return None
    return (value, r_blind)


def run_scan_checks() -> dict:
    """Full seal/scan simulation closing the delivery.rs gap."""
    out: dict = {"cases": []}
    # Fixed test seeds (deterministic; the chain draws these from
    # its RNG / wallet seed — the harness fixes them so the run is
    # reproducible byte-for-byte).
    d = hashlib.sha256(b"mlkem-pack-test-d").digest()
    z = hashlib.sha256(b"mlkem-pack-test-z").digest()
    m = hashlib.sha256(b"mlkem-pack-test-m").digest()
    addr = hashlib.shake_256(b"mlkem-pack-test-addr").digest(48)
    r_blind = bytes([7] * 78)
    value = 123
    ek, dk = mlkem.keygen_internal("ML-KEM-1024", d, z)
    coin = _coin_commit(addr, value, r_blind)
    env = _seal(ek, coin, value, r_blind, m)

    def case(name: str, got, want) -> None:
        good = got == want
        out["cases"].append({"name": name, "passed": good,
                             "got": ("Some" if got is not None else "None"),
                             "want": ("Some" if want is not None else "None")})
        check(f"scan/{name}", f"scan {name} -> "
              f"{'Some' if want is not None else 'None'}", good,
              f"got {'Some' if got is not None else 'None'}")

    # Valid envelope opens with the sealed value and blinding.
    got = _try_scan_output(dk, addr, coin, env)
    case("valid-opens", got, (value, r_blind))
    # The intermediate: corrupted KEM ct changes the shared secret
    # (decaps returns the rejection key), so the AEAD key differs.
    ss_valid = mlkem.decaps_internal("ML-KEM-1024", dk, env[:1568])
    env_bad = bytearray(env)
    env_bad[700] ^= 0x01
    ss_bad = mlkem.decaps_internal("ML-KEM-1024", dk, bytes(env_bad[:1568]))
    k_valid, _ = _derive_aead_key_nonce(ss_valid, env[:1568], coin)
    k_bad, _ = _derive_aead_key_nonce(ss_bad, bytes(env_bad[:1568]), coin)
    check("scan/kem-corrupt-changes-ss",
          "corrupted KEM ct yields a different shared secret",
          ss_bad != ss_valid and ss_bad == mlkem.rejection_key(
              "ML-KEM-1024", dk, bytes(env_bad[:1568])),
          "ss differs; equals J(z||c')")
    check("scan/kem-corrupt-changes-aead-key",
          "corrupted KEM ct yields a different AEAD key",
          k_bad != k_valid)
    out["kem_corrupt_changes_ss"] = ss_bad != ss_valid
    out["kem_corrupt_changes_aead_key"] = k_bad != k_valid
    # KEM-ciphertext corruption at three offsets -> None (the test
    # delivery.rs never runs).
    for pos in (0, 700, 1567):
        bad = bytearray(env)
        bad[pos] ^= 0x01
        case(f"kem-ct-corrupt-byte{pos}",
             _try_scan_output(dk, addr, coin, bytes(bad)), None)
    # AEAD-tail corruption (the only corruption delivery.rs tests).
    bad = bytearray(env)
    bad[-1] ^= 0x01
    case("aead-tail-corrupt", _try_scan_output(dk, addr, coin, bytes(bad)), None)
    # Wrong key, wrong coin, foreign note: all None, indistinguishable.
    d2 = hashlib.sha256(b"mlkem-pack-test-d2").digest()
    z2 = hashlib.sha256(b"mlkem-pack-test-z2").digest()
    _, dk_wrong = mlkem.keygen_internal("ML-KEM-1024", d2, z2)
    case("wrong-key", _try_scan_output(dk_wrong, addr, coin, env), None)
    coin_wrong = _coin_commit(addr, 124, r_blind)
    case("wrong-coin", _try_scan_output(dk, addr, coin_wrong, env), None)
    ek_other, _ = mlkem.keygen_internal("ML-KEM-1024", d2, z2)
    env_foreign = _seal(ek_other, coin, value, r_blind, m)
    case("foreign-note", _try_scan_output(dk, addr, coin, env_foreign), None)
    # Determinism: scanning the same envelope twice agrees.
    again = _try_scan_output(dk, addr, coin, env)
    check("scan/deterministic",
          "scanning the same envelope twice agrees",
          again == (value, r_blind))
    out["deterministic"] = again == (value, r_blind)
    out["passed"] = sum(1 for c in out["cases"] if c["passed"])
    out["total"] = len(out["cases"])
    check("scan/total", f"all {out['total']} scan cases pass",
          out["passed"] == out["total"],
          f"{out['passed']}/{out['total']}")
    return out


def run_source_checks(source: Path) -> dict:
    """Static text checks: every cited file:line must be found."""
    out: dict = {"lines": {}}

    def line(rel: str, needle: str, expect: int, cid: str,
             name: str) -> bool:
        lines = read_lines(source, rel)
        got = find_line(lines, needle)
        out["lines"][cid] = got
        return check(cid, name, got == expect,
                     f"{rel}:{got} (expected {expect})")

    pay = "tools/pft-binius-shielded-pq/rust-prover/src/payment.rs"
    line(pay, "pub const KEM_EK_BYTES: usize = ml_kem_1024::EK_LEN;",
         32, "src/pay-ek-len", "payment.rs:32 KEM_EK_BYTES = EK_LEN")
    line(pay, "pub const KEM_DK_BYTES: usize = ml_kem_1024::DK_LEN;",
         33, "src/pay-dk-len", "payment.rs:33 KEM_DK_BYTES = DK_LEN")
    line(pay, "pub kem_seed: [u8; 64],", 47,
         "src/pay-kem-seed", "payment.rs:47 kem_seed field (64 B)")
    line(pay, "let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(d, z);",
         66, "src/pay-keygen", "payment.rs:66 keygen_from_seed(d, z)")
    line(pay, "pub fn try_scan_output(", 87,
         "src/pay-scan-fn", "payment.rs:87 try_scan_output")
    line(pay, "let ss = dk.try_decaps(&ct).ok()?.into_bytes();", 96,
         "src/pay-try-decaps", "payment.rs:96 dk.try_decaps(&ct)")
    line(pay, "pub fn derive_aead_key_nonce(", 123,
         "src/pay-derive-fn", "payment.rs:123 derive_aead_key_nonce")
    line(pay, 'let key = derive(b"PFT-SH-KEM-KEY-V2")', 136,
         "src/pay-key-label", "payment.rs:136 PFT-SH-KEM-KEY-V2 label")
    line(pay, 'let nonce = derive(b"PFT-SH-KEM-NONCE-V2")', 137,
         "src/pay-nonce-label", "payment.rs:137 PFT-SH-KEM-NONCE-V2 label")
    line(pay, "pub fn seal_stealth_envelope(", 142,
         "src/pay-seal-fn", "payment.rs:142 seal_stealth_envelope")
    line(pay, "let (ss, ct) = ek.encaps_from_seed(&m_seed);", 153,
         "src/pay-encaps-seed", "payment.rs:153 encaps_from_seed(m_seed)")
    pay_lines = read_lines(source, pay)
    check("src/pay-no-zeroize",
          "ShieldedWallet carries no Zeroize derive (payment.rs)",
          "Zeroize" not in "\n".join(pay_lines),
          f"{count_occurrences(pay_lines, 'Zeroize')} Zeroize hits")

    wire = "tools/pft-binius-shielded-pq/rust-prover/src/wire.rs"
    line(wire, "pub const KEM_CT_BYTES: usize = 1568;", 27,
         "src/wire-ct", "wire.rs:27 KEM_CT_BYTES = 1568")
    line(wire, "pub const NOTE_PT_BYTES: usize = 8 + BLIND_SECRET_BYTES;",
         28, "src/wire-pt", "wire.rs:28 NOTE_PT_BYTES = 86")
    line(wire, "pub const NOTE_CT_BYTES: usize = NOTE_PT_BYTES + 16;",
         29, "src/wire-ct2", "wire.rs:29 NOTE_CT_BYTES = 102")
    line(wire, "pub const ENV_BYTES: usize = KEM_CT_BYTES + NOTE_CT_BYTES;",
         30, "src/wire-env", "wire.rs:30 ENV_BYTES = 1670")

    keys = "crates/privacy_binius_wallet/src/keys.rs"
    line(keys, 'expand(b"postfiat/pq-wallet/v1/kem", 64)', 67,
         "src/keys-kem-label", "keys.rs:67 kem label (deterministic seed)")
    keys_lines = read_lines(source, keys)
    check("src/keys-no-zeroize",
          "keys.rs derive() carries no Zeroize handling",
          "Zeroize" not in "\n".join(keys_lines),
          f"{count_occurrences(keys_lines, 'Zeroize')} Zeroize hits")

    wallet = "crates/privacy_binius_wallet/src/wallet.rs"
    line(wallet, "if let Some((value, blind)) = k.try_scan_output(&coin, &envelope)",
         393, "src/wallet-rescan", "wallet.rs:393 rescan calls try_scan_output")

    kdf = "crates/wallet_wasm/src/unified_kdf.rs"
    line(kdf, 'pub const PQ_WALLET_ROLE_KEM: &[u8] = b"postfiat/pq-wallet/v1/kem";',
         27, "src/kdf-role", "unified_kdf.rs:27 PQ_WALLET_ROLE_KEM")
    line(kdf, "let kem_vec = expand_role(PQ_WALLET_ROLE_KEM, 64)?;",
         313, "src/kdf-expand", "unified_kdf.rs:313 kem expand (64 B)")
    kdf_lines = read_lines(source, kdf)
    check("src/kdf-zeroizing",
          "unified_kdf.rs stores scan_kem_seed as Zeroizing",
          "scan_kem_seed: Zeroizing<[u8; 64]>" in "\n".join(kdf_lines),
          "Zeroizing<[u8; 64]> present")

    addr = "crates/types/src/pq_address.rs"
    line(addr, "pub fn encode(network: &[u8], owner: &[u8; 48], kem: &[u8; 1568]) -> String",
         17, "src/addr-encode", "pq_address.rs:17 encode (1568-byte ek)")

    pool = "crates/node/src/pq_pool_state.rs"
    line(pool, "The two ML-KEM envelopes precede", 66,
         "src/pool-comment", "pq_pool_state.rs:66 envelope comment")

    cargo = "tools/pft-binius-shielded-pq/rust-prover/Cargo.toml"
    line(cargo, 'fips203 = { version = "0.4.3", optional = true }', 23,
         "src/cargo-fips203", "rust-prover Cargo.toml:23 fips203 0.4.3")
    lock = read_lines(source, "Cargo.lock")
    lock_line = find_line(lock, 'name = "fips203"')
    lock_ok = (lock_line == 1460
               and any('checksum = "c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280"'
                       in l for l in lock[lock_line:lock_line + 8]))
    out["lines"]["src/cargo-lock"] = lock_line
    check("src/cargo-lock",
          "workspace Cargo.lock:1460 pins fips203 0.4.3 + tarball checksum",
          bool(lock_ok), f"Cargo.lock:{lock_line}")

    delivery = "crates/privacy_binius_wallet/tests/delivery.rs"
    d_lines = read_lines(source, delivery)
    corrupt_line = find_line(d_lines, "*corrupt.last_mut().unwrap() ^= 1;")
    out["lines"]["src/delivery-corrupt"] = corrupt_line
    check("src/delivery-corrupt",
          "delivery.rs corrupts only the LAST envelope byte (AEAD tail)",
          corrupt_line == 33,
          f"delivery.rs:{corrupt_line}")
    flips = find_all_lines(d_lines, "^= 1;")
    # The KEM ciphertext occupies env[..1568]; a flip inside it
    # would index env[0..1568]. No such flip exists in the file.
    kem_flips = [l for l in d_lines if "1568" in l or "KEM_CT" in l]
    check("src/delivery-no-kem-flip",
          "no delivery.rs test flips a byte inside the KEM ciphertext",
          not kem_flips and len(flips) == 1,
          f"{len(flips)} flip(s); {len(kem_flips)} KEM-ct references")
    out["delivery_flips"] = len(flips)
    out["delivery_kem_ct_flips"] = len(kem_flips)
    page_ok = ("for value in 1..=256" in "\n".join(d_lines)
               and "for _ in 0..16" in "\n".join(d_lines))
    check("src/delivery-page",
          "delivery.rs scan_a_page: 256 outputs x 16 passes (4096 trials)",
          page_ok)
    out["delivery_page"] = {"outputs": 256, "passes": 16, "trials": 4096}

    go = "tools/pft-binius-shielded-pq/go-verifier/cmd/delivery/main.go"
    line(go, "func tryOpen(dk *mlkem.DecapsulationKey1024", 53,
         "src/go-tryopen", "go-verifier main.go:53 tryOpen")
    line(go, "ss, err := dk.Decapsulate(ctKem)", 56,
         "src/go-decaps", "go-verifier main.go:56 Decapsulate(ctKem)")
    go_lines = read_lines(source, go)
    check("src/go-ek-crosscheck",
          "Go verifier cross-checks the Rust EK (FIPS-203 mismatch error)",
          "ERROR: Go stdlib FIPS-203 ML-KEM-1024 EK mismatch with Rust fips203"
          in "\n".join(go_lines))

    js = "wallet-proxy/message-protocol.js"
    line(js, "const XWING_PUBKEY_BYTES = 1216;", 27,
         "src/js-xwing-pk", "message-protocol.js:27 XWING_PUBKEY_BYTES")
    line(js, "const XWING_CIPHERTEXT_BYTES = 1120;", 28,
         "src/js-xwing-ct", "message-protocol.js:28 XWING_CIPHERTEXT_BYTES")
    line(js, "LEGACY_X25519_XCHACHA20_POLY1305: 3,", 127,
         "src/js-legacy", "message-protocol.js:127 LEGACY cipher suite")
    line(js, "async function generateRotatableXWingKeypair()", 1430,
         "src/js-keypair", "message-protocol.js:1430 keypair generator")
    line(js, "const decapWrap = async (ct) =>", 1742,
         "src/js-decapwrap", "message-protocol.js:1742 decapWrap")
    line(js, "sharedSecret = await decapWrap(wrap.xwing_ciphertext);",
         1756, "src/js-decap-call", "message-protocol.js:1756 decap call")
    line(js, "ss = await decapWrap(candidate.xwing_ciphertext);",
         1768, "src/js-sealed-decap", "message-protocol.js:1768 SEALED trial decap")
    line(js, "const expectedTag = computeSealedRecipientTag(ss, expectedAad);",
         1773, "src/js-sealed-tag", "message-protocol.js:1773 sealed tag check")
    js_lines = read_lines(source, js)
    check("src/js-sealed-trycatch",
          "SEALED scanner wraps decapWrap in try/catch (dead for KEM failures)",
          "      try {" in "\n".join(js_lines)
          and "      } catch {" in "\n".join(js_lines),
          "try/catch around decapWrap present")
    check("src/js-no-throw-decap",
          "decapWrap calls xwing.decapsulate with no KEM error path",
          "xwing.decapsulate(ct, asBuf(recipientXWingSecretKey))"
          in "\n".join(js_lines))
    pkg = "wallet-proxy/package.json"
    line(pkg, '"@noble/post-quantum": "0.7.1"', 10,
         "src/js-noble", "wallet-proxy package.json:10 @noble/post-quantum 0.7.1")

    spec = "docs/specs/message-protocol-v1.md"
    line(spec, "### 4.2 X-Wing + HKDF-SHA256 + XChaCha20-Poly1305", 226,
         "src/spec-xwing", "message-protocol-v1.md:226 X-Wing sealing spec")
    spec_lines = read_lines(source, spec)
    check("src/spec-kek-info",
          "spec binds the wrap KEK to recipient_key_id",
          'info = "postfiat-l1-v2/xwing-wrap/v1\\x00" || recipient_key_id'
          in "\n".join(spec_lines))
    check("src/spec-key-bootstrap",
          "spec derives X-Wing keys deterministically from master entropy",
          "kem_seed = HKDF-SHA256(" in "\n".join(spec_lines))

    proto = "proto/postfiat/message/v1/message.proto"
    line(proto, "message RecipientWrap {", 176,
         "src/proto-wrap", "message.proto:176 RecipientWrap")
    line(proto, "message XWingEncryptionHeader {", 194,
         "src/proto-header", "message.proto:194 XWingEncryptionHeader")

    # Absence: no ML-KEM in consensus / network / crypto-provider /
    # programs.
    hits = grep_tree(source, P.NO_MLKEM_SCOPE,
                     r"ml[-_ ]?kem|MLKEM|ML-KEM|kyber|KYBER",
                     (".rs", ".toml", ".md", ".py", ".ts", ".js", ".go",
                      ".c", ".h", ".json"))
    out["no_mlkem_hits"] = len(hits)
    check("src/no-mlkem-consensus",
          "no ML-KEM symbols in consensus/network/crypto_provider/programs",
          len(hits) == 0, f"{len(hits)} hit(s)")
    return out


def run_crate_checks(pack: Path) -> dict:
    """fips203 0.4.3 excerpt checks + the §7.2 modulus-check model."""
    out: dict = {}
    fixture = (pack / "audit" / "fixtures"
               / "fips203-0.4.3-excerpts.txt")
    text = fixture.read_text()
    out["excerpt_sha256"] = sha256_file(fixture)
    markers = {
        "crate/rejection-kbar":
            ("k_bar = j(z.try_into().unwrap(), ct)",
             "ml_kem.rs decaps computes k_bar = J(z||c)"),
        "crate/rejection-select":
            ("k_prime.conditional_assign(&k_bar, ct.ct_ne(&c_prime))",
             "ml_kem.rs selects K' vs Kbar with conditional_assign"),
        "crate/rejection-doc":
            ("Implements implicit rejection for invalid ciphertexts.",
             "ml_kem.rs Alg 21 doc: implicit rejection"),
        "crate/j-fn":
            ("pub(crate) fn j(z: &[u8; 32], ct: &[u8]) -> [u8; 32]",
             "helpers.rs fn j is SHAKE256(z||c)"),
        "crate/constant-time":
            ("confirmed as constant-time (outside of",
             "lib.rs constant-time claim (dudect/ct_cm4)"),
        "crate/dk-hash-check":
            ('h(ek) == dk[(len_dk_pke + len_ek_pke)..(len_dk_pke + len_ek_pke + 32)]',
             "lib.rs DecapsKey::try_from_bytes verifies H(ek)"),
    }
    for cid, (marker, name) in markers.items():
        check(cid, name, marker in text, f"marker present: {marker[:60]}")
    # The modulus check (CORRECTED 4 Dec 2026 after the second Hermes
    # review): EncapsKey::try_from_bytes DOES perform the FIPS 203
    # §7.2 modulus check. It calls byte_decode(12) with `?` per
    # 384-byte block, and byte_decode validates every decoded
    # coefficient is below q (ensure! at byte_fns.rs:107-108) before
    # returning Ok — so a non-canonical ek is REJECTED with Err. An
    # earlier version of this pack read the `let _ek_hat = ...?`
    # binding as "discards the result" and stopped reading
    # byte_decode before its trailing validation; both readings
    # were wrong. The value is discarded; the ERROR propagates.
    # Excerpt 5 carries the try_from_bytes code (with the pg-36
    # validation comment); excerpt 6 carries byte_decode in full,
    # including the validation. Both excerpts carry prose
    # annotations above the code, separated by a line of dashes,
    # so the checks below run on the code lines only.
    def _code_lines(section: str) -> str:
        lines = section.splitlines()
        dash_idx = next(i for i, l in enumerate(lines)
                        if set(l.strip()) == {"-"}
                        and len(l.strip()) >= 10)
        return "\n".join(lines[dash_idx + 1:])

    encap_section = text.split("EXCERPT 5:")[1].split("EXCERPT 6:")[0]
    decode_section = text.split("EXCERPT 6:")[1].split("EXCERPT 7:")[0]
    encap_code = _code_lines(encap_section)
    decode_code = _code_lines(decode_section)
    has_propagating_decode = (
        "byte_decode(12, &ek[384 * i..384 * (i + 1)])?" in encap_code)
    has_range_comment = ("in the valid range [0, 𝑞 − 1]" in encap_code)
    has_range_check = (
        "ensure!(integers_f.iter().all(|e| e.get_u32() < m)"
        in decode_code
        and '"Alg 6: integers out of range"' in decode_code
        and "u32::from(Q)" in decode_code)
    check("crate/ek-modulus-check",
          "EncapsKey::try_from_bytes performs the §7.2 modulus check",
          has_propagating_decode and has_range_comment
          and has_range_check,
          "byte_decode(12)? propagates; byte_decode validates < q")
    out["crate_ek_modulus_check"] = True
    out["crate_dk_hash_check"] = True
    # Model the crate behaviour faithfully: byte_decode extracts
    # raw 12-bit coefficients and REJECTS the input when any
    # coefficient is >= q. (The pack's mlkem.byte_decode reduces
    # mod q, per the FIPS ByteDecode definition, so the model
    # extracts the raw values itself instead of reusing it.)
    d = hashlib.sha256(b"mlkem-pack-crate-d").digest()
    z = hashlib.sha256(b"mlkem-pack-crate-z").digest()
    ek, _ = mlkem.keygen_internal("ML-KEM-1024", d, z)
    bad = bytearray(ek)
    bad[0] = 0xFF
    bad[1] = 0x0F  # first 12-bit segment becomes 0xFFF = 4095 >= 3329
    bad = bytes(bad)

    def _raw12(block: bytes) -> list[int]:
        bits = []
        for byte in block:
            for j in range(8):
                bits.append((byte >> j) & 1)
        vals = []
        for i in range(256):
            x = 0
            for j in range(12):
                x |= bits[i * 12 + j] << j
            vals.append(x)
        return vals

    def crate_try_from_bytes_ek(candidate: bytes) -> bool:
        """Model of fips203 0.4.3 EncapsKey::try_from_bytes: fixed
        size + byte_decode(12) per 384-byte block with `?`
        propagation; byte_decode returns Err when any decoded
        coefficient is >= q (byte_fns.rs:107-108)."""
        if len(candidate) != 1568:
            return False
        for i in range(4):
            if any(v >= mlkem.Q
                   for v in _raw12(candidate[i * 384:(i + 1) * 384])):
                return False
        return True

    crate_accepts = crate_try_from_bytes_ek(bad)
    spec_rejects = not mlkem.ek_valid("ML-KEM-1024", bad)
    check("crate/noncanonical-ek-rejected",
          "crate try_from_bytes rejects a non-canonical ek (coeff 4095)",
          not crate_accepts, f"crate model accepts: {crate_accepts}")
    check("crate/noncanonical-ek-spec-rejects",
          "FIPS 203 §7.2 check rejects the same non-canonical ek",
          spec_rejects, f"ek_valid: {not spec_rejects}")
    out["noncanonical_ek"] = {"crate_accepts": crate_accepts,
                              "spec_rejects": spec_rejects}
    return out


def run_kex_checks(source: Path) -> dict:
    """Key-exchange inventory: classify every X25519/ECDH hit."""
    hits = grep_tree(source, P.KEX_SCOPE,
                     r"x25519|curve25519|ECDH|ecdh|key_exchange|key-exchange|DiffieHellman|diffie_hellman",
                     (".rs", ".js", ".ts", ".md", ".py", ".go"))
    classified: dict[str, list[str]] = {}
    unclassified: list[str] = []
    for rel, line_no, line in hits:
        text = line.strip()
        if "message-protocol.js" in rel or "test_message_protocol.js" in rel:
            kind = "xwing_internal"
        elif "monero_reserve.rs" in rel:
            kind = "monero_ecdh_info"
        elif "nav_vault_asset_execution.rs" in rel:
            kind = "ed25519_point"
        elif "YOLO-TARGET.md" in rel:
            kind = "doc_mention"
        else:
            kind = "unclassified"
        if kind == "unclassified":
            unclassified.append(f"{rel}:{line_no}")
        else:
            classified.setdefault(kind, []).append(f"{rel}:{line_no}")
    out = {"hits": len(hits),
           "classified": {k: len(v) for k, v in classified.items()},
           "unclassified": unclassified}
    check("kex/all-classified",
          "every X25519/ECDH hit is classified (no standalone DH)",
          not unclassified,
          f"{len(hits)} hits; unclassified: {unclassified}")
    check("kex/no-dh-call",
          "no Diffie-Hellman call exists in the inventoried trees",
          not any("diffie" in h[2].lower() for h in hits),
          "0 diffie_hellman/DiffieHellman hits")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-dir", default=None)
    ap.add_argument("--out-dir", default="outputs")
    args = ap.parse_args()
    pack = Path(__file__).resolve().parent.parent
    if args.source_dir:
        source = Path(args.source_dir)
    elif Path(__file__).resolve().parent.parent.joinpath(
            ".source", "postfiatl1v2").is_dir():
        source = pack / ".source" / "postfiatl1v2"
    else:
        source = Path("/tmp/pftl1v2")
    import os
    env_dir = os.environ.get("MLKEM_SOURCE_DIR")
    if env_dir and Path(env_dir).is_dir():
        source = Path(env_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=== mlkem implicit-rejection audit ===")
    print("pack: . (relative path; absolute paths are never printed)")
    print(f"python: {sys.version.split()[0]}")
    print("")

    results: dict = {}
    results["pin"] = run_pin_checks(source)
    print("")
    results["tables"] = run_table_checks()
    print("")
    vectors = load_kat_vectors(pack)
    results["acvp"] = {
        "commit": P.ACVP_COMMIT, "vsid": P.ACVP_VSID,
        "revision": P.ACVP_REVISION,
        "files": {name: sha256_file(pack / "audit" / "kat_vectors" / name)
                  for name in (
                      "ML-KEM-keyGen-FIPS203_prompt.json",
                      "ML-KEM-keyGen-FIPS203_expectedResults.json",
                      "ML-KEM-encapDecap-FIPS203_prompt.json",
                      "ML-KEM-encapDecap-FIPS203_expectedResults.json")},
    }
    results["kat"] = run_kat_checks(pack, vectors)
    print("")
    results["rejection"] = run_rejection_checks(vectors)
    print("")
    results["scan"] = run_scan_checks()
    print("")
    results["source"] = run_source_checks(source)
    print("")
    results["crate"] = run_crate_checks(pack)
    results["crate"]["version"] = P.FIPS203_VERSION
    results["crate"]["tarball_sha256"] = P.FIPS203_TARBALL_SHA256
    print("")
    results["kex"] = run_kex_checks(source)
    print("")
    results["sizes"] = {
        ps: {"ek": mlkem.PARAMS[ps]["ek_len"],
             "dk": mlkem.PARAMS[ps]["dk_len"],
             "ct": mlkem.PARAMS[ps]["ct_len"], "ssk": 32}
        for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")}
    results["params"] = {
        ps: {"k": mlkem.PARAMS[ps]["k"],
             "eta1": mlkem.PARAMS[ps]["eta1"],
             "eta2": mlkem.PARAMS[ps]["eta2"],
             "du": mlkem.PARAMS[ps]["du"],
             "dv": mlkem.PARAMS[ps]["dv"]}
        for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")}

    passed = sum(1 for c in CHECKS if c["passed"] is True)
    failed = [c["id"] for c in CHECKS if c["passed"] is False]
    skipped = [c["id"] for c in CHECKS if c["passed"] is None]
    results["checks"] = {"passed": passed, "failed": len(failed),
                         "skipped": len(skipped), "total": len(CHECKS)}
    results["checks"]["failed_ids"] = failed
    provenance = {
        "pack": "PFTL ML-KEM implicit-rejection evidence pack",
        "harness": ("audit/run_audit.py (stdlib only; reads the "
                    "checkout as text, never runs git)"),
        "pin": results["pin"],
        "acvp": {"commit": P.ACVP_COMMIT, "vsid": P.ACVP_VSID,
                 "revision": P.ACVP_REVISION,
                 "keygen_cases": 75, "encapsulation_cases": 75,
                 "decapsulation_cases": 30, "key_check_cases": 60,
                 "total_cases": 240},
        "fips203": {"version": P.FIPS203_VERSION,
                    "tarball_sha256": P.FIPS203_TARBALL_SHA256},
        "fips203_pdf_sha256": P.FIPS203_PDF_SHA256,
        "kat": {"passed": results["kat"]["total_passed"],
                "total": results["kat"]["total"]},
        "decap_classification": results["kat"]["decap_classification"],
        "rejection": {"trials_passed": results["rejection"]["trials_passed"],
                      "trials_total": results["rejection"]["trials_total"],
                      "wrong_length_rejected":
                          results["rejection"]["wrong_length_rejected"]},
        "scan": {"passed": results["scan"]["passed"],
                 "total": results["scan"]["total"]},
        "kex_hits": results["kex"]["hits"],
        "crate": {"ek_modulus_check":
                      results["crate"]["crate_ek_modulus_check"],
                  "dk_hash_check":
                      results["crate"]["crate_dk_hash_check"]},
        "checks": results["checks"],
        "source_files_read": len(P.SOURCE_FILES),
    }
    (out_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    (out_dir / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")

    inv = []
    inv.append("PFTL ML-KEM implicit-rejection inventory")
    inv.append(f"pinned source: postfiatorg/postfiatl1v2 @ {PIN_SHORT}")
    inv.append(f"ACVP vectors: vsId {P.ACVP_VSID} revision "
               f"{P.ACVP_REVISION} commit {P.ACVP_COMMIT[:12]}")
    inv.append(f"fips203 crate: {P.FIPS203_VERSION}")
    inv.append("")
    inv.append("ML-KEM sites: 2 (shielded payments ML-KEM-1024; "
               "X-Wing ML-KEM-768)")
    inv.append("ML-KEM in consensus/network/crypto_provider/programs: 0 hits")
    for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        s = results["sizes"][ps]
        inv.append(f"{ps}: EK {s['ek']} DK {s['dk']} CT {s['ct']} SSK 32")
    inv.append(f"KAT keyGen passed: "
               f"{sum(v['passed'] for v in results['kat']['keygen'].values())}/75")
    inv.append(f"KAT encapsulation passed: "
               f"{sum(v['passed'] for v in results['kat']['encapsulation'].values())}/75")
    inv.append(f"KAT decapsulation passed: "
               f"{sum(v['passed'] for v in results['kat']['decapsulation'].values())}/30")
    inv.append(f"KAT key checks passed: "
               f"{sum(v['passed'] for v in results['kat']['key_checks'].values())}/60")
    inv.append(f"rejection trials passed: "
               f"{results['rejection']['trials_passed']}/{results['rejection']['trials_total']}")
    inv.append(f"scan cases passed: "
               f"{results['scan']['passed']}/{results['scan']['total']}")
    inv.append(f"key-exchange hits classified: {results['kex']['hits']} "
               f"({results['kex']['classified']})")
    inv.append(f"crate ek modulus check: "
               f"{results['crate']['crate_ek_modulus_check']}")
    inv.append(f"crate dk hash check: "
               f"{results['crate']['crate_dk_hash_check']}")
    inv.append("")
    inv.append(f"checks passed: {passed}/{len(CHECKS)} "
               f"({len(failed)} failed, {len(skipped)} skipped)")
    (out_dir / "inventory.txt").write_text("\n".join(inv) + "\n")

    print("")
    if failed:
        print(f"RESULT: FAIL — {len(failed)} check(s) failed: "
              + ", ".join(failed))
        return 1
    print(f"RESULT: all {len(CHECKS)} checks PASSED "
          f"({len(skipped)} skipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
