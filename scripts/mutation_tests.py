#!/usr/bin/env python3
"""Mutation tests: deliberately broken source must FAIL the checks.

Each test mutates ONE file in a fixture copy of the pinned source
(only the files the harness reads) or ONE file in a copy of
audit/ (for harness-table mutations), then runs the harness in a
FRESH process against the mutated fixture and asserts the harness
exits non-zero with the expected check in its FAILED list. A
mutation the checks do not catch means the fail-closed wiring is
broken, and this script exits non-zero.

Why a fixture copy: the harness reads the source read-only, so a
mutation must land in a copy. The fixture lives in a temp
directory (tempfile.mkdtemp under $MLKEM_TMPDIR / $TMPDIR / /tmp,
deleted afterwards) and is never inside the pack. The harness is
run as a subprocess (fresh interpreter, no shared in-memory
state), so a check cannot agree with itself.

Fixture design (small by design): the harness's greps only read
files with the extensions .rs/.toml/.md/.py/.ts/.js/.go/.c/.h/.json,
so the fixture copies exactly those files out of the scope trees
(crates, tools, wallet-proxy, wallet-web/src, programs, proto,
docs) plus Cargo.lock at the root — ~45 MB, 1,294 files. That
preserves every grep result exactly (grep_tree reads only those
extensions) while skipping binaries and blobs. There is no .git
in the fixture, so pin/head is SKIPPED there by design; the
baseline asserts exactly that (exit 0, no FAILs, skipped ==
["pin/head"]).

Mutations (each targets one check in audit/run_audit.py):
  1. kat_vector_byte_flipped (fresh process, audit copy) -- one
     hex digit of the first ML-KEM-512 keyGen expected ek is
     flipped. Must trip kat/keygen-512.
  2. rejection_equality_broken (fresh process, audit copy) -- the
     FO re-encryption comparison in mlkem.decaps_internal is
     removed, so a corrupted ciphertext returns K' instead of
     Kbar. Must trip rejection/512-off0.
  3. claim_citation_corrupted -- payment.rs:96 `try_decaps` is
     renamed, so the cited line is gone. Must trip
     src/pay-try-decaps.
  4. fips_table_size_wrong (fresh process, audit copy) -- the
     EXPECTED ML-KEM-1024 ct size 1568 -> 1567. Must trip
     tables/sizes-024.
  5. static_source_check_removed -- the delivery.rs AEAD-tail
     corruption line is deleted. Must trip src/delivery-corrupt.
  6. noncanonical_ek_spec_accepted (fresh process, audit copy) --
     the FIPS 203 §7.2 re-encode comparison in mlkem.ek_valid is
     replaced with `return True`, so a non-canonical ek validates
     against the spec check (the crate model still rejects it).
     Must trip crate/noncanonical-ek-spec-rejects.
  7. delivery_page_count_wrong -- delivery.rs `1..=256` -> `1..=255`.
     Must trip src/delivery-page.
  8. expected_count_wrong (fresh process, audit copy) -- the
     EXPECTED keygen ML-KEM-512 case count 25 -> 24. Must trip
     kat/count-keygen-512.

Usage: python3 scripts/mutation_tests.py   (run from the pack directory)
Writes nothing into the pack; every run is in a temp directory.
Exit 0 iff every mutation is detected (the harness fails with the
expected marker); exit 1 otherwise.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK / "audit"))
import parameters as P  # noqa: E402

PIN = P.PIN
HARNESS = PACK / "audit" / "run_audit.py"

# Extensions the harness's greps read (audit/run_audit.py
# grep_tree / read_lines). Files with any other extension are
# never read, so they are not copied into the fixture.
GREP_EXTENSIONS = (".rs", ".toml", ".md", ".py", ".ts", ".js",
                   ".go", ".c", ".h", ".json")

# Scope trees the harness greps (audit/parameters.py NO_MLKEM_SCOPE
# + KEX_SCOPE, unioned) plus the trees holding SOURCE_FILES that
# fall outside those scopes.
FIXTURE_TREES = ("crates", "tools", "wallet-proxy", "wallet-web/src",
                 "programs", "proto", "docs")


def resolve_source() -> Path:
    """Same resolution as scripts/run_all.sh (no cloning here)."""
    env = os.environ.get("MLKEM_SOURCE_DIR")
    if env and Path(env).is_dir():
        return Path(env)
    if (PACK / ".source" / "postfiatl1v2").is_dir():
        return PACK / ".source" / "postfiatl1v2"
    if Path("/tmp/pftl1v2").is_dir():
        return Path("/tmp/pftl1v2")
    raise SystemExit(
        "mutation_tests.py: no pinned postfiatl1v2 checkout found; "
        "set MLKEM_SOURCE_DIR or place a checkout at "
        ".source/postfiatl1v2 or /tmp/pftl1v2 (see scripts/run_all.sh)")


def build_fixture(source: Path) -> Path:
    """Extension-filtered copy of the scope trees + Cargo.lock.
    Preserves every grep result exactly; no .git (pin/head is
    SKIPPED on the fixture by design)."""
    tmp = Path(tempfile.mkdtemp(prefix="mlkem-mut-fixture-"))
    for tree in FIXTURE_TREES:
        src_dir = source / tree
        if not src_dir.is_dir():
            continue
        for path in sorted(src_dir.rglob("*")):
            if path.is_file() and path.suffix in GREP_EXTENSIONS:
                rel = path.relative_to(source)
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dst)
    for root_file in ("Cargo.lock",):
        src_file = source / root_file
        if src_file.is_file():
            shutil.copy2(src_file, tmp / root_file)
    # SOURCE_FILES are read directly (read_lines), not via the
    # greps — copy every one explicitly, whatever its extension
    # (e.g. message.proto).
    for rel in P.SOURCE_FILES:
        src_file = source / rel
        dst_file = tmp / rel
        if src_file.is_file() and not dst_file.is_file():
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
    missing = [rel for rel in P.SOURCE_FILES
               if not (tmp / rel).is_file()]
    assert not missing, f"fixture missing source files: {missing}"
    return tmp


def run_baseline(fixture: Path) -> bool:
    """The unmutated fixture must pass the harness (pin/head is
    skipped there — no .git — and nothing else may fail). A
    baseline failure means the fixture is incomplete, not that a
    mutation was detected."""
    code, out = run_harness_fresh(fixture)
    failed = re.findall(r"CHECK (\S+) FAIL", out)
    skipped = re.findall(r"CHECK (\S+) SKIP", out)
    ok = (code == 0 and not failed and skipped == ["pin/head"])
    print(f"  baseline (unmutated fixture): harness exit {code}; "
          f"failed: {failed if failed else '(none)'}; "
          f"skipped: {skipped}")
    return ok


def run_harness_fresh(source_dir: Path,
                      audit_dir: Path | None = None) -> tuple[int, str]:
    """Run the harness in a fresh interpreter. audit_dir, when
    given, is a copy of audit/ to run instead of the pack's own
    (used by the harness-table mutation tests). Returns (exit code,
    combined output)."""
    harness = (audit_dir / "run_audit.py") if audit_dir else HARNESS
    out_dir = Path(tempfile.mkdtemp(prefix="mlkem-mut-out-"))
    try:
        proc = subprocess.run(
            [sys.executable, str(harness),
             "--source-dir", str(source_dir),
             "--out-dir", str(out_dir)],
            capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin",
                 "PYTHONDONTWRITEBYTECODE": "1",
                 "PYTHONHASHSEED": "0",
                 # Pass TMPDIR through: /tmp on this machine is a
                 # nearly-full 512 MB tmpfs; the caller sets TMPDIR
                 # to a scratch dir with room when needed.
                 "TMPDIR": os.environ.get("TMPDIR", "/tmp")})
        return proc.returncode, proc.stdout + proc.stderr
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def _test(fixture: Path, name: str, marker: str, mutate) -> bool:
    """Apply `mutate` to the fixture, run the harness fresh, restore;
    return True iff the mutation was detected with the expected
    marker."""
    saved = mutate(fixture)
    try:
        code, out = run_harness_fresh(fixture)
    finally:
        saved()
    failed = re.findall(r"CHECK (\S+) FAIL", out)
    detected = (code != 0) and (marker in failed)
    print(f"  {'DETECTED' if detected else 'NOT DETECTED'} {name}: "
          f"harness exit {code}; failed checks: "
          f"{failed if failed else '(none)'} "
          f"(expected marker: {marker})")
    return detected


def _test_audit_copy(name: str, marker: str, mutate) -> bool:
    """Like _test, but the mutation lands in a COPY of audit/ and
    the harness is run from that copy against the REAL (unmutated)
    source. Proves the check compares the harness tables against
    the source/fixture instead of agreeing with itself."""
    tmp = Path(tempfile.mkdtemp(prefix="mlkem-mut-audit-"))
    try:
        shutil.copytree(PACK / "audit", tmp / "audit",
                        ignore=shutil.ignore_patterns("__pycache__"))
        mutate(tmp / "audit")
        code, out = run_harness_fresh(resolve_source(),
                                      audit_dir=tmp / "audit")
        failed = re.findall(r"CHECK (\S+) FAIL", out)
        detected = (code != 0) and (marker in failed)
        print(f"  {'DETECTED' if detected else 'NOT DETECTED'} "
              f"{name}: harness exit {code}; failed checks: "
              f"{failed if failed else '(none)'} "
              f"(expected marker: {marker})")
        if not detected:
            print("  fresh-process output (tail):")
            print("\n".join(out.strip().splitlines()[-8:]))
        return detected
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _replace_once(path: Path, old: str, new: str):
    text = path.read_text()
    assert old in text, f"mutation anchor not found in {path}: {old!r}"
    assert text.count(old) == 1, (
        f"mutation anchor not unique in {path}: {old!r} "
        f"({text.count(old)} occurrences)")
    path.write_text(text.replace(old, new, 1))

    def restore():
        path.write_text(text)
    return restore


def _claim_citation_corrupted(fixture: Path):
    return _replace_once(
        fixture / "tools/pft-binius-shielded-pq/rust-prover/src/payment.rs",
        "let ss = dk.try_decaps(&ct).ok()?.into_bytes();",
        "let ss = dk.try_decaps2(&ct).ok()?.into_bytes();")


def _static_source_check_removed(fixture: Path):
    return _replace_once(
        fixture / "crates/privacy_binius_wallet/tests/delivery.rs",
        "*corrupt.last_mut().unwrap() ^= 1;",
        "// (corruption line removed by mutation test)")


def _delivery_page_count_wrong(fixture: Path):
    return _replace_once(
        fixture / "crates/privacy_binius_wallet/tests/delivery.rs",
        "for value in 1..=256 {",
        "for value in 1..=255 {")


def _kat_vector_byte_flipped(audit_dir: Path):
    path = (audit_dir / "kat_vectors"
            / "ML-KEM-keyGen-FIPS203_expectedResults.json")
    doc = json.loads(path.read_text())
    first = doc["testGroups"][0]["tests"][0]
    ek = first["ek"]
    flipped = ("0" if ek[0] != "0" else "1") + ek[1:]
    assert flipped != ek
    first["ek"] = flipped
    path.write_text(json.dumps(doc, indent=2) + "\n")


def _rejection_equality_broken(audit_dir: Path):
    path = audit_dir / "mlkem.py"
    text = path.read_text()
    old = ("    if c != c_prime:\n"
           "        k_prime = k_bar\n"
           "    return k_prime")
    assert text.count(old) == 1, "decaps rejection block not unique"
    path.write_text(text.replace(old, "    return k_prime", 1))


def _fips_table_size_wrong(audit_dir: Path):
    path = audit_dir / "parameters.py"
    text = path.read_text()
    old = ('"ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1568, '
           '"ssk": 32},')
    assert text.count(old) == 1, "EXPECTED sizes line not unique"
    path.write_text(text.replace(
        old,
        '"ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1567, '
        '"ssk": 32},', 1))


def _noncanonical_ek_spec_accepted(audit_dir: Path):
    path = audit_dir / "mlkem.py"
    text = path.read_text()
    old = ('    return b"".join(byte_encode(12, p) for p in parts) '
           '== head')
    assert text.count(old) == 1, "ek_valid return not unique"
    path.write_text(text.replace(old, "    return True", 1))


def _expected_count_wrong(audit_dir: Path):
    path = audit_dir / "parameters.py"
    text = path.read_text()
    old = ('"keygen": {"ML-KEM-512": 25, "ML-KEM-768": 25, '
           '"ML-KEM-1024": 25},')
    assert text.count(old) == 1, "ACVP_COUNTS keygen line not unique"
    path.write_text(text.replace(
        old,
        '"keygen": {"ML-KEM-512": 24, "ML-KEM-768": 25, '
        '"ML-KEM-1024": 25},', 1))


def main() -> int:
    print("=== mutation tests (broken source must FAIL) ===")
    source = resolve_source()
    fixture = build_fixture(source)
    try:
        if not run_baseline(fixture):
            print("RESULT: FAIL — baseline failed; the fixture is "
                  "incomplete, so no mutation result is meaningful")
            return 1
        results = []
        # Fixture (source) mutations.
        for name, marker, mutate in [
            ("claim_citation_corrupted (payment.rs:96 try_decaps renamed)",
             "src/pay-try-decaps", _claim_citation_corrupted),
            ("static_source_check_removed (delivery.rs corrupt line deleted)",
             "src/delivery-corrupt", _static_source_check_removed),
            ("delivery_page_count_wrong (1..=256 -> 1..=255)",
             "src/delivery-page", _delivery_page_count_wrong),
        ]:
            results.append(_test(fixture, name, marker, mutate))
    finally:
        shutil.rmtree(fixture, ignore_errors=True)
    # Harness-table mutations (audit copy, real source).
    for name, marker, mutate in [
        ("kat_vector_byte_flipped (first keyGen expected ek)",
         "kat/keygen-512", _kat_vector_byte_flipped),
        ("rejection_equality_broken (decaps returns K' always)",
         "rejection/512-off0", _rejection_equality_broken),
        ("fips_table_size_wrong (EXPECTED ML-KEM-1024 ct 1568 -> 1567)",
         "tables/sizes-024", _fips_table_size_wrong),
        ("noncanonical_ek_spec_accepted (ek_valid returns True)",
         "crate/noncanonical-ek-spec-rejects",
         _noncanonical_ek_spec_accepted),
        ("expected_count_wrong (ACVP_COUNTS keygen 512: 25 -> 24)",
         "kat/count-keygen-512", _expected_count_wrong),
    ]:
        results.append(_test_audit_copy(name, marker, mutate))
    print("")
    if all(results):
        print(f"RESULT: all {len(results)} mutations DETECTED")
        return 0
    print(f"RESULT: FAIL — {results.count(False)} of {len(results)} "
          "mutations NOT detected")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
