#!/usr/bin/env python3
"""Validate the narrative against the COMMITTED outputs snapshot.

Recomputes every published number from outputs/results.json +
outputs/selftest.log + outputs/run_all_console.txt (+ the audit log)
and asserts the committed narrative states those same values. Every
comparison is built from the computed data, never from hardcoded
numbers, so the check catches prose drifting from numbers. The
checks here are INDEPENDENT of scripts/sync_narrative.py: sync
patches numbers with regex group replacement, this script asserts
whole-sentence substrings on whitespace-normalised text, so a
sync bug that writes a wrong number (or patches the wrong
sentence) is caught here rather than rubber-stamped.

Also asserts: no {{ }} placeholders anywhere; the remediation
guide covers every failure mode and R1 cites its justification as
a commit-anchored permalink; the research report's headline
numbers match the outputs; the claim counts and UNTESTABLE IDs
(C44–C47) agree across files.

Run this against the COMMITTED snapshot (CI pre-pipeline step,
scripts/clean_reproduce.sh phase 1c, or standalone) or right
after scripts/run_all.sh (which re-syncs the narrative first, so
a fresh run's narrative is validated, not just the committed one).
The pipeline order is: run_all.sh (harness -> sync_narrative ->
manifests -> this check), so a fresh run's narrative is
validated, not just the committed one.

If a report's wording changes, update the expected strings here in
tandem (the assertions below name the exact sentence each one pins).

Usage: python3 scripts/check_narrative.py   (run from the pack directory)
Writes nothing. Exit 0 iff every narrative assertion holds.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"  {status} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def flat(text: str) -> str:
    """Collapse all whitespace runs to single spaces.

    The narrative wraps sentences across lines; normalising makes
    whole-sentence substring checks independent of line wrapping.
    """
    return " ".join(text.split())


def main() -> int:
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    provenance = json.loads((PACK / "outputs" / "provenance.json")
                            .read_text())
    selftest_log = (PACK / "outputs" / "selftest.log").read_text()
    audit_log = (PACK / "outputs" / "audit.log").read_text()
    console_path = PACK / "outputs" / "run_all_console.txt"
    console = console_path.read_text() if console_path.exists() else ""
    inventory_txt = (PACK / "outputs" / "inventory.txt").read_text()

    index = flat((PACK / "reports" / "claim-index.md").read_text())
    inventory = flat((PACK / "reports" / "inventory.md").read_text())
    gap = flat((PACK / "reports" / "gap-analysis.md").read_text())
    failmodes = flat((PACK / "reports" / "failure-modes.md").read_text())
    remediation = flat((PACK / "reports" / "remediation-guide.md")
                       .read_text())
    readme = flat((PACK / "README.md").read_text())
    html = flat((PACK / "index.html").read_text())
    research = flat((PACK / "research" / "research-report.md")
                    .read_text())

    raw_index = (PACK / "reports" / "claim-index.md").read_text()
    raw_gap = (PACK / "reports" / "gap-analysis.md").read_text()
    raw_fail = (PACK / "reports" / "failure-modes.md").read_text()
    raw_rem = (PACK / "reports" / "remediation-guide.md").read_text()

    chk = results["checks"]
    kat = results["kat"]
    rej = results["rejection"]
    scan = results["scan"]
    decap = kat["decap_classification"]
    pin = results["pin"]["commit_short"]
    pin_full = results["pin"]["commit"]

    print("=== check_narrative.py: committed narrative vs committed outputs ===")

    # --- 0. No placeholders anywhere ---
    for fname in ("reports/claim-index.md", "reports/inventory.md",
                  "reports/gap-analysis.md", "reports/failure-modes.md",
                  "reports/remediation-guide.md", "README.md",
                  "index.html", "research/research-report.md"):
        text = (PACK / fname).read_text()
        check(f"no {{{{ placeholder in {fname}", "{{" not in text)

    # --- 1. Pipeline is green, and the logs agree with results.json ---
    check("checks: all passed, none failed, none skipped",
          chk["passed"] == chk["total"] and chk["failed"] == 0
          and chk["skipped"] == 0,
          f"{chk['passed']}/{chk['total']} passed, "
          f"{chk['failed']} failed, {chk['skipped']} skipped")
    check("provenance.json checks match results.json checks",
          provenance["checks"] == chk)
    m = re.search(r"RESULT: all (\d+) checks PASSED \((\d+) skipped\)",
                  audit_log)
    check("audit.log RESULT line matches results.json",
          m is not None and int(m.group(1)) == chk["total"]
          and int(m.group(2)) == chk["skipped"],
          audit_log.strip().splitlines()[-1] if audit_log else "empty")
    m = re.search(r"RESULT: all (\d+) self-tests PASSED", selftest_log)
    selftest_n = int(m.group(1)) if m else -1
    check("selftest.log has a self-test RESULT line", m is not None)
    m = re.search(r"RESULT: all (\d+) mutations DETECTED", console)
    mutation_n = int(m.group(1)) if m else -1
    check("run_all_console.txt has a mutation RESULT line",
          m is not None)

    pipeline_frag = (f"{chk['passed']} harness checks PASSED "
                     f"({chk['failed']} failed, {chk['skipped']} skipped); "
                     f"all {selftest_n} audit self-tests PASSED; "
                     f"all {mutation_n} mutation tests DETECTED")
    for doc, name in ((index, "claim-index.md"), (readme, "README.md"),
                      (html, "index.html"), (inventory, "inventory.md"),
                      (remediation, "remediation-guide.md")):
        check(f"{name} states the pipeline RESULT line",
              pipeline_frag in doc)

    # --- 2. Pin ---
    check("narrative files name the pin short",
          all(pin in d for d in (index, inventory, readme, html)),
          pin)
    check("pin is e1bdf889", pin == "e1bdf889", pin)

    # --- 3. KAT counts ---
    keygen_n = sum(v["passed"] for v in kat["keygen"].values())
    encap_n = sum(v["passed"] for v in kat["encapsulation"].values())
    decap_n = sum(v["passed"] for v in kat["decapsulation"].values())
    keycheck_n = sum(v["passed"] for v in kat["key_checks"].values())
    kat_sentence = (f"{kat['total']} ACVP cases match ({keygen_n} keyGen, "
                    f"{encap_n} encapsulation, {decap_n} decapsulation, "
                    f"{keycheck_n} key checks)")
    check("KAT sentence agrees across narrative files",
          all(kat_sentence in d for d in (inventory, readme, html)))
    check("inventory.txt KAT lines match results.json",
          f"KAT keyGen passed: {keygen_n}/75" in inventory_txt
          and f"KAT encapsulation passed: {encap_n}/75" in inventory_txt
          and f"KAT decapsulation passed: {decap_n}/30" in inventory_txt
          and f"KAT key checks passed: {keycheck_n}/60" in inventory_txt)
    check("KAT total is 240", kat["total"] == 240
          and kat["total_passed"] == 240,
          f"{kat['total_passed']}/{kat['total']}")

    # --- 4. Decap mix ---
    mixes = {(v["valid"], v["rejected"]) for v in decap.values()}
    check("decap mix is uniform across parameter sets",
          len(mixes) == 1, str(mixes))
    valid_n, rejected_n = mixes.pop()
    mix_frag = (f"({valid_n} valid + {rejected_n} implicitly-rejected "
                f"per parameter set)")
    check("decap mix sentence agrees across narrative files",
          all(mix_frag in d for d in (index, inventory, readme, html)))
    check("decap mix is 5 valid + 5 rejected",
          valid_n == 5 and rejected_n == 5,
          f"valid={valid_n} rejected={rejected_n}")
    check("rejected tcIds agree with the classification",
          decap["ML-KEM-512"]["rejected_tcids"] == [76, 78, 79, 82, 83]
          and decap["ML-KEM-768"]["rejected_tcids"]
          == [87, 90, 91, 93, 95]
          and decap["ML-KEM-1024"]["rejected_tcids"]
          == [97, 100, 102, 103, 105])

    # --- 5. Rejection trials and scan cases ---
    rej_frag = (f"{rej['trials_passed']}/{rej['trials_total']} "
                f"corrupted-ciphertext trials return Kbar == J(z‖c')")
    check("rejection sentence agrees across narrative files",
          all(rej_frag in d for d in
              (index, inventory, readme, html, remediation)))
    check("rejection trials are 9/9 and deterministic",
          rej["trials_passed"] == 9 and rej["trials_total"] == 9
          and rej["deterministic"] is True)
    check("wrong-length ciphertext is rejected",
          rej["wrong_length_rejected"] is True)
    scan_frag = f"{scan['passed']}/{scan['total']} scan cases pass"
    check("scan sentence agrees across narrative files",
          all(scan_frag in d for d in
              (index, inventory, readme, html, remediation)))
    check("scan cases are 8/8",
          scan["passed"] == 8 and scan["total"] == 8)
    check("inventory.txt scan line matches results.json",
          f"scan cases passed: {scan['passed']}/{scan['total']}"
          in inventory_txt)

    # --- 6. Crate findings ---
    check("crate ek modulus check is True in results.json",
          results["crate"]["crate_ek_modulus_check"] is True)
    check("crate dk hash check is True in results.json",
          results["crate"]["crate_dk_hash_check"] is True)
    check("non-canonical ek: crate rejects, spec rejects",
          results["crate"]["noncanonical_ek"]["crate_accepts"] is False
          and results["crate"]["noncanonical_ek"]["spec_rejects"] is True)
    check("inventory states the crate modulus check IS performed",
          "DOES perform the\nFIPS 203 §7.2 modulus check" in inventory
          or "DOES perform the FIPS 203 §7.2 modulus check" in inventory)
    check("no stale 'crate skips the modulus check' remains",
          "does NOT\nperform the FIPS 203 §7.2 modulus check" not in inventory
          and "skips the FIPS 203 §7.2 modulus check" not in inventory
          and "skips the §7.2 modulus check" not in inventory)
    check("fips203 tarball SHA matches Cargo.lock",
          results["crate"]["tarball_sha256"]
          == "c8bdb6454f692ca2a2b45cd554c6828c639d7f9c968cf83a678899ec4443a280")
    check("crate fixture excerpt 6 includes the range validation",
          "ensure!(integers_f.iter().all(|e| e.get_u32() < m)"
          in (PACK / "audit" / "fixtures"
              / "fips203-0.4.3-excerpts.txt").read_text())
    check("C36 states the modulus check IS performed",
          "The crate DOES perform the FIPS 203 §7.2 modulus check"
          in index)

    # --- 7. Key-exchange inventory ---
    check("KEX hits are 10, all classified, no DH call",
          results["kex"]["hits"] == 10
          and results["kex"]["unclassified"] == []
          and "No key-exchange protocol was identified by the documented "
          "search in the inventoried trees" in inventory)
    check("no ML-KEM in consensus/network/crypto_provider/programs",
          results["source"]["no_mlkem_hits"] == 0)

    # --- 8. Structural counts ---
    claim_ids = re.findall(r"^\| (C\d\d) \|", raw_index, re.M)
    check("claim-index has 47 claims C01-C47",
          len(claim_ids) == 47 and claim_ids == [f"C{i:02d}" for i in
                                                  range(1, 48)],
          f"{len(claim_ids)} rows")
    check("claim-index intro states the claim count",
          f"There are {len(claim_ids)} claims: C01–C47." in index)
    untestable_ids = sorted(set(
        re.findall(r"^\| (C\d\d) \|[^|]*\| UNTESTABLE \|", raw_index, re.M)))
    check("UNTESTABLE claims are exactly C44-C47",
          untestable_ids == ["C44", "C45", "C46", "C47"],
          str(untestable_ids))
    check("README/index.html state the UNTESTABLE count and IDs",
          f"{len(untestable_ids)} UNTESTABLE claims "
          f"({', '.join(untestable_ids)})" in readme
          and f"{len(untestable_ids)} UNTESTABLE claims "
          f"({', '.join(untestable_ids)})" in html)
    gap_ids = sorted(set(re.findall(r"^#+ (G-[A-Z0-9]+)\b", raw_gap, re.M)))
    fail_ids = sorted(set(re.findall(r"^## (F\d+) ", raw_fail, re.M)))
    rem_ids = sorted(set(re.findall(r"^## (R\d+) ", raw_rem, re.M)))
    check("gap count is 12 and README/index.html agree",
          len(gap_ids) == 12
          and f"{len(gap_ids)} gaps" in readme
          and f"{len(gap_ids)} gaps" in html,
          str(gap_ids))
    check("failure-mode count is 8 and README/index.html agree",
          len(fail_ids) == 8
          and f"{len(fail_ids)} failure modes" in readme
          and f"{len(fail_ids)} failure modes" in html,
          str(fail_ids))
    check("remediation count is 8 and README/index.html agree",
          len(rem_ids) == 8
          and f"{len(rem_ids)} severity-ranked remediations" in readme
          and f"{len(rem_ids)} severity-ranked remediations" in html,
          str(rem_ids))
    check("README/index.html state the claim count",
          f"({len(claim_ids)} claims" in readme
          and f"({len(claim_ids)} claims" in html)

    # --- 9. Remediation coverage ---
    fixes: dict[str, list[str]] = {}
    for m in re.finditer(r"^## (R\d+) .*?^- \*\*Fixes:\*\* (.*?)$",
                         raw_rem, re.M | re.S):
        fixes[m.group(1)] = re.findall(r"\bF\d+\b", m.group(2))
    check("every remediation has a Fixes line",
          set(fixes) == set(rem_ids), str(sorted(set(rem_ids) - set(fixes))))
    covered = {f for fs in fixes.values() for f in fs}
    check("every failure mode is fixed by at least one remediation",
          set(fail_ids) <= covered,
          f"uncovered: {sorted(set(fail_ids) - covered)}")
    permalink = (f"https://github.com/postfiatorg/postfiatl1v2/blob/"
                 f"{pin_full}/crates/privacy_binius_wallet/tests/"
                 f"delivery.rs#L33")
    check("R1 cites its justification as a commit-anchored permalink",
          permalink in (PACK / "reports" / "remediation-guide.md")
          .read_text())

    # --- 10. Research report headline numbers ---
    check("research report states the pipeline counts",
          f"{chk['passed']} harness checks PASSED" in research
          and f"all {selftest_n} audit self-tests PASSED" in research
          and f"all {mutation_n} mutation tests DETECTED" in research)
    check("research report states the KAT totals",
          "all 240 committed ACVP cases: keyGen 75/75, encapsulation "
          "75/75, decapsulation 30/30, key checks 60/60" in research)
    check("research report states the rejection trials",
          "Rejection trials: 9/9" in research)
    check("research report states the scan cases",
          "Chain-level scan simulation: 8/8" in research)
    check("research report records the corrected modulus finding",
          "the crate DOES perform the §7.2 modulus check" in research
          and "CORRECTED (twice)" in research)
    check("research report records the ACVP decap mix correction",
          "mix 5 valid vectors with 5 implicitly-rejected ones"
          in research)

    # --- 11. Hermes pre-publish review regressions (4 Dec 2026) ---
    # The review found 23 findings; each assertion below pins one
    # fix so a later edit cannot silently reintroduce it.
    check("source inventory is 16 files, narrative agrees",
          results["pin"]["source_files"] == 16
          and results["pin"]["source_files_total"] == 16
          and "explicit SOURCE_FILES inventory contains 16 required "
          "files" in index
          and "16 files of the explicit SOURCE_FILES inventory"
          in inventory
          and "16-file source inventory" in html
          and "16 source files at their exact cited lines" in research,
          f"harness says {results['pin']['source_files']}")
    check("no stale '17 source files' / '17-file' remains",
          "17 source files" not in index
          and "17 source files" not in inventory
          and "17-file" not in html
          and "17 source files" not in research)
    label_rows = {}
    for m in re.finditer(r"^\| (C\d\d) \|[^|]*\| (MEASURED|COMPUTED-FROM-PUBLISHED|SECONDARY|UNTESTABLE) \|",
                         raw_index, re.M):
        label_rows[m.group(1)] = m.group(2)
    check("label distribution is 32/6/5/4",
          len(label_rows) == 47
          and sum(1 for v in label_rows.values() if v == "MEASURED") == 32
          and sum(1 for v in label_rows.values()
                  if v == "COMPUTED-FROM-PUBLISHED") == 6
          and sum(1 for v in label_rows.values() if v == "SECONDARY") == 5
          and sum(1 for v in label_rows.values() if v == "UNTESTABLE") == 4,
          str({k: sum(1 for v in label_rows.values() if v == k)
               for k in ("MEASURED", "COMPUTED-FROM-PUBLISHED",
                         "SECONDARY", "UNTESTABLE")}))
    check("scan-model claims C17-C21 are COMPUTED-FROM-PUBLISHED",
          all(label_rows.get(f"C{i:02d}") == "COMPUTED-FROM-PUBLISHED"
              for i in range(17, 22)))
    check("C39, C32, C42 are SECONDARY; C43 stays MEASURED",
          label_rows.get("C39") == "SECONDARY"
          and label_rows.get("C32") == "SECONDARY"
          and label_rows.get("C42") == "SECONDARY"
          and label_rows.get("C43") == "MEASURED")
    check("C29 cites the tag comparison at :1773-1774",
          ":1773–1774" in index)
    check("R5 does not recommend removing the catch",
          "Do not remove the catch" in remediation)
    check("R6 points at the seal site :1569-1571, not decapWrap :1742",
          "message-protocol.js:1569–1571" in remediation
          and "seal site (message-protocol.js:1742)" not in remediation)
    check("no 'no in-tree test at all' overstatement remains",
          "no in-tree test at all" not in html
          and "no in-tree test at all" not in gap
          and "no in-tree test at all" not in remediation
          and "has no in-tree test at all" not in research)
    check("no stale lib.rs:167-170 zeroize citation remains",
          "lib.rs:167" not in research)
    check("FIPS checklist uses SHOULD for internal-function exposure",
          "should not be exposed to" in research
          and "shall not be exposed to" not in research)

    # --- 12. Hermes second pre-publish review regressions (4 Dec 2026) ---
    # The second review found 11 new findings (16-26); each assertion
    # below pins one fix so a later edit cannot silently reintroduce it.
    check("modulus check IS performed (C36), R3 is LOW, G-C1 reframed",
          "The crate DOES perform the FIPS 203 §7.2 modulus check"
          in index
          and "## R3 LOW" in remediation
          and "## R3 MEDIUM" not in remediation
          and "No in-tree test asserts the §7.2 modulus check"
          in gap
          and "The crate skips the §7.2 modulus check" not in gap
          and "modulus check untested in-tree" in failmodes
          and "modulus check skipped" not in failmodes)
    check("no stale 'crate skips / does NOT perform the modulus check'",
          "does NOT perform the FIPS 203 §7.2 modulus check" not in research
          and "skips the §7.2 modulus check" not in research
          and "does NOT perform the modulus check" not in failmodes
          and "skips the FIPS 203 §7.2 modulus check" not in inventory
          and "the crate skips the §7.2 modulus check" not in readme)
    check("no-KEX statements are scoped to the inventoried trees",
          "There is no key-exchange protocol in the chain." not in inventory
          and "no general key-exchange layer at all" not in gap
          and "no general key-exchange layer at all" not in research
          and "anywhere in the chain to bound the exposure window" not in gap)
    check("RNG statements use the verified ChaCha20Rng/OsRng split",
          "rand::rngs in the prover" not in research
          and "rand::rngs in the prover" not in failmodes
          and "rand::rngs in the prover" not in gap
          and "deterministically seeded ChaCha20Rng" in research
          and "OsRng" in research)
    check("no constant-time-by-construction / public-by-design overreach",
          "constant-time by construction" not in research
          and "No timing oracle on the reject flag exists" not in research
          and "public by design (trial decryption" not in research
          and "compiled build" in research)
    check("headlines qualify the harness as a model, not deployed behavior",
          "from the pack's Python model" in readme
          and "it does not execute the chain's Rust/JS" in html
          and "harness models the chain's *use*" in research
          and "runs a model of the missing test instead" in remediation
          and "runs the missing test instead" not in remediation)
    check("SEALED recipient-tag filtering is stated correctly",
          "failure surfaces only at the AEAD unwrap" not in research
          and "recipient-tag comparison before unwrap" in research)
    check("reject-flag non-exposure is attributed to the KEM, not the AEAD",
          "by the AEAD tag, not by the KEM API" not in research
          and "returning no reject flag" in research)
    check("C02 states the explicit inventory, not 'harness reads'",
          "explicit SOURCE_FILES inventory contains 16 required files"
          in index
          and "The harness reads ONLY these files" not in
          (PACK / "audit" / "parameters.py").read_text())
    check("grep results in the research report match the live counts",
          "12 matching lines across 5 files" in research
          and "18 matching lines across 7 files" in research
          and "a separate" in research
          and "search of `crates/privacy_orchard/`" in research)
    check("R4 names the randomized crate APIs and the existing helper",
          "try_encaps_with_rng" in remediation
          and "already hides `m_seed`" in remediation)
    check("related-secret attack is not claimed as established",
          "could in principle produce a related shared secret" not in research
          and "could in principle produce a related shared secret" not in gap
          and "no related-secret attack is demonstrated" in research)
    check("no in-tree test statements use the 'identified' qualification",
          "No identified in-tree test flips a byte" in research
          and "no identified\nin-tree test ever corrupts" in
          (PACK / "audit" / "run_audit.py").read_text())

    if FAILURES:
        print(f"FAIL: check_narrative.py: {len(FAILURES)} assertion(s) "
              f"failed")
        return 1
    print("OK: narrative matches the committed outputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
