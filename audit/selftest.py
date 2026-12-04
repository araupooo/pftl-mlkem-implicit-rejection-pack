#!/usr/bin/env python3
"""Self-tests for the ML-KEM implicit-rejection harness (pure
functions only).

Tests the parsing, arithmetic, and crypto primitives the harness
depends on, against small fixtures — not against the pinned source
(that is what the harness itself does). Deterministic: prints
PASS/FAIL lines and a RESULT line; the log is byte-compared
across runs.

Usage: python3 audit/selftest.py   (run from the pack directory)
Writes nothing. Exit 0 iff every self-test passes.
"""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aesgcm  # noqa: E402
import mlkem  # noqa: E402
import run_audit as H  # noqa: E402

PASSED = 0
FAILED: list[str] = []


def test(name: str, ok: bool, detail: str = "") -> None:
    global PASSED
    print(f"  {'PASS' if ok else 'FAIL'} {name}"
          + (f" — {detail}" if detail else ""))
    if ok:
        PASSED += 1
    else:
        FAILED.append(name)


def main() -> int:
    print("=== mlkem implicit-rejection harness self-tests ===")

    # --- NTT round-trip + incomplete-NTT shape (FIPS 203 Alg 9/10) ---
    import random
    random.seed(7)
    f = [random.randrange(3329) for _ in range(256)]
    test("ntt round-trip (random poly)",
         mlkem.ntt_inv(mlkem.ntt(f)) == f)
    e0 = [1] + [0] * 255
    test("ntt(constant 1) is [1,0,1,0,...] (incomplete NTT)",
         mlkem.ntt(e0) == [1 if i % 2 == 0 else 0 for i in range(256)])
    test("ntt_inv(ntt(constant 1)) is constant 1",
         mlkem.ntt_inv(mlkem.ntt(e0)) == e0)

    # --- ByteEncode / ByteDecode round-trips (FIPS 203 Alg 5/6) ---
    for d in (1, 4, 5, 10, 11, 12):
        vals = [(i * 7 + 3) % (1 << d) for i in range(256)]
        if d == 12:
            vals = [v % 3329 for v in vals]
        enc = mlkem.byte_encode(d, vals)
        test(f"byte_encode/decode round-trip d={d}",
             mlkem.byte_decode(d, enc) == vals
             and len(enc) == 32 * d)
    test("byte_decode(12) reduces mod q",
         mlkem.byte_decode(12, mlkem.byte_encode(12, [3328] * 256))
         == [3328] * 256)

    # --- Compress / Decompress (FIPS 203 §4.2) ---
    for d in (1, 4, 5, 10, 11):
        ok = all(mlkem._compress(d, mlkem._decompress(d, y)) == y
                 for y in range(1 << d))
        test(f"compress(decompress(y)) == y for d={d}", ok)
    test("compress(0) == 0 and decompress(0) == 0",
         mlkem._compress(10, 0) == 0 and mlkem._decompress(10, 0) == 0)

    # --- ML-KEM round-trips, all parameter sets (fixed seeds) ---
    for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        d = hashlib.sha256(f"selftest-{ps}-d".encode()).digest()
        z = hashlib.sha256(f"selftest-{ps}-z".encode()).digest()
        m = hashlib.sha256(f"selftest-{ps}-m".encode()).digest()
        ek, dk = mlkem.keygen_internal(ps, d, z)
        k1, c = mlkem.encaps_internal(ps, ek, m)
        k2 = mlkem.decaps_internal(ps, dk, c)
        test(f"{ps} encaps/decaps round-trip", k1 == k2)
        test(f"{ps} ek/dk lengths match FIPS 203 Table 3",
             len(ek) == mlkem.PARAMS[ps]["ek_len"]
             and len(dk) == mlkem.PARAMS[ps]["dk_len"]
             and len(c) == mlkem.PARAMS[ps]["ct_len"])
        test(f"{ps} ek_valid and dk_valid accept the fresh keys",
             mlkem.ek_valid(ps, ek) and mlkem.dk_valid(ps, dk))
        # Corrupted ciphertext: rejection key, deterministic.
        bad = bytearray(c)
        bad[5] ^= 0x40
        k_bad = mlkem.decaps_internal(ps, dk, bytes(bad))
        test(f"{ps} corrupted ct -> J(z||c') != sender K",
             k_bad == mlkem.rejection_key(ps, dk, bytes(bad))
             and k_bad != k1)
        test(f"{ps} rejection key is deterministic",
             mlkem.decaps_internal(ps, dk, bytes(bad)) == k_bad)
        # Non-canonical ek: first 12-bit coefficient 4095 >= q.
        bad_ek = bytearray(ek)
        bad_ek[0] = 0xFF
        bad_ek[1] = 0x0F
        test(f"{ps} ek_valid rejects a non-canonical ek",
             not mlkem.ek_valid(ps, bytes(bad_ek)))
        # dk with a corrupted stored hash.
        bad_dk = bytearray(dk)
        k = mlkem.PARAMS[ps]["k"]
        bad_dk[768 * k + 32] ^= 0x01
        test(f"{ps} dk_valid rejects a corrupted stored hash",
             not mlkem.dk_valid(ps, bytes(bad_dk)))

    # --- AES-256-GCM (FIPS 197 + NIST GCM vectors) ---
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    test("AES-256 FIPS 197 block vector",
         aesgcm.aes256_encrypt_block(key, pt).hex()
         == "8ea2b7ca516745bfeafc49904b496089")
    ct, tag = aesgcm.aes256_gcm_encrypt(b"\x00" * 32, b"\x00" * 12, b"", b"")
    test("GCM empty plaintext tag (NIST)",
         tag.hex() == "530f8afbc74536b9a963b4f1c4cb738b" and ct == b"")
    ct16, tag16 = aesgcm.aes256_gcm_encrypt(b"\x00" * 32, b"\x00" * 12,
                                            b"\x00" * 16, b"")
    test("GCM 16 zero bytes (NIST)",
         ct16.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
         and tag16.hex() == "d0d1c8a799996bf0265b98b5d48ab919")
    test("GCM decrypt round-trip",
         aesgcm.aes256_gcm_decrypt(b"\x00" * 32, b"\x00" * 12,
                                   ct16, tag16, b"") == b"\x00" * 16)
    test("GCM decrypt rejects a bad tag",
         aesgcm.aes256_gcm_decrypt(b"\x00" * 32, b"\x00" * 12,
                                   ct16, b"\x00" * 16, b"") is None)

    # --- HMAC-SHA-384 (RFC 4231 test case 1) ---
    mac = hmac_mod.new(b"\x0b" * 20, b"Hi There", hashlib.sha384).digest()
    test("HMAC-SHA-384 RFC 4231 test case 1",
         mac.hex() == ("afd03944d84895626b0825f4ab46907f"
                       "15f9dadbe4101ec682aa034c7cebc59c"
                       "faea9ea9076ede7f4af152e8b2fa9cb6"))

    # --- derive_aead_key_nonce: determinism + label separation ---
    ss = bytes(range(32))
    ct_kem = bytes([0xAB] * 1568)
    coin = bytes([0xCD] * 48)
    k1, n1 = H._derive_aead_key_nonce(ss, ct_kem, coin)
    k2, n2 = H._derive_aead_key_nonce(ss, ct_kem, coin)
    test("derive_aead_key_nonce is deterministic",
         (k1, n1) == (k2, n2) and len(k1) == 32 and len(n1) == 12)
    k3, _ = H._derive_aead_key_nonce(ss, bytes([0xAC] * 1568), coin)
    test("derive_aead_key_nonce binds the KEM ciphertext",
         k3 != k1)
    k4, _ = H._derive_aead_key_nonce(bytes(range(1, 33)), ct_kem, coin)
    test("derive_aead_key_nonce binds the shared secret",
         k4 != k1)

    # --- coin_commit: determinism + value sensitivity ---
    addr = bytes([0x11] * 48)
    r = bytes([7] * 78)
    c1 = H._coin_commit(addr, 123, r)
    c2 = H._coin_commit(addr, 123, r)
    c3 = H._coin_commit(addr, 124, r)
    test("coin_commit is deterministic, 48 bytes",
         c1 == c2 and len(c1) == 48)
    test("coin_commit changes with the value",
         c3 != c1)

    # --- find_line / find_all_lines helpers ---
    sample = ["alpha", "beta gamma", "alpha beta", "delta"]
    test("find_line returns the first match (1-based)",
         H.find_line(sample, "beta") == 2)
    test("find_line returns None when absent",
         H.find_line(sample, "omega") is None)
    test("find_all_lines lists every match",
         H.find_all_lines(sample, "alpha") == [1, 3])

    # --- read_head_sha (plain text read of .git/HEAD; no git) ---
    import tempfile
    sha = "e1bdf889ee4fca04b5008b5d180a9f40c409411d"
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        test("read_head_sha missing .git -> None",
             H.read_head_sha(root) is None)
        (root / ".git").mkdir()
        (root / ".git" / "HEAD").write_text(sha + "\n")
        test("read_head_sha detached HEAD",
             H.read_head_sha(root) == sha)
        (root / ".git" / "refs").mkdir()
        (root / ".git" / "refs" / "heads").mkdir(parents=True)
        (root / ".git" / "refs" / "heads" / "main").write_text(sha + "\n")
        (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        test("read_head_sha branch ref (loose)",
             H.read_head_sha(root) == sha)
        (root / ".git" / "refs" / "heads" / "main").unlink()
        (root / ".git" / "packed-refs").write_text(
            "# pack-refs with: peeled fully-peeled sorted \n"
            f"{sha} refs/heads/main\n")
        test("read_head_sha branch ref (packed-refs)",
             H.read_head_sha(root) == sha)
        (root / ".git" / "HEAD").write_text(
            "0123456789abcdef0123456789abcdef01234567\n")
        test("read_head_sha other SHA is returned as-is",
             H.read_head_sha(root)
             == "0123456789abcdef0123456789abcdef01234567")

    print("")
    if FAILED:
        print(f"RESULT: FAIL — {len(FAILED)} self-test(s) failed: "
              + ", ".join(FAILED))
        return 1
    print(f"RESULT: all {PASSED} self-tests PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
