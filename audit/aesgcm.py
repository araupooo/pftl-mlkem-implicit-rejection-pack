#!/usr/bin/env python3
"""Pure-Python, stdlib-only AES-256-GCM (authenticated encryption
and decryption).

Used by the harness to model the chain's AES-256-GCM stealth-envelope
layer (payment.rs `try_scan_output` / `seal_stealth_envelope` use
the `aes-gcm` crate's Aes256Gcm). Decryption is implemented
(`aes256_gcm_decrypt`): GCM decryption is AES encryption of the
counter blocks, and tag verification re-computes the tag — the scan
simulation seals with encryption and trial-decrypts with decryption.

Validated by audit/selftest.py against FIPS 197 AES-256 test
vectors and the NIST GCM test vectors (McGrew & Viega).
Deterministic. No third-party code.
"""

from __future__ import annotations

# --- AES-256 (FIPS 197) ------------------------------------------------

_SBOX = []
_INV_SBOX = []


def _build_sboxes() -> None:
    # Generate the AES S-box by the FIPS 197 construction (affine
    # transform of the GF(2^8) inverse), so the tables are derived,
    # not pasted constants.
    def gf_mul(a: int, b: int) -> int:
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p

    def gf_inv(a: int) -> int:
        if a == 0:
            return 0
        for x in range(1, 256):
            if gf_mul(a, x) == 1:
                return x
        raise AssertionError("no inverse")

    for a in range(256):
        inv = gf_inv(a)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        s ^= 0x63
        _SBOX.append(s & 0xFF)
    _INV_SBOX.extend([0] * 256)
    for i, s in enumerate(_SBOX):
        _INV_SBOX[s] = i


_build_sboxes()

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
         0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _expand_key_256(key: bytes) -> list[list[int]]:
    """AES-256 key expansion -> 15 round keys (4x4 byte states)."""
    assert len(key) == 32
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(8)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // 8 - 1]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([a ^ b for a, b in zip(w[i - 8], temp)])
    rounds = []
    for r in range(15):
        rounds.append([w[4 * r + c] for c in range(4)])
    return rounds


def _add_round_key(state: list[list[int]], rkey: list[list[int]]) -> None:
    for c in range(4):
        for r in range(4):
            state[r][c] ^= rkey[c][r]


def _sub_bytes(state: list[list[int]]) -> None:
    for r in range(4):
        for c in range(4):
            state[r][c] = _SBOX[state[r][c]]


def _shift_rows(state: list[list[int]]) -> None:
    for r in range(1, 4):
        row = [state[r][(c + r) % 4] for c in range(4)]
        for c in range(4):
            state[r][c] = row[c]


def _mix_columns(state: list[list[int]]) -> None:
    for c in range(4):
        a = [state[r][c] for r in range(4)]
        state[0][c] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
        state[1][c] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
        state[2][c] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
        state[3][c] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)


def aes256_encrypt_block(key: bytes, block: bytes) -> bytes:
    """AES-256 encryption of one 16-byte block (FIPS 197)."""
    assert len(key) == 32 and len(block) == 16
    rounds = _expand_key_256(key)
    state = [[0] * 4 for _ in range(4)]
    for i, b in enumerate(block):
        state[i % 4][i // 4] = b
    _add_round_key(state, rounds[0])
    for rnd in range(1, 14):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, rounds[rnd])
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, rounds[14])
    out = bytearray(16)
    for i in range(16):
        out[i] = state[i % 4][i // 4]
    return bytes(out)


# --- GHASH (NIST SP 800-38D) -------------------------------------------

def _gf128_mul(x: int, h: int) -> int:
    """Multiply in GF(2^128), x^128+x^7+x^2+x+1 (NIST SP 800-38D
    Algorithm 1: bits of x from the most significant, V shifted
    right with the reduction constant)."""
    z = 0
    v = h
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h: bytes, data: bytes) -> bytes:
    """GHASH_H(data): data length is a multiple of 16 bytes."""
    assert len(data) % 16 == 0
    y = 0
    h_int = int.from_bytes(h, "big")
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i + 16], "big")
        y = _gf128_mul(y ^ block, h_int)
    return y.to_bytes(16, "big")


def _inc32(counter: bytes) -> bytes:
    """Increment the low 32 bits of a 16-byte counter (big-endian)."""
    prefix, ctr = counter[:12], int.from_bytes(counter[12:], "big")
    return prefix + ((ctr + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _gcm_crypt(key: bytes, nonce12: bytes, data: bytes) -> bytes:
    """GCM CTR encryption/decryption of `data` (nonce is 12 bytes)."""
    assert len(nonce12) == 12
    j0 = nonce12 + b"\x00\x00\x00\x01"
    out = bytearray()
    ctr = _inc32(j0)
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        ks = aes256_encrypt_block(key, ctr)
        out.extend(a ^ b for a, b in zip(block, ks))
        ctr = _inc32(ctr)
    return bytes(out)


def aes256_gcm_encrypt(key: bytes, nonce12: bytes, plaintext: bytes,
                       aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM encrypt. Returns (ciphertext, 16-byte tag)."""
    assert len(key) == 32 and len(nonce12) == 12
    j0 = nonce12 + b"\x00\x00\x00\x01"
    h = aes256_encrypt_block(key, b"\x00" * 16)
    ct = _gcm_crypt(key, nonce12, plaintext)
    # S = GHASH_H(AAD || pad || CT || pad || [len(AAD)]64 || [len(CT)]64)
    def pad16(b: bytes) -> bytes:
        return b + b"\x00" * ((16 - len(b) % 16) % 16)
    s_data = (pad16(aad) + pad16(ct)
              + (len(aad) * 8).to_bytes(8, "big")
              + (len(ct) * 8).to_bytes(8, "big"))
    s = _ghash(h, s_data)
    tag = bytes(a ^ b for a, b in
                zip(aes256_encrypt_block(key, j0), s))
    return ct, tag


def aes256_gcm_decrypt(key: bytes, nonce12: bytes, ciphertext: bytes,
                       tag: bytes, aad: bytes) -> bytes | None:
    """AES-256-GCM decrypt. Returns the plaintext, or None when
    the tag does not verify (the AEAD failure the chain's
    try_scan_output collapses to None)."""
    assert len(key) == 32 and len(nonce12) == 12 and len(tag) == 16
    j0 = nonce12 + b"\x00\x00\x00\x01"
    h = aes256_encrypt_block(key, b"\x00" * 16)

    def pad16(b: bytes) -> bytes:
        return b + b"\x00" * ((16 - len(b) % 16) % 16)
    s_data = (pad16(aad) + pad16(ciphertext)
              + (len(aad) * 8).to_bytes(8, "big")
              + (len(ciphertext) * 8).to_bytes(8, "big"))
    s = _ghash(h, s_data)
    expect = bytes(a ^ b for a, b in
                   zip(aes256_encrypt_block(key, j0), s))
    if expect != tag:
        return None
    return _gcm_crypt(key, nonce12, ciphertext)
