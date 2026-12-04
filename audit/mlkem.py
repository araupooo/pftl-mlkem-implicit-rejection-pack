#!/usr/bin/env python3
"""Pure-Python, stdlib-only ML-KEM (FIPS 203) implementation.

Implements the three parameter sets (ML-KEM-512/768/1024) from the
FIPS 203 algorithms, cited by algorithm number in the comments:

  * BitsToBytes / BytesToBits (Alg 3/4), ByteEncode / ByteDecode
    (Alg 5/6), SampleNTT (Alg 7), SamplePolyCBD (Alg 8),
  * NTT / NTT^-1 (Alg 9/10), MultiplyNTTs / BaseCaseMultiply
    (Alg 11/12),
  * K-PKE.KeyGen / Encrypt / Decrypt (Alg 13/14/15),
  * ML-KEM.KeyGen_internal / Encaps_internal / Decaps_internal
    (Alg 16/17/18), with the public wrappers ML-KEM.KeyGen /
    Encaps / Decaps (Alg 19/20/21) input checks (§7.1–§7.3).

The implementation is validated by the harness against the NIST
ACVP vectors (audit/kat_vectors/) — keyGen (75 cases), encap
(75), decap (30) and key-check (60) across all three parameter
sets. If a KAT fails, this file is wrong, never the vectors.

Hash functions (§4.1): G = SHA3-512, H = SHA3-256,
J = SHAKE256(·, 256), PRF_eta = SHAKE256(·, 64·eta),
XOF (SampleNTT) = SHAKE128. All from hashlib (stdlib).

Deterministic: no randomness anywhere in this module; callers
supply d, z, m explicitly (the ACVP vectors do exactly that).
No floating point is used anywhere (FIPS 203 §3.3).
"""

from __future__ import annotations

import hashlib

Q = 3329
N = 256
ZETA = 17
# 128^-1 mod 3329 (used by NTT^-1, Alg 10 step 7).
INV128 = 3303

# FIPS 203 Table 2. (k, eta1, eta2, du, dv) per parameter set.
PARAMS = {
    "ML-KEM-512": {"k": 2, "eta1": 3, "eta2": 2, "du": 10, "dv": 4,
                   "ek_len": 800, "dk_len": 1632, "ct_len": 768},
    "ML-KEM-768": {"k": 3, "eta1": 2, "eta2": 2, "du": 10, "dv": 4,
                   "ek_len": 1184, "dk_len": 2400, "ct_len": 1088},
    "ML-KEM-1024": {"k": 4, "eta1": 2, "eta2": 2, "du": 11, "dv": 5,
                    "ek_len": 1568, "dk_len": 3168, "ct_len": 1568},
}


def _g(data: bytes) -> bytes:
    """G (§4.1): SHA3-512, 64 bytes."""
    return hashlib.sha3_512(data).digest()


def _h(data: bytes) -> bytes:
    """H (§4.1): SHA3-256, 32 bytes."""
    return hashlib.sha3_256(data).digest()


def _j(data: bytes) -> bytes:
    """J (§4.1, eq. 4.4): SHAKE256(·, 256), 32 bytes."""
    return hashlib.shake_256(data).digest(32)


def _prf(eta: int, seed: bytes, nonce: int) -> bytes:
    """PRF_eta (§4.1): SHAKE256(seed || nonce, 64·eta)."""
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)


def _bitrev7(i: int) -> int:
    """Bit-reversal of a 7-bit integer (Alg 9/10 zeta index)."""
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


# --- ByteEncode / ByteDecode (FIPS 203 Alg 5/6) -------------------

def byte_encode(d: int, f: list[int]) -> bytes:
    """ByteEncode_d: 256 integers -> 32·d bytes, LSB-first."""
    assert len(f) == N
    bits = []
    for x in f:
        for j in range(d):
            bits.append((x >> j) & 1)
    out = bytearray()
    for i in range(0, len(bits), 8):
        b = 0
        for j in range(8):
            b |= bits[i + j] << j
        out.append(b)
    return bytes(out)


def byte_decode(d: int, b: bytes) -> list[int]:
    """ByteDecode_d: 32·d bytes -> 256 integers (mod q for d=12)."""
    assert len(b) == 32 * d
    bits = []
    for byte in b:
        for j in range(8):
            bits.append((byte >> j) & 1)
    f = []
    for i in range(N):
        x = 0
        for j in range(d):
            x |= bits[i * d + j] << j
        f.append(x % Q if d == 12 else x)
    return f


# --- Compress / Decompress (FIPS 203 §4.2, eq. 4.7/4.8) -----------

def _compress(d: int, x: int) -> int:
    """Compress_d(x) = round((2^d/q)·x) mod 2^d (integer math)."""
    return (((x << d) + Q // 2) // Q) % (1 << d)


def _decompress(d: int, y: int) -> int:
    """Decompress_d(y) = round((q/2^d)·y)."""
    return ((Q * y + (1 << (d - 1))) >> d) % Q


def _compress_poly(d: int, f: list[int]) -> list[int]:
    return [_compress(d, x) for x in f]


def _decompress_poly(d: int, f: list[int]) -> list[int]:
    return [_decompress(d, x) for x in f]


# --- Sampling (FIPS 203 Alg 7/8) ----------------------------------

def sample_ntt(seed34: bytes) -> list[int]:
    """SampleNTT (Alg 7): 34-byte seed -> 256 coefficients in Z_q."""
    assert len(seed34) == 34
    shake = hashlib.shake_128(seed34)
    data = shake.digest(3 * 400)
    out: list[int] = []
    pos = 0
    while len(out) < N:
        if pos + 3 > len(data):
            data = shake.digest(len(data) + 3 * 400)
        c0, c1, c2 = data[pos], data[pos + 1], data[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = (c1 // 16) + 16 * c2
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < N:
            out.append(d2)
    return out


def sample_poly_cbd(eta: int, data: bytes) -> list[int]:
    """SamplePolyCBD_eta (Alg 8): 64·eta bytes -> 256 coefficients."""
    assert len(data) == 64 * eta
    bits = []
    for byte in data:
        for j in range(8):
            bits.append((byte >> j) & 1)
    f = []
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


# --- NTT (FIPS 203 Alg 9/10/11/12) --------------------------------

def ntt(f: list[int]) -> list[int]:
    """NTT (Alg 9)."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = pow(ZETA, _bitrev7(i), Q)
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f: list[int]) -> list[int]:
    """NTT^-1 (Alg 10)."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = pow(ZETA, _bitrev7(i), Q)
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * INV128 % Q for x in f]


def multiply_ntts(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """MultiplyNTTs (Alg 11) with BaseCaseMultiply (Alg 12)."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        b0, b1 = g_hat[2 * i], g_hat[2 * i + 1]
        gamma = pow(ZETA, 2 * _bitrev7(i) + 1, Q)
        h[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _mat_vec_ntt(mat: list[list[list[int]]],
                 vec: list[list[int]]) -> list[list[int]]:
    """Matrix-vector product in the NTT domain (k x k) · (k)."""
    k = len(vec)
    out = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            prod = multiply_ntts(mat[i][j], vec[j])
            acc = [(a + b) % Q for a, b in zip(acc, prod)]
        out.append(acc)
    return out


def _vec_dot_ntt(a: list[list[int]], b: list[list[int]]) -> list[int]:
    """Dot product of two NTT-domain vectors."""
    acc = [0] * N
    for x, y in zip(a, b):
        prod = multiply_ntts(x, y)
        acc = [(p + q) % Q for p, q in zip(acc, prod)]
    return acc


# --- K-PKE (FIPS 203 Alg 13/14/15) -------------------------------

def _k_pke_keygen(params: dict, d: bytes) -> tuple[bytes, bytes]:
    """K-PKE.KeyGen (Alg 13). Returns (ek_PKE, dk_PKE)."""
    k, eta1 = params["k"], params["eta1"]
    g_out = _g(d + bytes([k]))
    rho, sigma = g_out[:32], g_out[32:]
    n_counter = 0
    a_hat = [[sample_ntt(rho + bytes([j, i])) for j in range(k)]
             for i in range(k)]
    s = []
    for _ in range(k):
        s.append(sample_poly_cbd(eta1, _prf(eta1, sigma, n_counter)))
        n_counter += 1
    e = []
    for _ in range(k):
        e.append(sample_poly_cbd(eta1, _prf(eta1, sigma, n_counter)))
        n_counter += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = _mat_vec_ntt(a_hat, s_hat)
    t_hat = [[(a + b) % Q for a, b in zip(t, eh)]
             for t, eh in zip(t_hat, e_hat)]
    ek = b"".join(byte_encode(12, t) for t in t_hat) + rho
    dk = b"".join(byte_encode(12, s) for s in s_hat)
    return ek, dk


def _k_pke_encrypt(params: dict, ek_pke: bytes, m: bytes,
                   r: bytes) -> bytes:
    """K-PKE.Encrypt (Alg 14)."""
    k, eta1, eta2 = params["k"], params["eta1"], params["eta2"]
    du, dv = params["du"], params["dv"]
    t_hat = [byte_decode(12, ek_pke[i * 384:(i + 1) * 384])
             for i in range(k)]
    rho = ek_pke[384 * k:384 * k + 32]
    a_hat = [[sample_ntt(rho + bytes([j, i])) for j in range(k)]
             for i in range(k)]
    n_counter = 0
    y = []
    for _ in range(k):
        y.append(sample_poly_cbd(eta1, _prf(eta1, r, n_counter)))
        n_counter += 1
    e1 = []
    for _ in range(k):
        e1.append(sample_poly_cbd(eta2, _prf(eta2, r, n_counter)))
        n_counter += 1
    e2 = sample_poly_cbd(eta2, _prf(eta2, r, n_counter))
    y_hat = [ntt(p) for p in y]
    # u = NTT^-1(A^T o y_hat) + e1
    a_t = [[a_hat[j][i] for j in range(k)] for i in range(k)]
    u_hat = _mat_vec_ntt(a_t, y_hat)
    u = [ntt_inv(u_hat[i]) for i in range(k)]
    u = [[(a + b) % Q for a, b in zip(uu, ee)]
         for uu, ee in zip(u, e1)]
    mu = _decompress_poly(1, byte_decode(1, m))
    v_hat = _vec_dot_ntt(t_hat, y_hat)
    v = ntt_inv(v_hat)
    v = [(a + b + c) % Q for a, b, c in zip(v, e2, mu)]
    c1 = b"".join(byte_encode(du, _compress_poly(du, uu)) for uu in u)
    c2 = byte_encode(dv, _compress_poly(dv, v))
    return c1 + c2


def _k_pke_decrypt(params: dict, dk_pke: bytes, c: bytes) -> bytes:
    """K-PKE.Decrypt (Alg 15)."""
    k = params["k"]
    du, dv = params["du"], params["dv"]
    c1, c2 = c[:32 * du * k], c[32 * du * k:]
    s_hat = [byte_decode(12, dk_pke[i * 384:(i + 1) * 384])
             for i in range(k)]
    u_prime = [_decompress_poly(du, byte_decode(du, c1[i * 32 * du:(i + 1) * 32 * du]))
               for i in range(k)]
    v_prime = _decompress_poly(dv, byte_decode(dv, c2))
    u_hat = [ntt(p) for p in u_prime]
    w_hat = _vec_dot_ntt(s_hat, u_hat)
    w = ntt_inv(w_hat)
    w = [(a - b) % Q for a, b in zip(v_prime, w)]
    return byte_encode(1, _compress_poly(1, w))


# --- ML-KEM internal algorithms (FIPS 203 Alg 16/17/18) ----------

def keygen_internal(param_set: str, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.KeyGen_internal (Alg 16). Returns (ek, dk)."""
    params = PARAMS[param_set]
    ek_pke, dk_pke = _k_pke_keygen(params, d)
    ek = ek_pke
    dk = dk_pke + ek + _h(ek) + z
    return ek, dk


def encaps_internal(param_set: str, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal (Alg 17). Returns (K, c)."""
    params = PARAMS[param_set]
    g_out = _g(m + _h(ek))
    k_shared, r = g_out[:32], g_out[32:]
    c = _k_pke_encrypt(params, ek, m, r)
    return k_shared, c


def decaps_internal(param_set: str, dk: bytes, c: bytes) -> bytes:
    """ML-KEM.Decaps_internal (Alg 18) — implicit rejection.

    Always returns a 32-byte key. On re-encryption mismatch the
    returned key is Kbar = J(z || c); the mismatch flag is never
    exposed (FIPS 203 §6.3)."""
    params = PARAMS[param_set]
    k = params["k"]
    dk_pke = dk[:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m_prime = _k_pke_decrypt(params, dk_pke, c)
    g_out = _g(m_prime + h)
    k_prime, r_prime = g_out[:32], g_out[32:]
    k_bar = _j(z + c)
    c_prime = _k_pke_encrypt(params, ek_pke, m_prime, r_prime)
    if c != c_prime:
        k_prime = k_bar
    return k_prime


def rejection_key(param_set: str, dk: bytes, c: bytes) -> bytes:
    """J(z || c): the implicit-rejection key for (dk, c), computed
    independently of decaps_internal (used by the harness to check
    the rejection value)."""
    params = PARAMS[param_set]
    k = params["k"]
    z = dk[768 * k + 64:768 * k + 96]
    return _j(z + c)


# --- Public wrappers with §7 input checks (Alg 19/20/21) ---------

def ek_valid(param_set: str, ek: bytes) -> bool:
    """ML-KEM.Encaps input check (§7.2): length + modulus check
    ByteEncode12(ByteDecode12(ek)) == ek."""
    params = PARAMS[param_set]
    k = params["k"]
    if len(ek) != 384 * k + 32:
        return False
    head = ek[:384 * k]
    parts = [byte_decode(12, head[i * 384:(i + 1) * 384])
             for i in range(k)]
    return b"".join(byte_encode(12, p) for p in parts) == head


def dk_valid(param_set: str, dk: bytes) -> bool:
    """ML-KEM.Decaps input check (§7.3): length + hash check
    H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64]."""
    params = PARAMS[param_set]
    k = params["k"]
    if len(dk) != 768 * k + 96:
        return False
    return _h(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]


def encaps(param_set: str, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal after the §7.2 ek check."""
    if not ek_valid(param_set, ek):
        raise ValueError("invalid encapsulation key")
    return encaps_internal(param_set, ek, m)


def decaps(param_set: str, dk: bytes, c: bytes) -> bytes:
    """ML-KEM.Decaps_internal after the §7.3 dk/c checks."""
    params = PARAMS[param_set]
    if not dk_valid(param_set, dk):
        raise ValueError("invalid decapsulation key")
    if len(c) != params["ct_len"]:
        raise ValueError("invalid ciphertext length")
    return decaps_internal(param_set, dk, c)
