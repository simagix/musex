"""Pure-Python Ed25519 (RFC 8032 reference algorithm), stdlib only.

Why: asymmetric signing lets Muse hold a private key on its side while
the daemon stores only a public key — no shared secret ever crosses chat
or the file channel, and revoking Muse is deleting one public key.
Speed is irrelevant here: one signature per job envelope.
"""
from __future__ import annotations

import hashlib

_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _q - 2, _q) % _q
_I = pow(2, (_q - 1) // 4, _q)
_By = 4 * pow(5, _q - 2, _q) % _q
_Bx = pow((_By * _By - 1) * pow(_d * _By * _By + 1, _q - 2, _q) % _q,
          (_q + 3) // 8, _q)
if (_Bx * _Bx - (_By * _By - 1) * pow(_d * _By * _By + 1, _q - 2, _q)) % _q != 0:
    _Bx = _Bx * _I % _q
if _Bx % 2 != 0:
    _Bx = _q - _Bx
_B = (_Bx, _By)


def _add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = _d * x1 * x2 * y1 * y2 % _q
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _q - 2, _q) % _q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _q - 2, _q) % _q)


def _mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        e >>= 1
    return Q


def _encode_point(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(s: bytes):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(s, "little") & (2 ** 255 - 1)
    sign = s[31] >> 7
    x = pow((y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q,
            (_q + 3) // 8, _q)
    if (x * x - (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q)) % _q != 0:
        x = x * _I % _q
    if x % 2 != sign:
        x = _q - x
    return (x, y)


def _hint(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def public_key(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode_point(_mul(_B, a))


def sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pk = _encode_point(_mul(_B, a))
    r = _hint(h[32:] + msg) % _l
    R = _encode_point(_mul(_B, r))
    S = (r + _hint(R + pk + msg) * a) % _l
    return R + S.to_bytes(32, "little")


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pk) != 32 or len(sig) != 64:
            return False
        R = _decode_point(sig[:32])
        A = _decode_point(pk)
        S = int.from_bytes(sig[32:], "little")
        if S >= _l:
            return False
        h = _hint(sig[:32] + pk + msg) % _l
        return _mul(_B, S) == _add(R, _mul(A, h))
    except Exception:
        return False
