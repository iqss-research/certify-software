"""The verifiable random function of RFC 9381, suite ECVRF-EDWARDS25519-SHA512-TAI (paper S3.1,
S7.2, 12 October 2026): the archive's nonce nu and seed proof phi are (nu, phi) = VRF(k_seed,priv,
enc(gamma)), nu the 64-byte output and phi the 80-byte proof. Anyone holding the public seed key
checks the proof and recomputes nu; only the holder of the private half can make it.

The curve arithmetic is RFC 8032's edwards25519 in extended coordinates, written here in full so
that the check depends on no library's edge-case behaviour (the schema pins the criteria of
verification: a point that does not decode, or a proof whose s is not below the group order, is
invalid). The secret key is a 32-byte Ed25519 seed of RFC 8032; the secret scalar and the public
key follow its Section 5.1.5, so an Ed25519 key pair serves as a seed key pair.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

SUITE_STRING = b"\x03"
P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493          # the group order
D = (-121665 * pow(121666, P - 2, P)) % P
COFACTOR = 8
PT_LEN, C_LEN, Q_LEN, H_LEN = 32, 16, 32, 64
PROOF_LEN = PT_LEN + C_LEN + Q_LEN                            # 80 bytes
_SQRT_M1 = pow(2, (P - 1) // 4, P)


class VRFError(ValueError):
    """A key, a point or a proof that is invalid under the suite's rules."""


@dataclass(frozen=True)
class _Point:
    """A point in extended coordinates (X : Y : Z : T), X*Y = Z*T, on edwards25519."""
    x: int
    y: int
    z: int
    t: int

    def add(self, other: "_Point") -> "_Point":
        a = (self.y - self.x) * (other.y - other.x) % P
        b = (self.y + self.x) * (other.y + other.x) % P
        c = self.t * 2 * D * other.t % P
        d = self.z * 2 * other.z % P
        e, f, g, h = b - a, d - c, d + c, b + a
        return _Point(e * f % P, g * h % P, f * g % P, e * h % P)

    def double(self) -> "_Point":
        a = self.x * self.x % P
        b = self.y * self.y % P
        c = 2 * self.z * self.z % P
        h = a + b
        e = h - (self.x + self.y) * (self.x + self.y)
        g = a - b
        f = c + g
        return _Point(e * f % P, g * h % P, f * g % P, e * h % P)

    def negate(self) -> "_Point":
        return _Point((-self.x) % P, self.y, self.z, (-self.t) % P)

    def multiply(self, scalar: int) -> "_Point":
        result, addend = IDENTITY, self
        while scalar > 0:
            if scalar & 1:
                result = result.add(addend)
            addend = addend.double()
            scalar >>= 1
        return result

    def is_identity(self) -> bool:
        return self.x % P == 0 and (self.y - self.z) % P == 0

    def encode(self) -> bytes:
        """point_to_string: the y coordinate little-endian, the top bit the x coordinate's parity (RFC 8032, 5.1.2)."""
        inverse = pow(self.z, P - 2, P)
        x, y = self.x * inverse % P, self.y * inverse % P
        return (y | ((x & 1) << 255)).to_bytes(32, "little")


IDENTITY = _Point(0, 1, 1, 0)
BASE = _Point(15112221349535400772501151409588531511454012693041857206046113283949847762202,
              46316835694926478169428394003475163141307993866256225615783033603165251855960, 1,
              15112221349535400772501151409588531511454012693041857206046113283949847762202
              * 46316835694926478169428394003475163141307993866256225615783033603165251855960 % P)


def decode_point(data: bytes) -> _Point:
    """string_to_point (RFC 8032, 5.1.3); raises VRFError when the bytes decode to no point."""
    if len(data) != 32:
        raise VRFError("a point is 32 bytes")
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        raise VRFError("the y coordinate is not below the field size")
    y2 = y * y % P
    u, v = (y2 - 1) % P, (D * y2 + 1) % P
    x2 = u * pow(v, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * _SQRT_M1 % P
        if x * x % P != x2:
            raise VRFError("the bytes decode to no point on the curve")
    if x == 0 and sign == 1:
        raise VRFError("the bytes decode to no point on the curve")
    if x & 1 != sign:
        x = P - x
    return _Point(x, y, 1, x * y % P)


def _int_le(data: bytes) -> int:
    return int.from_bytes(data, "little")


def secret_scalar(secret_key: bytes) -> tuple[int, bytes]:
    """The secret scalar x and the public key Y = x*B from a 32-byte secret key (RFC 8032, 5.1.5)."""
    if len(secret_key) != 32:
        raise VRFError("the secret key is 32 bytes")
    h = bytearray(hashlib.sha512(secret_key).digest()[:32])
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    x = _int_le(bytes(h))
    return x, BASE.multiply(x).encode()


def public_key(secret_key: bytes) -> bytes:
    return secret_scalar(secret_key)[1]


def _encode_to_curve(public_key_bytes: bytes, alpha: bytes) -> _Point:
    """ECVRF_encode_to_curve_try_and_increment, with the public key as the salt (RFC 9381, 5.4.1.1 and 5.5)."""
    for ctr in range(256):
        digest = hashlib.sha512(SUITE_STRING + b"\x01" + public_key_bytes + alpha + bytes([ctr]) + b"\x00").digest()
        try:
            h = decode_point(digest[:32])
        except VRFError:
            continue
        h = h.multiply(COFACTOR)
        if not h.is_identity():
            return h
    raise VRFError("no curve point found in 256 attempts")      # probability about 2^-256


def _nonce(secret_key: bytes, h_string: bytes) -> int:
    """ECVRF_nonce_generation_RFC8032 (RFC 9381, 5.4.2.2)."""
    hashed = hashlib.sha512(secret_key).digest()
    return _int_le(hashlib.sha512(hashed[32:64] + h_string).digest()) % Q


def _challenge(*points: _Point) -> int:
    """ECVRF_challenge_generation (RFC 9381, 5.4.3): the first cLen bytes of the hash, little-endian."""
    text = SUITE_STRING + b"\x02" + b"".join(point.encode() for point in points) + b"\x00"
    return _int_le(hashlib.sha512(text).digest()[:C_LEN])


def prove(secret_key: bytes, alpha: bytes) -> bytes:
    """ECVRF_prove (RFC 9381, 5.1): the 80-byte proof pi over the input alpha."""
    x, y_string = secret_scalar(secret_key)
    h = _encode_to_curve(y_string, alpha)
    gamma = h.multiply(x)
    k = _nonce(secret_key, h.encode())
    c = _challenge(decode_point(y_string), h, gamma, BASE.multiply(k), h.multiply(k))
    s = (k + c * x) % Q
    return gamma.encode() + c.to_bytes(C_LEN, "little") + s.to_bytes(Q_LEN, "little")


def proof_to_hash(proof: bytes) -> bytes:
    """ECVRF_proof_to_hash (RFC 9381, 5.2): the 64-byte output beta from a proof known to be valid."""
    gamma, _, _ = _decode_proof(proof)
    return hashlib.sha512(SUITE_STRING + b"\x03" + gamma.multiply(COFACTOR).encode() + b"\x00").digest()


def verify(public_key_bytes: bytes, alpha: bytes, proof: bytes) -> bytes:
    """ECVRF_verify with the key validated (RFC 9381, 5.3 and 5.4.5): the output beta when the proof
    is valid for alpha under this key; VRFError otherwise."""
    y = decode_point(public_key_bytes)
    if y.multiply(COFACTOR).is_identity():
        raise VRFError("the public key is a point of low order")
    gamma, c, s = _decode_proof(proof)
    h = _encode_to_curve(public_key_bytes, alpha)
    u = BASE.multiply(s).add(y.multiply(c).negate())
    v = h.multiply(s).add(gamma.multiply(c).negate())
    if _challenge(y, h, gamma, u, v) != c:
        raise VRFError("the proof does not verify under this key for this input")
    return proof_to_hash(proof)


def _decode_proof(proof: bytes) -> tuple[_Point, int, int]:
    """ECVRF_decode_proof (RFC 9381, 5.4.4)."""
    if len(proof) != PROOF_LEN:
        raise VRFError(f"a proof is {PROOF_LEN} bytes")
    gamma = decode_point(proof[:PT_LEN])
    c = _int_le(proof[PT_LEN:PT_LEN + C_LEN])
    s = _int_le(proof[PT_LEN + C_LEN:])
    if s >= Q:
        raise VRFError("the proof's s is not below the group order")
    return gamma, c, s
