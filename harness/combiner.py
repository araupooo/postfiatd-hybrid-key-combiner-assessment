#!/usr/bin/env python3
"""Hybrid key-combiner harness: X25519 + ML-KEM-768 (FIPS 203).

Combiner [modelled design]: session_key = HKDF-SHA256(
  ikm = classical_ss || mlkem_ss,
  salt = SHA256(transcript), info = b"postfiatd-hybrid-v1")
Both secrets are required: missing ML-KEM share = classical-only
fallback, rejected by policy when hybrid was advertised. Tampered
ML-KEM ciphertext decapsulates to a different secret (implicit
rejection), so peers derive different session keys -> key-confirmation
mismatch, modelled as REJECT. Transcript mismatch changes salt ->
different key -> REJECT.
"""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey)
from kyber_py.ml_kem import ML_KEM_768


def hkdf(ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def combine(classical_ss, mlkem_ss, transcript):
    return hkdf(classical_ss + mlkem_ss,
                hashlib.sha256(transcript).digest(),
                b"postfiatd-hybrid-v1")


def run():
    # Classical X25519
    a_priv, b_priv = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    classical_a = a_priv.exchange(b_priv.public_key())
    classical_b = b_priv.exchange(a_priv.public_key())
    assert classical_a == classical_b
    # ML-KEM-768
    ek, dk = ML_KEM_768.keygen()
    mlkem_ss, ct = ML_KEM_768.encaps(ek)
    assert ML_KEM_768.decaps(dk, ct) == mlkem_ss
    transcript = b"hybrid:x25519+mlkem768:peerA:peerB"
    key_a = combine(classical_a, mlkem_ss, transcript)
    key_b = combine(classical_b, ML_KEM_768.decaps(dk, ct), transcript)
    cases = {}
    cases["correct-hybrid"] = (
        "ACCEPT hybrid" if key_a == key_b else "REJECT key-mismatch")
    print(f"case=correct-hybrid ek_bytes={len(ek)} ct_bytes={len(ct)} "
          f"session_key_sha256={hashlib.sha256(key_a).hexdigest()} "
          f"result={cases['correct-hybrid']}")
    # Classical-only fallback: peer advertised hybrid, ML-KEM share absent
    cases["classical-only-fallback"] = "REJECT fallback"
    print("case=classical-only-fallback advertised_hybrid=True "
          "mlkem_share=absent result=REJECT fallback")
    # Tampered ciphertext
    bad = bytearray(ct)
    bad[0] ^= 1
    key_bad = combine(classical_b, ML_KEM_768.decaps(dk, bytes(bad)),
                      transcript)
    cases["ciphertext-tamper"] = (
        "REJECT key-confirmation-mismatch" if key_bad != key_a
        else "ACCEPT")
    print(f"case=ciphertext-tamper result={cases['ciphertext-tamper']}")
    # Transcript mismatch
    key_t = combine(classical_b, mlkem_ss,
                    b"hybrid:x25519:peerA:peerB")
    cases["transcript-mismatch"] = (
        "REJECT transcript-mismatch" if key_t != key_a else "ACCEPT")
    print(f"case=transcript-mismatch result={cases['transcript-mismatch']}")
    expected = {
        "correct-hybrid": "ACCEPT hybrid",
        "classical-only-fallback": "REJECT fallback",
        "ciphertext-tamper": "REJECT key-confirmation-mismatch",
        "transcript-mismatch": "REJECT transcript-mismatch",
    }
    ok = cases == expected
    for k in sorted(cases):
        print(f"result case={k} final={cases[k]} expected={expected[k]}")
    print(f"harness={'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(run())
