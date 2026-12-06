# AES key sizes. AES-128/192 are classical-weak (Grover); AES-256 is fine. Not production code.
import os
import secrets
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM, AESSIV
from Crypto.Cipher import AES

KEY_LEN = 24


def weak(data, pw):
    k16 = os.urandom(16)
    a = AESGCM(k16)  # EXPECT AES-128 via tracked os.urandom(16)
    k = AESGCM.generate_key(bit_length=128)  # EXPECT AES-128 generate_key
    b = AESGCM(k)
    c = Cipher(algorithms.AES(secrets.token_bytes(KEY_LEN)), modes.CBC(os.urandom(16)))  # EXPECT AES-192
    d = AES.new(b"0123456789abcdef", AES.MODE_GCM)  # EXPECT AES-128 literal key
    e = AES.new(hashlib.md5(pw).digest(), AES.MODE_CBC)  # EXPECT AES-128 from MD5 digest + MD5
    f = AES.new(hashlib.sha256(pw).digest()[:16], AES.MODE_EAX)  # EXPECT AES-128 sliced key
    g = Cipher(algorithms.AES(os.urandom(32)), modes.ECB())  # EXPECT AES-ECB
    s = AESSIV(os.urandom(32))  # EXPECT AES-128 SIV (two 128-bit keys)
    t = AESCCM(b"\x00" * 16)  # EXPECT AES-128 repeated literal
    return a, b, c, d, e, f, g, s, t


def fine(data):
    k = AESGCM.generate_key(bit_length=256)
    a = AESGCM(k)
    b = AESGCM(os.urandom(32))
    c = Cipher(algorithms.AES(secrets.token_bytes()), modes.GCM(os.urandom(12)))
    d = AES.new(os.urandom(32), AES.MODE_GCM)
    e = AESSIV(os.urandom(64))
    return a, b, c, d, e


def unknown(key, n):
    # Key size not determinable: no finding (prefer misses over noise).
    a = AESGCM(key)
    b = AES.new(os.urandom(n), AES.MODE_GCM)
    return a, b
