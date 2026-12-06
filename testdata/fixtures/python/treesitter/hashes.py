# Weak hashes, MACs and KDFs. Not production code.
import hashlib
import hashlib as h
import hmac
from hashlib import md5, sha256
from cryptography.hazmat.primitives import hashes, hmac as chmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def digests(data, key, pw, salt):
    a = hashlib.md5(data).hexdigest()  # EXPECT MD5
    b = h.sha1(data).digest()  # EXPECT SHA-1 via alias
    c = md5(data)  # EXPECT MD5 via from-import
    d = hashlib.new("md5", data)  # EXPECT hashlib.new md5
    e = h.new(name="SHA1")  # EXPECT hashlib.new SHA1
    f = hashlib.md5(data, usedforsecurity=False)  # EXPECT low: usedforsecurity=False
    g = hashlib.sha224(data)  # EXPECT SHA-224 (classical-weak)
    m1 = hmac.new(key, data, hashlib.sha1)  # EXPECT HmacSHA1 (weak MAC, not a SHA-1 digest)
    m2 = hmac.new(key, data, digestmod="md5")  # EXPECT HmacMD5
    m3 = hmac.digest(key, data, "sha1")  # EXPECT HmacSHA1
    m4 = chmac.HMAC(key, hashes.MD5())  # EXPECT HmacMD5 (PyCA)
    k1 = hashlib.pbkdf2_hmac("sha1", pw, salt, 100000)  # EXPECT PBKDF2 SHA-1
    k2 = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=salt, iterations=100000)  # EXPECT PBKDF2HMAC SHA-1
    x = hashes.Hash(hashes.MD5())  # EXPECT hashes.MD5
    hf = hashlib.sha1  # EXPECT hash function reference
    return a, b, c, d, e, f, g, m1, m2, m3, m4, k1, k2, x, hf


def fine(data, key, pw, salt):
    # Negatives: SHA-2 and SHA-3 are not findings.
    a = hashlib.sha256(data).hexdigest()
    b = sha256(data)
    c = hashlib.new("sha3_256", data)
    d = hmac.new(key, data, hashlib.sha256)
    e = hashlib.pbkdf2_hmac("sha256", pw, salt, 600000)
    f = hashes.Hash(hashes.SHA256())
    g = chmac.HMAC(key, hashes.SHA384())
    return a, b, c, d, e, f, g
