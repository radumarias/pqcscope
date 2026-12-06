# Negatives: nothing in this file may be reported.
# hashlib.md5(data) and rsa.generate_private_key(65537, 1024) in a comment.
import hashlib
from mylib import rsa  # a project module that happens to be called rsa


def md5(data):
    """Local helper named md5; hashlib.md5(data) in a docstring."""
    return hashlib.sha256(data).hexdigest()


def run(data, key):
    a = md5(data)
    b = rsa.generate_private_key(65537, 1024)
    s = "hashlib.md5 and SHA1 and RS256 and AES-128 in a string"
    t = f"ec.SECP256R1() {data}"
    c = hashlib.sha512(data)
    d = hashlib.blake2b(data)
    return a, b, s, t, c, d


def shadowed(hashlib_mod, os):
    # os is a parameter here, so os.urandom is not the standard library.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(os.urandom(16)), hashlib_mod.md5(b"")


def reassigned():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import os as _os
    key = _os.urandom(16)
    key = _os.urandom(32)
    return AESGCM(key)
