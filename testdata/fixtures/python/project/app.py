# Application code (pqcscope fixture). Not production code.
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(payload, key):
    return jwt.encode(payload, key, algorithm="RS256")


def legacy_digest():
    return hashes.Hash(hashes.SHA1())


# rsa.generate_private_key in a comment is not a finding.
