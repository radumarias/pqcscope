# Vulnerable sample for pqcscope fixtures. Not production code.
from cryptography.hazmat.primitives.asymmetric import rsa


def generate():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
