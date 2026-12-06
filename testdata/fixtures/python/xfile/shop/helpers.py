# A local helper module that wraps crypto.
from cryptography.hazmat.primitives.asymmetric import rsa


def make_key(size=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=size)  # EXPECT definition


def make_named():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # EXPECT definition
    return key


def not_a_wrapper():
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT no return
    return 1


def double(n):
    return n * 2
