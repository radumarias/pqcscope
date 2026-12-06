# Look-alikes that must not be resolved to project or crypto names.
from .helpers import make_key as _unused


def make_key():
    return 1


def local(_rsa):
    return _rsa.generate_private_key(1, 2)


def calls_local_make_key():
    return make_key()
