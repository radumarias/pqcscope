# Uses of names defined in other modules.
import jwt
from jose import jwt as jose_jwt

from . import _rsa, helpers
from . import settings as cfg
from .helpers import make_key, make_named, double
from .settings import ALGS, ALG, BITS, Config, HS_ONLY
import shop.keys as k


def direct():
    return _rsa.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT re-exported through __init__


def via_module():
    return k.ec.generate_private_key(k.ec.SECP256R1())  # EXPECT re-exported through __all__ (ec key and curve)


def wrapped():
    return make_key()  # EXPECT wrapper, from-import


def wrapped_attr():
    return helpers.make_named()  # EXPECT wrapper, module attribute


def sized():
    return _rsa.generate_private_key(public_exponent=65537, key_size=BITS)  # EXPECT imported constant (RSA-1024)


def harmless():
    return double(4)


def tokens(t, key, p):
    jwt.decode(t, key, algorithms=ALGS)  # EXPECT imported list
    jwt.encode(p, key, algorithm=ALG)  # EXPECT imported string
    jwt.decode(t, key, algorithms=cfg.ALGS)  # EXPECT module attribute
    jwt.decode(t, key, algorithms=Config.ALGORITHMS)  # EXPECT imported class attribute
    jose_jwt.decode(t, key, algorithms=ALGS)  # EXPECT python-jose
    jwt.decode(t, key, algorithms=HS_ONLY)
