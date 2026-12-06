# JWT algorithms. RS*/ES*/PS*/EdDSA are quantum-vulnerable; HS* is not a PQC finding. Not production code.
import jwt
from jose import jwt as jose_jwt, jws
from jose.constants import ALGORITHMS
from jwt.algorithms import RSAAlgorithm

ALG = "ES384"


def tokens(payload, key, token):
    a = jwt.encode(payload, key, algorithm="RS256")  # EXPECT RS256
    b = jwt.decode(token, key, algorithms=["ES256", "HS256"])  # EXPECT ES256 (critical, P-256)
    c = jose_jwt.encode(payload, key, algorithm=ALG)  # EXPECT ES384 via constant
    d = jws.sign(payload, key, algorithm=ALGORITHMS.PS512)  # EXPECT PS512
    e = jwt.encode(payload, key, "EdDSA")  # EXPECT EdDSA positional
    f = RSAAlgorithm(RSAAlgorithm.SHA384)  # EXPECT RS384
    hdr = {"alg": "RS512", "typ": "JWT"}  # EXPECT header dict
    return a, b, c, d, e, f, hdr


def fine(payload, key, token):
    a = jwt.encode(payload, key, algorithm="HS256")
    b = jwt.decode(token, key, algorithms=["HS256", "HS512"])
    c = jose_jwt.encode(payload, key)
    hdr = {"alg": "HS384", "typ": "JWT"}
    note = "algorithm RS256 is mentioned in a string"
    return a, b, c, hdr, note
