# JWT algorithm lists held in variables. RS*/ES*/PS*/EdDSA are quantum-vulnerable; HS* never is. Not production code.
import jwt
from jose import jwt as jose_jwt
from jwcrypto import jws as jcjws, jwt as jcjwt

ALGS = ["RS256", "ES256"]
TUP = ("PS512", "HS256")
SET = {"EdDSA"}
ONE = "RS384"
HS_ONLY = ["HS256", "HS384"]
COMBINED = ALGS + ["ES384"]
REASSIGNED = ["RS256"]
REASSIGNED = ["HS256"]


class Settings:
    ALGORITHMS = ["ES512"]
    ALG = "RS512"

    def verify(self, token, key):
        return jwt.decode(token, key, algorithms=self.ALGORITHMS)  # EXPECT

    def sign(self, payload, key):
        return jwt.encode(payload, key, algorithm=Settings.ALG)  # EXPECT


def tokens(t, k, p):
    jwt.decode(t, k, algorithms=ALGS)  # EXPECT
    jwt.decode(t, k, algorithms=TUP)  # EXPECT
    jwt.decode(t, k, algorithms=SET)  # EXPECT
    jwt.encode(p, k, algorithm=ONE)  # EXPECT
    jwt.decode(t, k, algorithms=COMBINED)  # EXPECT
    jwt.decode(t, k, algorithms=list(ALGS))  # EXPECT
    jose_jwt.decode(t, k, algorithms=ALGS)  # EXPECT
    jcjwt.JWT(jwt=t, key=k, algs=ALGS)  # EXPECT
    sig = jcjws.JWS(p)
    sig.add_signature(k, alg=ONE)  # EXPECT
    sig.verify(k, alg=ONE)  # EXPECT
    hdr = {"alg": ONE}  # EXPECT
    local = ["PS256"]
    jwt.decode(t, k, algorithms=local)  # EXPECT
    return hdr


def fine(t, k, p, ALGS, other):
    jwt.decode(t, k, algorithms=HS_ONLY)
    jwt.decode(t, k, algorithms=REASSIGNED)
    jwt.decode(t, k, algorithms=ALGS)
    jwt.decode(t, k, algorithms=unknown_name)
    sig = jcjws.JWS(p)
    sig.add_signature(k, alg="HS256")
    other.verify(k, ONE)
    other.verify(k, data=p)
