# Vulnerable samples for pqcscope fixtures (PyCA cryptography). Not production code.
# Lines with an EXPECT comment must be reported; every other line must not.
from cryptography.hazmat.primitives.asymmetric import rsa as r, ec, padding, dh, dsa
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519, ed448, x448
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives import hashes
import cryptography.hazmat.primitives.asymmetric.ec as curves

KEY_BITS = 3072


def keys():
    a = r.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT RSA-2048
    b = generate_private_key(65537, 1024)  # EXPECT RSA-1024 (classical-broken)
    c = r.generate_private_key(65537, KEY_BITS)  # EXPECT RSA-3072 via constant
    d = ec.generate_private_key(ec.SECP256R1())  # EXPECT P-256 (critical)
    e = curves.generate_private_key(curves.SECP384R1())  # EXPECT P-384 via module alias
    f = ec.derive_private_key(42, ec.SECP256K1())  # EXPECT secp256k1
    g = ed25519.Ed25519PrivateKey.generate()  # EXPECT Ed25519
    h = x25519.X25519PrivateKey.generate()  # EXPECT X25519
    i = ed448.Ed448PrivateKey.from_private_bytes(b"k" * 57)  # EXPECT Ed448
    j = x448.X448PublicKey.from_public_bytes(b"k" * 56)  # EXPECT X448
    params = dh.generate_parameters(generator=2, key_size=2048)  # EXPECT DH-2048
    k = dsa.generate_private_key(key_size=1024)  # EXPECT DSA-1024
    return a, b, c, d, e, f, g, h, i, j, params, k


def use(priv, peer, data):
    sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))  # EXPECT ECDSA
    shared = priv.exchange(ec.ECDH(), peer)  # EXPECT ECDH
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=padding.PSS.MAX_LENGTH)  # EXPECT RSASSA-PSS (MGF1 SHA-1 not a digest finding)
    oaep = padding.OAEP(  # EXPECT RSA OAEP
        mgf=padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None,
    )
    v1 = padding.PKCS1v15()  # EXPECT RSA PKCS#1 v1.5
    curve = ec.SECP521R1  # EXPECT bare curve class
    return sig, shared, pss, oaep, v1, curve
