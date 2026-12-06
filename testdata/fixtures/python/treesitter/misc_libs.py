# python-rsa, ecdsa, PyNaCl, paramiko, jwcrypto, ssl, liboqs. Not production code.
import rsa
import ssl
import paramiko
import oqs
from ecdsa import SigningKey, VerifyingKey, NIST256p, NIST384p, ECDH
from nacl.signing import SigningKey as NaclSigningKey
from nacl.public import PrivateKey, Box
from jwcrypto import jwk
from OpenSSL import SSL, crypto


def run(msg, peer, sock):
    pub, priv = rsa.newkeys(512)  # EXPECT RSA-512
    sig = rsa.sign(msg, priv, "SHA-1")  # EXPECT SHA1withRSA
    ct = rsa.encrypt(msg, pub)  # EXPECT RSA PKCS#1 v1.5 encryption
    sk = SigningKey.generate(curve=NIST256p)  # EXPECT ECDSA P-256
    sk2 = SigningKey.generate()  # EXPECT ECDSA default NIST192p
    vk = VerifyingKey.from_string(b"x" * 96, curve=NIST384p)  # EXPECT ECDSA P-384
    ecdh = ECDH(curve=NIST256p)  # EXPECT ECDH P-256
    nk = NaclSigningKey.generate()  # EXPECT Ed25519
    box = Box(PrivateKey.generate(), peer)  # EXPECT X25519
    hk = paramiko.RSAKey.generate(2048)  # EXPECT RSA-2048 SSH key
    ek = paramiko.ECDSAKey.generate()  # EXPECT ECDSA P-256 SSH key default
    jk = jwk.JWK.generate(kty="EC", crv="P-384")  # EXPECT JWK P-384
    jr = jwk.JWK.generate(kty="RSA", size=2048)  # EXPECT JWK RSA-2048
    ctx = ssl.create_default_context()
    ctx.set_ecdh_curve("prime256v1")  # EXPECT pinned TLS group
    octx = SSL.Context(SSL.TLS_METHOD)
    octx.set_tmp_ecdh(crypto.get_elliptic_curve("secp384r1"))  # EXPECT pinned TLS group (pyOpenSSL)
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    jo = jwk.JWK.generate(kty="oct", size=256)
    return pub, sig, ct, sk, sk2, vk, ecdh, nk, box, hk, ek, jk, jr, ctx, octx, kem, jo
