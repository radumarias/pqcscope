# pycryptodome / PyCrypto samples. Not production code.
from Crypto.PublicKey import RSA, ECC, DSA
from Crypto.Signature import pkcs1_15, DSS, eddsa
from Crypto.Cipher import AES, DES, DES3, ARC4, PKCS1_OAEP
from Crypto.Hash import MD5, SHA1, SHA256, HMAC
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Cryptodome.PublicKey import RSA as XRSA


def run(data, pw, salt):
    k = RSA.generate(2048)  # EXPECT RSA-2048
    kx = XRSA.generate(bits=1024)  # EXPECT RSA-1024 via Cryptodome alias
    imp = RSA.import_key(open("k.pem").read())  # EXPECT RSA import
    ek = ECC.generate(curve="P-256")  # EXPECT P-256
    ed = ECC.generate(curve="Ed25519")  # EXPECT Ed25519
    dk = DSA.generate(2048)  # EXPECT DSA-2048
    s = pkcs1_15.new(k).sign(SHA256.new(data))  # EXPECT RSA PKCS#1 v1.5
    ds = DSS.new(ek, "fips-186-3")  # EXPECT DSS
    es = eddsa.new(ed, "rfc8032")  # EXPECT EdDSA
    o = PKCS1_OAEP.new(k, hashAlgo=SHA1)  # EXPECT OAEP (SHA1 module argument is not a digest finding)
    h1 = MD5.new(data)  # EXPECT MD5
    h2 = SHA1.new(data)  # EXPECT SHA-1
    mac = HMAC.new(b"secret")  # EXPECT HmacMD5 default
    mac2 = HMAC.new(b"secret", digestmod=SHA1)  # EXPECT HmacSHA1
    kd = PBKDF2(pw, salt)  # EXPECT PBKDF2 default HMAC-SHA1
    c1 = DES.new(get_random_bytes(8), DES.MODE_CBC)  # EXPECT DES
    c2 = DES3.new(get_random_bytes(24), DES3.MODE_CBC)  # EXPECT 3DES
    c3 = ARC4.new(get_random_bytes(16))  # EXPECT RC4
    c4 = AES.new(get_random_bytes(32), AES.MODE_ECB)  # EXPECT AES-ECB
    return k, kx, imp, ek, ed, dk, s, ds, es, o, h1, h2, mac, mac2, kd, c1, c2, c3, c4


def fine(data, pw, salt):
    key = get_random_bytes(32)
    a = AES.new(key, AES.MODE_GCM)
    b = SHA256.new(data)
    c = HMAC.new(key, digestmod=SHA256)
    d = PBKDF2(pw, salt, 32, count=600000, hmac_hash_module=SHA256)
    return a, b, c, d
