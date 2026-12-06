// Vulnerable samples for pqcscope tree-sitter Rust tests. Not production code.
// NOT real keys: random bytes wrapped in a PEM shape, for scanner tests only.
use ring::signature as sig;
use ring::agreement::{self, X25519};
use ed25519_dalek::SigningKey as EdKey;
use x25519_dalek::{EphemeralSecret, PublicKey};
use openssl::rsa::Rsa;
use openssl::nid::Nid;
use openssl::hash::MessageDigest;
use openssl::symm::Cipher;
use sha1::{Digest, Sha1};
use des::*;
use dsa::{Components, KeySize};
use k256::ecdsa::SigningKey as K256Key;
use jsonwebtoken::Algorithm;

const BITS: u32 = 1024;

static EC_PEM: &str = "-----BEGIN EC PRIVATE KEY-----\n1r2jQBvpyMvMyTX2zR9hImrhUziuGjQATTO6DSRqwEyBsbryPjv57vX3nytJNK+H9VILablLDZguhbtV\n-----END EC PRIVATE KEY-----"; // EXPECT hardcoded_key

pub fn weak(rng: &mut impl rand_core::CryptoRngCore) {
    let _ = &sig::ECDSA_P256_SHA256_ASN1_SIGNING; // EXPECT ring_p256
    let _ = &sig::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY; // EXPECT ring_rsa_sha1
    let _ = agreement::EphemeralPrivateKey::generate(&X25519, rng); // EXPECT ring_x25519
    let ed = EdKey::generate(rng); // EXPECT ed25519
    let _sig = ed.sign(b"m"); // EXPECT ed25519_sign
    let secret = EphemeralSecret::random_from_rng(rng); // EXPECT x25519
    let _ = secret.diffie_hellman(&PublicKey::from([9u8; 32])); // EXPECT x25519_dh
    let _ = Rsa::generate(BITS); // EXPECT openssl_rsa_1024
    let _ = openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1); // EXPECT openssl_p256
    let _ = MessageDigest::md5(); // EXPECT openssl_md5
    let _ = Cipher::des_ede3_cbc(); // EXPECT openssl_3des
    let _ = Sha1::digest(b"x"); // EXPECT sha1
    let _ = Des::new_from_slice(&[0u8; 8]); // EXPECT des (glob import)
    let _ = Components::generate(rng, KeySize::DSA_1024_160); // EXPECT dsa_1024
    let _k = K256Key::random(rng); // EXPECT k256
    let _ = Algorithm::ES256; // EXPECT jwt_es256
    let _ = rsa::RsaPrivateKey::new(rng, 1024); // EXPECT rsa_1024
}
