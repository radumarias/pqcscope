use std::sync::Arc;
use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use md5::{Digest, Md5};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use sha2::Sha256;

pub fn rsa_keygen() -> RsaPrivateKey {
    RsaPrivateKey::new(&mut OsRng, 2048).unwrap() // EXPECT rsa_keygen
}

pub fn ecdsa_sign(data: &[u8]) -> Signature {
    let sk = SigningKey::random(&mut OsRng);
    sk.sign(data) // EXPECT ecdsa_sign
}

pub fn ecdh(peer: &p256::PublicKey) -> Vec<u8> {
    let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
    secret.diffie_hellman(peer).raw_secret_bytes().to_vec() // EXPECT ecdh
}

pub fn weak_hash(d: &[u8]) -> Vec<u8> {
    Md5::digest(d).to_vec() // EXPECT weak_hash
}

pub fn jwt_rs256(pem: &[u8]) -> String {
    let claims = serde_json::json!({"sub": "alice"});
    encode(&Header::new(Algorithm::RS256), &claims, &EncodingKey::from_rsa_pem(pem).unwrap()).unwrap() // EXPECT jwt_rs256
}

pub fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider(); // EXPECT tls_classical_groups
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions().unwrap().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth())
}

pub fn negative(k: &[u8], d: &[u8]) {
    let _ = Sha256::digest(d); // NEG sha256
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k).unwrap(); // NEG hmac
    m.update(d);
    let _ = Aes256Gcm::new_from_slice(k); // NEG aes_gcm
}
