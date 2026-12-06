// Clean samples for pqcscope tree-sitter Rust tests: nothing here should be
// flagged as broken or weak.
use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

// md5::compute(d) and RsaPrivateKey::new(&mut rng, 1024) in a comment are ignored.
const NOTE: &str = "RsaPrivateKey::new(&mut rng, 1024) and md5::compute inside a string";

pub fn clean(k: &[u8], d: &[u8]) {
    let _ = Sha256::digest(d);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k).unwrap();
    m.update(d);
    let _ = Aes256Gcm::new_from_slice(k);
}

pub fn hybrid() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768, rustls::crypto::aws_lc_rs::kx_group::X25519];
    provider
}
