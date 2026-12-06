// Vulnerable sample for pqcscope fixtures. Not production code.
use rsa::RsaPrivateKey;

pub fn generate<R: rsa::rand_core::CryptoRngCore>(rng: &mut R) -> RsaPrivateKey {
    RsaPrivateKey::new(rng, 2048).expect("keygen")
}
