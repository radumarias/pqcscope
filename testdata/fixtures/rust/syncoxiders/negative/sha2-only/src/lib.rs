use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy)]
pub enum HashKind {
    Sha256,
    Blake3,
}

pub fn digest(kind: HashKind, data: &[u8]) -> Vec<u8> {
    match kind {
        HashKind::Sha256 => Sha256::digest(data).to_vec(),
        HashKind::Blake3 => blake3::hash(data).as_bytes().to_vec(),
    }
}
