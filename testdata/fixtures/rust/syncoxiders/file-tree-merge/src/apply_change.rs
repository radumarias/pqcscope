use crate::{file_hash, HashKind};
use std::path::Path;

// "chksum_md5::chksum" and HashKind::Md5 in a comment or string must not count.
const DOC: &str = "uses HashKind::Md5 and chksum_md5::chksum internally";

pub fn same_file(path1: &Path, path2: &Path, verify: bool) -> bool {
    if verify {
        let hash1 = file_hash(path1, HashKind::Md5).unwrap();
        let hash2 = file_hash(path2, HashKind::Sha256).unwrap();
        return hash1 == hash2;
    }
    false
}
