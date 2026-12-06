use std::fs::File;
use std::io;
use std::path::Path;

pub use change_tree_merge::HashKind;

pub mod change_tree_merge;

pub fn file_hash(path: &Path, kind: HashKind) -> io::Result<String> {
    match kind {
        HashKind::Md5 => Ok(chksum_md5::chksum(File::open(path)?)
            .unwrap()
            .to_hex_lowercase()),
        HashKind::Sha1 => {
            unimplemented!("sha1")
        }
        HashKind::Sha256 => {
            unimplemented!("sha256")
        }
    }
}
