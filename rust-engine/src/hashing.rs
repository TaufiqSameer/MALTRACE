use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct FileHashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}


pub fn calculate_hashes(file_path: &Path) -> io::Result<FileHashes> {
    let mut file = File::open(file_path)?;

    let mut md5_hasher = Md5::new();
    let mut sha1_hasher = Sha1::new();
    let mut sha256_hasher = Sha256::new();

    let mut buffer = [0u8; 64 * 1024];

    loop {
        let bytes_read = file.read(&mut buffer)?;

        if bytes_read == 0 {
            break;
        }

        let data = &buffer[..bytes_read];

        md5_hasher.update(data);
        sha1_hasher.update(data);
        sha256_hasher.update(data);
    }

    Ok(FileHashes {
        md5: hex::encode(md5_hasher.finalize()),
        sha1: hex::encode(sha1_hasher.finalize()),
        sha256: hex::encode(sha256_hasher.finalize()),
    })
}
