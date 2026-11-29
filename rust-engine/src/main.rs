mod hashing;

use std::path::Path;

fn main() {
    let file_path = Path::new("sample.exe");

    match hashing::calculate_sha256(file_path) {
        Ok(hash) => {
            println!("SHA-256: {}", hash);
        }
        Err(error) => {
            eprintln!("Error calculating hash: {}", error);
        }
    }
}