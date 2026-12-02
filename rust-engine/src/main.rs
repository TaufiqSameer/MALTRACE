mod hashing;
mod entropy;
mod pe;
use std::path::Path;

fn main() {
    let file_path = Path::new("target/debug/rust-engine.exe");

    match hashing::calculate_sha256(file_path) {
        Ok(hash) => {
            println!("SHA-256: {}", hash);
        }
        Err(error) => {
            eprintln!("Error calculating hash: {}", error);
        }
    }
    let data = "ABCDABCD".as_bytes();
    println!("The entropy is {:?}",(entropy::calculate_entropy(data)));
    match pe::inspect_pe(file_path) {
        Ok(info) => {
            println!("{:#?}", info);
        }
        Err(error) => {
            eprintln!("PE inspection failed: {}", error);
        }
    }
}