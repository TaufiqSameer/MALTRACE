mod apk;
mod entropy;
mod hashing;
mod magic;

use std::{env, path::Path, process};

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() != 2 {
        eprintln!("Usage: rust-engine <apk_path>");
        process::exit(1);
    }

    let file_path = Path::new(&args[1]);

    if !file_path.is_file() {
        eprintln!("Error: File does not exist or is not a file");
        process::exit(1);
    }

    let file_name = file_path.file_name().unwrap_or_default().to_string_lossy();

    let hashes = match hashing::calculate_hashes(file_path) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("Error calculating hashes: {}", error);
            process::exit(1);
        }
    };

    let entropy = match entropy::calculate_entropy_file(file_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Error calculating entropy: {}", error);
            process::exit(1);
        }
    };

    let entries = match apk::list_entries(file_path) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!("APK inspection failed: {}", error);
            process::exit(1);
        }
    };
    let result = serde_json::json!({
        "file_name": file_name,
        "hashes": {
            "md5": hashes.md5,
            "sha1": hashes.sha1,
            "sha256": hashes.sha256
        },
        "entropy": entropy,
        "entries": entries
    });

    println!("{}", result);
}
