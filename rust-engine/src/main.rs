mod apk;
mod entropy;
mod hashing;
mod magic;
use crate::apk::scan_apk;
use std::{env, path::Path, process};

fn main() -> Result<(), Box<dyn std::error::Error>> {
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

    let result = scan_apk(file_path)?;

    let output = serde_json::json!({
        "file_name": file_name,
        "hashes": hashes,
        "overall_entropy": entropy,
        "apk_analysis": result
    });
    
    println!("{}", serde_json::to_string_pretty(&output)?);
    
    Ok(())
}
