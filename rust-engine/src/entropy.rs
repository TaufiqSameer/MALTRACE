pub fn calculate_entropy(data: &[u8]) -> Option<f64> {
    if data.is_empty() {
        return None;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let entropy = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum();

    Some(entropy)
}

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub fn calculate_entropy_file(file_path: &Path) -> io::Result<Option<f64>> {
    let mut file = File::open(file_path)?;
    let mut counts = [0u64; 256];
    let mut buffer = [0u8; 64 * 1024];
    let mut total_bytes = 0u64;
    loop {
        let bytes_read = file.read(&mut buffer)?;

        if bytes_read == 0 {
            break;
        }
        for &byte in &buffer[..bytes_read] {
            counts[byte as usize] += 1;
        }

        total_bytes += bytes_read as u64;
    }
    if total_bytes == 0 {
        return Ok(None);
    }
    let total = total_bytes as f64;
    let entropy = counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum();

    Ok(Some(entropy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_none() {
        assert_eq!(calculate_entropy(&[]), None);
    }

    #[test]
    fn constant_data_is_zero() {
        assert_eq!(calculate_entropy(&[0u8; 1024]), Some(0.0));
    }

    #[test]
    fn two_equal_symbols_is_one_bit() {
        let data: Vec<u8> = (0..1000).map(|i| (i % 2) as u8).collect();

        assert!((calculate_entropy(&data).unwrap() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn uniform_bytes_is_eight_bits() {
        let data: Vec<u8> = (0..=255u8).cycle().take(256 * 100).collect();

        assert!((calculate_entropy(&data).unwrap() - 8.0).abs() < 1e-9);
    }
}
