use crate::magic::{FileType, detect_magic, extension_mismatch};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};
use thiserror::Error;
use zip::ZipArchive;

pub const MAX_ENTRIES: usize = 5_000;
pub const MAX_ENTRY_SIZE: u64 = 50 * 1024 * 1024;
pub const MAX_TOTAL_UNCOMPRESSED: u64 = 500 * 1024 * 1024;
const BUFFER_SIZE: usize = 64 * 1024;
const PREFIX_LEN: usize = 16;
const HIGH_ENTROPY: f64 = 7.5;
#[derive(Debug, Error)]
pub enum ApkError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("not a valid ZIP/APK: {0}")]
    Zip(#[from] zip::result::ZipError),
}

#[derive(Debug, Serialize)]
pub struct EntryInfo {
    pub name: String,
    pub compressed_size: u64,
    pub declared_size: u64,
    pub actual_size: Option<u64>,
    pub entropy: Option<f64>,
    pub sha256: Option<String>,
    pub detected_type: Option<String>,
    pub extension_mismatch: Option<bool>,
    pub size_mismatch: bool,
    pub error: Option<String>,
}

impl EntryInfo {
    fn failed(name: String, compressed_size: u64, declared_size: u64, error: String) -> Self {
        Self {
            name,
            compressed_size,
            declared_size,
            actual_size: None,
            entropy: None,
            sha256: None,
            detected_type: None,
            extension_mismatch: None,
            size_mismatch: false,
            error: Some(error),
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub total_entries: usize,
    pub analyzed_entries: usize,
    pub n_errors: usize,
    pub n_hidden_entries: usize,
    pub n_size_mismatch: usize,
    pub n_extension_mismatches: usize,
    pub n_dex: usize,
    pub n_native_libs: usize,
    pub max_entropy_dex: f64,
    pub max_entropy_native: f64,
    pub max_entropy_assets: f64,
    pub n_high_entropy_assets: usize,
    pub hidden_dex_or_elf_in_assets: usize,
    pub embedded_archives_in_assets: usize,
    pub total_decompressed_bytes: u64,
    pub truncated: bool,
    pub is_zip64: bool,
}

#[derive(Debug, Serialize)]
pub struct ApkScan {
    pub entries: Vec<EntryInfo>,
    pub summary: Summary,
}

fn calculate_entropy_from_counts(counts: &[u64; 256], total: u64) -> Option<f64> {
    if total == 0 {
        return None;
    }
    let len = total as f64;
    let entropy = counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / len;
            probability * (1.0 / probability).log2()
        })
        .sum();
    Some(entropy)
}

struct Analysis {
    actual_size: u64,
    entropy: Option<f64>,
    sha256: String,
    file_type: FileType,
}

enum AnalyzeError {
    TooLarge { consumed: u64 },
    Io { consumed: u64, source: io::Error },
}

fn analyze_entry<R: Read>(reader: &mut R, max_allowed: u64) -> Result<Analysis, AnalyzeError> {
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    let mut prefix = Vec::with_capacity(PREFIX_LEN);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; BUFFER_SIZE];

    loop {
        let remaining = max_allowed - total;
        let read_limit = (remaining + 1).min(BUFFER_SIZE as u64) as usize;

        let n = match reader.read(&mut buffer[..read_limit]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(AnalyzeError::Io {
                    consumed: total,
                    source: e,
                });
            }
        };
        if n == 0 {
            break;
        }
        if n as u64 > remaining {
            return Err(AnalyzeError::TooLarge {
                consumed: total + n as u64,
            });
        }

        let data = &buffer[..n];
        for &b in data {
            counts[b as usize] += 1;
        }
        hasher.update(data);
        let need = PREFIX_LEN.saturating_sub(prefix.len()).min(n);
        prefix.extend_from_slice(&data[..need]);
        total += n as u64;
    }

    Ok(Analysis {
        actual_size: total,
        entropy: calculate_entropy_from_counts(&counts, total),
        sha256: format!("{:x}", hasher.finalize()),
        file_type: detect_magic(&prefix),
    })
}
#[derive(Debug, PartialEq, Eq)]
enum ZipMetadata {
    Standard(usize),
    Zip64(usize),
}

fn read_zip64_entry_count<R: Read + Seek>(
    reader: &mut R,
    tail: &[u8],
    eocd_index: usize,
    eocd_position: u64,
) -> io::Result<Option<usize>> {
    if eocd_index < 20 || eocd_position < 20 {
        return Ok(None);
    }

    let i = eocd_index - 20;

    if tail[i..i + 4] != [0x50, 0x4b, 0x06, 0x07] {
        return Ok(None);
    }

    let disk_number = u32::from_le_bytes(tail[i + 4..i + 8].try_into().unwrap());

    let zip64_offset = u64::from_le_bytes(tail[i + 8..i + 16].try_into().unwrap());

    let total_disks = u32::from_le_bytes(tail[i + 16..i + 20].try_into().unwrap());

    if disk_number != 0 || total_disks != 1 {
        return Ok(None);
    }

    let locator_position = eocd_position - 20;

    let Some(min_record_end) = zip64_offset.checked_add(56) else {
        return Ok(None);
    };

    if min_record_end > locator_position {
        return Ok(None);
    }

    reader.seek(SeekFrom::Start(zip64_offset))?;

    let mut record = [0u8; 56];
    reader.read_exact(&mut record)?;

    if record[0..4] != [0x50, 0x4b, 0x06, 0x06] {
        return Ok(None);
    }

    let record_size = u64::from_le_bytes(record[4..12].try_into().unwrap());

    if record_size < 44 {
        return Ok(None);
    }

    let Some(record_length) = 12u64.checked_add(record_size) else {
        return Ok(None);
    };

    let Some(record_end) = zip64_offset.checked_add(record_length) else {
        return Ok(None);
    };

    if record_end != locator_position {
        return Ok(None);
    }

    let disk_number = u32::from_le_bytes(record[16..20].try_into().unwrap());

    let central_dir_disk = u32::from_le_bytes(record[20..24].try_into().unwrap());

    let entries_on_disk = u64::from_le_bytes(record[24..32].try_into().unwrap());

    let total_entries = u64::from_le_bytes(record[32..40].try_into().unwrap());

    let central_dir_size = u64::from_le_bytes(record[40..48].try_into().unwrap());

    let central_dir_offset = u64::from_le_bytes(record[48..56].try_into().unwrap());

    if disk_number != 0 || central_dir_disk != 0 || entries_on_disk != total_entries {
        return Ok(None);
    }

    let Some(directory_end) = central_dir_offset.checked_add(central_dir_size) else {
        return Ok(None);
    };

    if directory_end != zip64_offset {
        return Ok(None);
    }

    let Ok(count) = usize::try_from(total_entries) else {
        return Ok(None);
    };

    Ok(Some(count))
}

fn declared_entry_count<R: Read + Seek>(reader: &mut R) -> io::Result<Option<ZipMetadata>> {
    let len = reader.seek(SeekFrom::End(0))?;
    let tail_len = len.min(22 + 65_535);
    reader.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    reader.read_exact(&mut tail)?;
    reader.seek(SeekFrom::Start(0))?;
    if tail.len() < 22 {
        return Ok(None);
    }
    for i in (0..=tail.len() - 22).rev() {
        if tail[i..i + 4] != [0x50, 0x4b, 0x05, 0x06] {
            continue;
        }
        let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
        if i + 22 + comment_len != tail.len() {
            continue;
        }
        let eocd_position = len - tail_len + i as u64;

        let zip64_count = read_zip64_entry_count(reader, &tail, i, eocd_position)?;

        reader.seek(SeekFrom::Start(0))?;

        if let Some(count) = zip64_count {
            return Ok(Some(ZipMetadata::Zip64(count)));
        }
        let disk_number = u16::from_le_bytes([tail[i + 4], tail[i + 5]]);
        let central_dir_disk = u16::from_le_bytes([tail[i + 6], tail[i + 7]]);
        let entries_on_disk = u16::from_le_bytes([tail[i + 8], tail[i + 9]]);
        let total_entries = u16::from_le_bytes([tail[i + 10], tail[i + 11]]);
        if disk_number != 0 || central_dir_disk != 0 || entries_on_disk != total_entries {
            continue;
        }
        let central_dir_size =
            u32::from_le_bytes([tail[i + 12], tail[i + 13], tail[i + 14], tail[i + 15]]) as u64;

        let central_dir_offset =
            u32::from_le_bytes([tail[i + 16], tail[i + 17], tail[i + 18], tail[i + 19]]) as u64;

        if central_dir_size == 0xFFFF_FFFF || central_dir_offset == 0xFFFF_FFFF {
            return Ok(None);
        }

        let Some(directory_end) = central_dir_offset.checked_add(central_dir_size) else {
            return Ok(None);
        };

        if directory_end != eocd_position {
            continue;
        }
        if total_entries == 0xFFFF {
            return Ok(None);
        }
        return Ok(Some(ZipMetadata::Standard(total_entries as usize)));
    }

    Ok(None)
}

pub fn scan_apk(path: &Path) -> Result<ApkScan, ApkError> {
    scan_reader(File::open(path)?)
}

pub fn scan_reader<R: Read + Seek>(mut reader: R) -> Result<ApkScan, ApkError> {
    let metadata = declared_entry_count(&mut reader)?;

    let mut archive = ZipArchive::new(reader)?;

    let (n_hidden_entries, is_zip64) = match metadata {
        Some(ZipMetadata::Standard(count)) => (count.saturating_sub(archive.len()), false),

        Some(ZipMetadata::Zip64(count)) => (count.saturating_sub(archive.len()), true),

        None => (0, false),
    };

    let mut summary = Summary {
        total_entries: archive.len(),
        n_hidden_entries,
        is_zip64,
        ..Default::default()
    };

    let limit = archive.len().min(MAX_ENTRIES);
    if archive.len() > MAX_ENTRIES {
        summary.truncated = true;
    }

    let mut entries = Vec::with_capacity(limit);
    let mut total_decompressed = 0u64;

    for index in 0..limit {
        let mut entry = match archive.by_index(index) {
            Ok(e) => e,
            Err(e) => {
                entries.push(EntryInfo::failed(
                    format!("<entry #{index}>"),
                    0,
                    0,
                    format!("unreadable: {e}"),
                ));
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }

        let name = entry.name().to_owned();
        let compressed_size = entry.compressed_size();
        let declared_size = entry.size();

        let remaining_budget = MAX_TOTAL_UNCOMPRESSED - total_decompressed;
        if remaining_budget == 0 {
            summary.truncated = true;
            break;
        }
        if declared_size > MAX_ENTRY_SIZE || declared_size > remaining_budget {
            entries.push(EntryInfo::failed(
                name,
                compressed_size,
                declared_size,
                "skipped: exceeds size limit".into(),
            ));
            continue;
        }

        let allowed = MAX_ENTRY_SIZE.min(remaining_budget);
        let analysis = match analyze_entry(&mut entry, allowed) {
            Ok(a) => a,

            Err(AnalyzeError::TooLarge { consumed }) => {
                total_decompressed += consumed;

                entries.push(EntryInfo::failed(
                    name,
                    compressed_size,
                    declared_size,
                    "actual entry size exceeds limit".into(),
                ));

                if total_decompressed >= MAX_TOTAL_UNCOMPRESSED {
                    summary.truncated = true;
                    break;
                }

                continue;
            }

            Err(AnalyzeError::Io { consumed, source }) => {
                total_decompressed += consumed;

                entries.push(EntryInfo::failed(
                    name,
                    compressed_size,
                    declared_size,
                    format!("read error: {source}"),
                ));

                summary.truncated = true;
                break;
            }
        };
        total_decompressed += analysis.actual_size;

        let ext = Path::new(&name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let mismatch = extension_mismatch(ext, &analysis.file_type);

        update_summary(&mut summary, &name, &analysis, mismatch, declared_size);

        entries.push(EntryInfo {
            name,
            compressed_size,
            declared_size,
            actual_size: Some(analysis.actual_size),
            entropy: analysis.entropy,
            sha256: Some(analysis.sha256),
            detected_type: Some(format!("{:?}", analysis.file_type)),
            extension_mismatch: mismatch,
            size_mismatch: analysis.actual_size != declared_size,
            error: None,
        });
    }

    summary.n_errors = entries.iter().filter(|e| e.error.is_some()).count();
    summary.total_decompressed_bytes = total_decompressed;
    Ok(ApkScan { entries, summary })
}

fn update_summary(
    s: &mut Summary,
    name: &str,
    a: &Analysis,
    mismatch: Option<bool>,
    declared_size: u64,
) {
    s.analyzed_entries += 1;
    if a.actual_size != declared_size {
        s.n_size_mismatch += 1;
    }
    if mismatch == Some(true) {
        s.n_extension_mismatches += 1;
    }

    let e = a.entropy.unwrap_or(0.0);
    if name.ends_with(".dex") {
        s.n_dex += 1;
        s.max_entropy_dex = s.max_entropy_dex.max(e);
    } else if name.starts_with("lib/") && name.ends_with(".so") {
        s.n_native_libs += 1;
        s.max_entropy_native = s.max_entropy_native.max(e);
    } else if name.starts_with("assets/") || name.starts_with("res/raw/") {
        s.max_entropy_assets = s.max_entropy_assets.max(e);
        let known_compressed_media =
            matches!(a.file_type, FileType::Png | FileType::Jpeg | FileType::Gif);
        if e > HIGH_ENTROPY && !known_compressed_media {
            s.n_high_entropy_assets += 1;
        }
        match a.file_type {
            FileType::Dex | FileType::Elf => s.hidden_dex_or_elf_in_assets += 1,
            FileType::Zip => s.embedded_archives_in_assets += 1,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, data) in files {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn scan(files: &[(&str, &[u8])]) -> ApkScan {
        scan_reader(Cursor::new(build_zip(files))).unwrap()
    }

    fn pseudo_random(n: usize) -> Vec<u8> {
        let mut x = 0x1234_5678u32;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 8) as u8
            })
            .collect()
    }

    #[test]
    fn hidden_dex_in_png_is_flagged() {
        let r = scan(&[("assets/logo.png", b"dex\n035\0rest of file")]);
        assert_eq!(r.entries[0].detected_type.as_deref(), Some("Dex"));
        assert_eq!(r.entries[0].extension_mismatch, Some(true));
        assert_eq!(r.summary.hidden_dex_or_elf_in_assets, 1);
        assert_eq!(r.summary.n_extension_mismatches, 1);
    }

    #[test]
    fn empty_entry_has_no_entropy() {
        let r = scan(&[("assets/empty.bin", b"")]);
        assert_eq!(r.entries[0].entropy, None);
        assert_eq!(r.entries[0].actual_size, Some(0));
    }

    #[test]
    fn entropy_low_for_constant_high_for_random() {
        let rnd = pseudo_random(64 * 1024);
        let r = scan(&[("a.bin", &[0u8; 4096]), ("assets/b.bin", &rnd)]);
        assert_eq!(r.entries[0].entropy, Some(0.0));
        assert!(r.entries[1].entropy.unwrap() > 7.9);
        assert_eq!(r.summary.n_high_entropy_assets, 1);
    }

    #[test]
    fn known_vector_sha256() {
        let r = scan(&[("a.txt", b"abc")]);
        assert_eq!(
            r.entries[0].sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn duplicate_names_show_up_as_hidden_entries() {
        let mut z = build_zip(&[
            ("classes.dexA", b"dex\n035\0a"),
            ("classes.dexB", b"dex\n035\0b"),
        ]);
        let (from, to) = (b"classes.dexB", b"classes.dexA");
        let mut i = 0;
        while i + from.len() <= z.len() {
            if &z[i..i + from.len()] == from {
                z[i..i + from.len()].copy_from_slice(to);
                i += from.len();
            } else {
                i += 1;
            }
        }
        let r = scan_reader(Cursor::new(z)).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.summary.n_hidden_entries, 1);
    }

    #[test]
    fn category_summaries() {
        let r = scan(&[
            ("classes.dex", b"dex\n035\0xxxx"),
            ("lib/arm64-v8a/libfoo.so", b"\x7fELFxxxx"),
            ("assets/payload.dat", b"\x7fELFhidden"),
        ]);
        assert_eq!(r.summary.n_dex, 1);
        assert_eq!(r.summary.n_native_libs, 1);
        assert_eq!(r.summary.hidden_dex_or_elf_in_assets, 1);
        assert_eq!(r.summary.analyzed_entries, 3);
    }

    #[test]
    fn analyze_entry_stops_at_limit() {
        let data = vec![1u8; 1000];
        let res = analyze_entry(&mut &data[..], 999);
        assert!(matches!(
            res,
            Err(AnalyzeError::TooLarge { consumed: 1000 })
        ));
        let ok = analyze_entry(&mut &data[..], 1000).ok().unwrap();
        assert_eq!(ok.actual_size, 1000);
    }

    #[test]
    fn garbage_and_truncated_input_do_not_panic() {
        assert!(scan_reader(Cursor::new(b"not a zip at all".to_vec())).is_err());
        let z = build_zip(&[("a.bin", &[7u8; 5000])]);
        for cut in [0, 10, z.len() / 2, z.len() - 1] {
            let _ = scan_reader(Cursor::new(z[..cut].to_vec()));
        }
    }

    #[test]
    fn eocd_signature_inside_comment_is_ignored() {
        let mut zip = build_zip(&[("hello.txt", b"hello")]);

        let mut fake_eocd = [
            0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        fake_eocd[20..22].copy_from_slice(&1u16.to_le_bytes());
        let comment_len = fake_eocd.len() as u16;

        let eocd_pos = zip
            .windows(4)
            .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
            .unwrap();

        zip[eocd_pos + 20..eocd_pos + 22].copy_from_slice(&comment_len.to_le_bytes());
        zip.extend_from_slice(&fake_eocd);

        let mut cursor = Cursor::new(zip);

        let declared = declared_entry_count(&mut cursor).unwrap();

        assert_eq!(declared, Some(ZipMetadata::Standard(1)));
    }

    #[test]
    fn eocd_with_invalid_central_directory_is_ignored() {
        let mut zip = build_zip(&[("hello.txt", b"hello")]);

        let fake_eocd = [
            0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let comment_len = fake_eocd.len() as u16;

        let eocd_pos = zip
            .windows(4)
            .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
            .unwrap();
        zip[eocd_pos + 20..eocd_pos + 22].copy_from_slice(&comment_len.to_le_bytes());

        zip.extend_from_slice(&fake_eocd);

        let mut cursor = Cursor::new(zip);

        let declared = declared_entry_count(&mut cursor).unwrap();

        assert_eq!(declared, Some(ZipMetadata::Standard(1)));
    }
}
