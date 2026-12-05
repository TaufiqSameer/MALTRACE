use serde::Serialize;
use std::{error::Error, fs::File, path::Path};

use zip::ZipArchive;

const MAX_ENTRIES: usize = 5_000;

#[derive(Debug, Serialize)]
pub struct EntryInfo {
    pub name: String,
    pub compressed_size: u64,
    pub size: u64,
}

pub fn list_entries(apk_path: &Path) -> Result<Vec<EntryInfo>, Box<dyn Error>> {
    let file = File::open(apk_path)?;
    let mut archive = ZipArchive::new(file)?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("APK contains too many entries: {}", archive.len()).into());
    }

    let mut entries = Vec::with_capacity(archive.len());

    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;

        entries.push(EntryInfo {
            name: entry.name().to_owned(),
            compressed_size: entry.compressed_size(),
            size: entry.size(),
        });
    }

    Ok(entries)
}
