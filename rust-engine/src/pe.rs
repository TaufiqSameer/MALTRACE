use goblin::pe::PE;
use std::{fs, path::Path};

#[derive(Debug)]
pub struct PEInfo {
    pub machine: u16,
    pub architecture: String,
    pub number_of_sections: u16,
    pub timestamp: u32,
    pub entry_point: usize,
    pub image_base: u64,
    pub is_64: bool,
    pub sections: Vec<SectionInfo>,
}

#[derive(Debug)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

pub fn inspect_pe(file_path: &Path) -> Result<PEInfo, String> {
    let data = fs::read(file_path).map_err(|e| format!("Failed to read file: {}", e))?;
    let pe = PE::parse(&data).map_err(|e| format!("Invalid PE file: {}", e))?;
    let machine = pe.header.coff_header.machine;
    let architecture = match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xAA64 => "ARM64",
        _ => "Unknown",
    };
    let sections: Vec<SectionInfo> = pe
        .sections
        .iter()
        .map(|section| SectionInfo {
            name: section.name().unwrap_or("UNKNOWN").to_string(),
            virtual_size: section.virtual_size,
            virtual_address: section.virtual_address,
            raw_size: section.size_of_raw_data,
            raw_offset: section.pointer_to_raw_data,
            characteristics: section.characteristics,
        })
        .collect();
    let info = PEInfo {
        machine,
        architecture: architecture.to_string(),
        number_of_sections: pe.header.coff_header.number_of_sections,
        timestamp: pe.header.coff_header.time_date_stamp,
        entry_point: pe.entry as usize,
        image_base: pe.image_base,
        is_64: pe.is_64,
        sections,
    };
    Ok(info)
}
