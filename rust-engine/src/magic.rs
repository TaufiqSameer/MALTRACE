#[derive(Debug, PartialEq, Eq)]
pub enum FileType {
    Dex,
    Elf,
    Zip,
    Png,
    Jpeg,
    Gif,
    Pdf,
    Xml,
    AndroidXml,
    Unknown,
}

pub fn detect_magic(data: &[u8]) -> FileType {
    if data.len() >= 8 && data[0..2] == [0x03, 0x00] && data[2..4] == [0x08, 0x00] {
        return FileType::AndroidXml;
    } else if data.starts_with(b"dex\n") {
        FileType::Dex
    } else if data.starts_with(b"\x7FELF") {
        FileType::Elf
    } else if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
    {
        FileType::Zip
    } else if data.starts_with(b"\x89PNG\r\n\x1A\n") {
        FileType::Png
    } else if data.starts_with(b"\xFF\xD8\xFF") {
        FileType::Jpeg
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        FileType::Gif
    } else if data.starts_with(b"%PDF-") {
        FileType::Pdf
    } else if detect_xml(data) {
        FileType::Xml
    } else {
        FileType::Unknown
    }
}

fn detect_xml(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let trimmed = text.trim_start_matches('\u{FEFF}').trim_start();

    trimmed.starts_with("<?xml") || trimmed.starts_with("<manifest")
}

pub fn extension_mismatch(extension: &str, file_type: &FileType) -> Option<bool> {
    let expected = match extension.to_ascii_lowercase().as_str() {
        "dex" => FileType::Dex,
        "so" => FileType::Elf,
        "png" => FileType::Png,
        "jpg" | "jpeg" => FileType::Jpeg,
        "gif" => FileType::Gif,
        "pdf" => FileType::Pdf,
        "zip" | "apk" => FileType::Zip,
        "xml" =>{
            return Some(!matches!(file_type, FileType::Xml | FileType::AndroidXml))
        },
        _ => return None,
    };

    if *file_type == FileType::Unknown {
        return None;
    }

    Some(*file_type != expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dex() {
        assert_eq!(detect_magic(b"dex\n035\0"), FileType::Dex);
    }

    #[test]
    fn detects_elf() {
        assert_eq!(detect_magic(b"\x7FELF"), FileType::Elf);
    }

    #[test]
    fn detects_zip() {
        assert_eq!(detect_magic(b"PK\x03\x04"), FileType::Zip);
    }

    #[test]
    fn detects_png() {
        assert_eq!(detect_magic(b"\x89PNG\r\n\x1A\n"), FileType::Png);
    }

    #[test]
    fn detects_jpeg() {
        assert_eq!(detect_magic(b"\xFF\xD8\xFF"), FileType::Jpeg);
    }

    #[test]
    fn detects_gif() {
        assert_eq!(detect_magic(b"GIF89a"), FileType::Gif);
    }

    #[test]
    fn detects_pdf() {
        assert_eq!(detect_magic(b"%PDF-1.7"), FileType::Pdf);
    }

    #[test]
    fn detects_unknown() {
        assert_eq!(detect_magic(b"random content"), FileType::Unknown);
    }

    #[test]
    fn detects_extension_mismatch() {
        assert_eq!(extension_mismatch("png", &FileType::Elf), Some(true));
    }

    #[test]
    fn detects_matching_extension() {
        assert_eq!(extension_mismatch("png", &FileType::Png), Some(false));
    }

    #[test]
    fn unknown_extension_is_not_a_mismatch() {
        assert_eq!(extension_mismatch("dat", &FileType::Unknown), None);
    }
    
    #[test]
    fn detects_android_binary_xml() {
        let data = [
            0x03, 0x00, 
            0x08, 0x00,
            0x20, 0x00, 0x00, 0x00,
        ];
    
        assert_eq!(detect_magic(&data), FileType::AndroidXml);
    }
    
    #[test]
    fn android_binary_xml_matches_xml_extension() {
        assert_eq!(
            extension_mismatch("xml", &FileType::AndroidXml),
            Some(false)
        );
    }
    
    #[test]
    fn android_binary_xml_does_not_match_dex_extension() {
        assert_eq!(
            extension_mismatch("dex", &FileType::AndroidXml),
            Some(true)
        );
    }
    
}
