
#![no_main]

use libfuzzer_sys::fuzz_target;
use rust_engine::apk::{
    scan_reader_with_limits,
    MAX_ENTRIES,
    MAX_ENTRY_SIZE,
    MAX_TOTAL_UNCOMPRESSED,
};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let cursor = Cursor::new(data);

    let _ = scan_reader_with_limits(
        cursor,
        MAX_ENTRIES,
        MAX_ENTRY_SIZE,
        MAX_TOTAL_UNCOMPRESSED,
    );
});
