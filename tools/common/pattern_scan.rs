//! Bounded scanning shared by the file and process-memory frontends.
use patternscan::scan;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

const CHUNK: u64 = 1_048_576;

pub fn ranges(start: u64, end: u64, parallel: u64) -> io::Result<Vec<(u64, u64)>> {
    if !(1..=64).contains(&parallel) || end < start {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid scan range or parallel degree",
        ));
    }
    let len = end - start;
    if len == 0 {
        return Ok(Vec::new());
    }
    let step = len / parallel + u64::from(len % parallel != 0);
    let mut result = Vec::new();
    let mut pos = start;
    while pos < end {
        let next = pos + step.min(end - pos);
        result.push((pos, next));
        pos = next;
    }
    Ok(result)
}

pub fn scan_range<R: Read + Seek, F: FnMut(u64, &[u8])>(
    reader: &mut R,
    start: u64,
    end: u64,
    limit: u64,
    pattern: &str,
    preview: usize,
    mut found: F,
) -> io::Result<()> {
    let pattern_len = pattern.split_whitespace().count();
    let invalid = |error: String| io::Error::new(io::ErrorKind::InvalidInput, error);
    if pattern_len == 0 || pattern_len > 65536 || preview > 65536 || start > end || end > limit {
        return Err(invalid("invalid pattern, preview or scan bounds".into()));
    }
    // Validate syntax even when the input is empty.
    scan(Cursor::new(&[]), pattern).map_err(|e| invalid(e.to_string()))?;
    let overlap = pattern_len.saturating_sub(1).max(preview.saturating_sub(1)) as u64;
    let mut position = start;
    while position < end {
        let owned = CHUNK.min(end - position);
        let length = (owned + overlap).min(limit - position) as usize;
        let mut buffer = vec![0; length];
        reader.seek(SeekFrom::Start(position))?;
        // Never scan zero padding or bytes beyond the selected file/mapping.
        reader.read_exact(&mut buffer)?;
        let matches = scan(Cursor::new(&buffer), pattern).map_err(|e| invalid(e.to_string()))?;
        for offset in matches {
            if (offset as u64) < owned {
                let stop = (offset + preview).min(buffer.len());
                found(position + offset as u64, &buffer[offset..stop]);
            }
        }
        position += owned;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn offsets(data: &[u8], pattern: &str, parallel: u64) -> Vec<u64> {
        let mut found = Vec::new();
        for (a, b) in ranges(0, data.len() as u64, parallel).unwrap() {
            scan_range(
                &mut Cursor::new(data),
                a,
                b,
                data.len() as u64,
                pattern,
                65536,
                |offset, preview| {
                    assert!(!preview.is_empty());
                    found.push(offset);
                },
            )
            .unwrap();
        }
        found
    }
    #[test]
    fn tiny_files_and_eof_have_no_padding_or_duplicate_hits() {
        assert_eq!(offsets(b"ABC", "41 42 43", 64), vec![0]);
        assert_eq!(offsets(b"ABC", "43", 4), vec![2]);
        assert!(offsets(b"ABC", "00", 4).is_empty());
        assert!(offsets(b"", "41", 4).is_empty());
    }
    #[test]
    fn patterns_cross_internal_and_worker_boundaries_once() {
        let mut bytes = vec![0x7f; CHUNK as usize * 2 + 20];
        let worker = (bytes.len() as u64 / 2 + 1) as usize;
        for start in [CHUNK as usize - 2, worker - 2, bytes.len() - 4] {
            bytes[start..start + 4].copy_from_slice(b"ABCD");
        }
        let expected = vec![CHUNK - 2, worker as u64 - 2, bytes.len() as u64 - 4];
        assert_eq!(offsets(&bytes, "41 42 43 44", 1), expected);
        assert_eq!(offsets(&bytes, "41 42 43 44", 2), expected);
    }
    #[test]
    fn short_read_is_an_error_and_preview_is_bounded() {
        let mut previews = Vec::new();
        scan_range(&mut Cursor::new(b"AB"), 0, 2, 2, "42", 256, |_, p| {
            previews.push(p.to_vec())
        })
        .unwrap();
        assert_eq!(previews, vec![b"B".to_vec()]);
        assert!(scan_range(&mut Cursor::new(b"AB"), 0, 4, 4, "42", 256, |_, _| {}).is_err());
        assert!(ranges(0, 2, 0).is_err());
        assert!(scan_range(&mut Cursor::new(b""), 0, 0, 0, "invalid", 8, |_, _| {}).is_err());
    }
}
