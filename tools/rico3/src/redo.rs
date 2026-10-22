//! Read-only Oracle little-endian redo framing, adapted from Charon's native reader.
//! Physical headers are removed before decoding aligned change-vector fields.
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub fn u16le(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
pub fn u32le(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rba {
    pub sequence: u32,
    pub block: u32,
    pub offset: u16,
}
#[derive(Debug)]
pub struct Change<'a> {
    pub major: u8,
    pub minor: u8,
    pub object: u32,
    pub container: u32,
    pub scn: u64,
    pub elements: Vec<&'a [u8]>,
}
#[derive(Debug, Default, Serialize)]
pub struct ScanStats {
    pub file: String,
    pub bytes: u64,
    pub block_size: usize,
    pub database_id: u32,
    pub sequence: u32,
    pub records: usize,
    pub parsed_records: usize,
    pub checksum_blocks: usize,
    pub issues: Vec<String>,
}
impl ScanStats {
    fn issue(&mut self, s: String) {
        if self.issues.len() < 100 {
            self.issues.push(s);
        }
    }
}

/// Only accept a directory when its complete vector sequence reaches the record end.
pub fn changes(raw: &[u8]) -> Option<Vec<Change<'_>>> {
    for start in (24..=raw.len().min(512)).step_by(4) {
        let mut pos = start;
        let mut out = Vec::new();
        while pos + 36 <= raw.len() {
            let h = &raw[pos..];
            if h[0] == 0 || h[0] > 35 || h[1] > 128 {
                break;
            }
            let dir = u16le(h, 32) as usize;
            if dir < 2 || dir % 2 != 0 || dir > 2050 || 32 + dir > h.len() {
                break;
            }
            let mut end = align4(32 + dir);
            let mut fields = Vec::new();
            let mut valid = true;
            for i in 0..dir / 2 - 1 {
                let n = u16le(h, 34 + i * 2) as usize;
                if end + n > h.len() {
                    valid = false;
                    break;
                }
                fields.push(&h[end..end + n]);
                end = align4(end + n);
            }
            if !valid || end > h.len() {
                break;
            }
            out.push(Change {
                major: h[0],
                minor: h[1],
                object: ((u16le(h, 6) as u32) << 16) | u16le(h, 22) as u32,
                container: u32le(h, 24),
                scn: scn(&h[12..20]),
                elements: fields,
            });
            pos += end;
        }
        if pos == raw.len() && !out.is_empty() {
            return Some(out);
        }
    }
    None
}

// Oracle 48-bit SCN and 19c extended 64-bit representation (0x8000 marker).
fn scn(b: &[u8]) -> u64 {
    let lo = u32le(b, 0) as u64;
    let hi = u16le(b, 4);
    if hi & 0x8000 != 0 {
        lo | ((u16le(b, 6) as u64) << 32) | (((hi & 0x7fff) as u64) << 48)
    } else {
        lo | ((hi as u64) << 32)
    }
}
fn valid_checksum(block: &[u8]) -> bool {
    block.chunks_exact(2).fold(0u16, |acc, b| acc ^ u16le(b, 0)) == 0
}
fn read_at(f: &mut File, pos: u64, n: usize) -> io::Result<Vec<u8>> {
    let mut b = vec![0; n];
    f.seek(SeekFrom::Start(pos))?;
    f.read_exact(&mut b)?;
    Ok(b)
}
fn logical(
    f: &mut File,
    bs: usize,
    mut block: u32,
    mut offset: usize,
    n: usize,
    seq: u32,
) -> io::Result<(Vec<u8>, u32, usize)> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let take = (bs - offset).min(n - out.len());
        out.extend(read_at(f, block as u64 * bs as u64 + offset as u64, take)?);
        offset += take;
        if out.len() == n {
            break;
        }
        block += 1;
        offset = 16;
        let h = read_at(f, block as u64 * bs as u64, bs)?;
        if !valid_checksum(&h) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "continuation block checksum mismatch",
            ));
        }
        if h[0] != 1 || h[1] != 0x22 || u32le(&h, 4) != block || u32le(&h, 8) != seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing/stale continuation block",
            ));
        }
    }
    Ok((out, block, offset))
}
pub fn scan(
    path: &Path,
    mut accept: impl FnMut(&Rba, u16, &[Change<'_>]) -> Result<(), String>,
) -> Result<ScanStats, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = f.metadata().map_err(|e| e.to_string())?.len();
    let mut bs = 0;
    for size in [512, 1024, 4096] {
        if bytes < (size * 3) as u64 {
            continue;
        }
        let a = read_at(&mut f, size as u64, 16).map_err(|e| e.to_string())?;
        let b = read_at(&mut f, (size * 2) as u64, 16).map_err(|e| e.to_string())?;
        if a[..2] == [1, 0x22] && b[..2] == [1, 0x22] {
            bs = size;
            break;
        }
    }
    if bs == 0 {
        return Err(format!(
            "{}: unsupported/corrupt redo (requires little-endian 19c blocks)",
            path.display()
        ));
    }
    let header = read_at(&mut f, 0, bs * 2).map_err(|e| e.to_string())?;
    if u32le(&header, 28) != 0x7a7b7c7d
        || !valid_checksum(&header[..bs])
        || !valid_checksum(&header[bs..])
    {
        return Err("unsupported byte order or file-header checksum mismatch".into());
    }
    let mut stats = ScanStats {
        file: path.display().to_string(),
        bytes,
        block_size: bs,
        database_id: u32le(&header, bs + 24),
        sequence: u32le(&header, bs + 8),
        ..Default::default()
    };
    if bytes % bs as u64 != 0 {
        stats.issue("partial physical block at EOF".into());
    }
    let mut block = 2u32;
    while (block as u64 + 1) * bs as u64 <= bytes {
        let h = read_at(&mut f, block as u64 * bs as u64, bs).map_err(|e| e.to_string())?;
        if h.iter().all(|&x| x == 0) {
            block += 1;
            continue;
        }
        if !valid_checksum(&h) {
            stats.issue(format!("block {block}: checksum mismatch"));
            block += 1;
            continue;
        }
        stats.checksum_blocks += 1;
        if h[..2] != [1, 0x22] || u32le(&h, 4) != block || u32le(&h, 8) != stats.sequence {
            stats.issue(format!("block {block}: invalid physical header"));
            block += 1;
            continue;
        }
        let seq = u32le(&h, 8);
        let mut offset = (u16le(&h, 12) & 0x7fff) as usize;
        if offset == 0 {
            block += 1;
            continue;
        }
        if offset < 16 || offset >= bs {
            stats.issue(format!(
                "block {block}: invalid first-record offset {offset}"
            ));
            block += 1;
            continue;
        }
        while offset + 4 <= bs {
            let lenbytes = read_at(&mut f, block as u64 * bs as u64 + offset as u64, 4)
                .map_err(|e| e.to_string())?;
            let len = u32le(&lenbytes, 0) as usize;
            if len == 0 {
                break;
            }
            if len < 24 || len % 4 != 0 || len > 16 * 1024 * 1024 {
                stats.issue(format!(
                    "block {block}:{offset}: invalid record length {len}"
                ));
                break;
            }
            let rba = Rba {
                sequence: seq,
                block,
                offset: offset as u16,
            };
            let (raw, endblock, endoffset) = match logical(&mut f, bs, block, offset, len, seq) {
                Ok(v) => v,
                Err(e) => {
                    stats.issue(format!("{rba:?}: {e}"));
                    break;
                }
            };
            if raw[4] == 0 || raw[4] & !7 != 0 {
                stats.issue(format!("{rba:?}: unsupported record flags"));
                break;
            }
            stats.records += 1;
            if let Some(cv) = changes(&raw) {
                stats.parsed_records += 1;
                accept(&rba, u16le(&raw, 12), &cv)?;
            }
            // VLD=4 is a structural/checkpoint record without change vectors.
            else if raw[4] & 1 != 0 {
                stats.issue(format!("{rba:?}: unparsed change-vector record"));
            }
            block = endblock;
            offset = endoffset;
        }
        block += 1;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    fn put16(b: &mut [u8], p: usize, v: u16) {
        b[p..p + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], p: usize, v: u32) {
        b[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn checksum(b: &mut [u8], p: usize) {
        put16(b, p, 0);
        let c = b.chunks_exact(2).fold(0, |a, b| a ^ u16le(b, 0));
        put16(b, p, c);
    }
    fn archive(bs: usize) -> (Vec<u8>, Vec<u8>) {
        let payload: Vec<u8> = (0..12000).map(|n| (n % 251) as u8).collect();
        let mut raw = vec![0; 60 + payload.len()];
        let len = raw.len();
        put32(&mut raw, 0, len as u32);
        raw[4] = 1;
        raw[24] = 5;
        raw[25] = 1;
        put16(&mut raw, 56, 4);
        put16(&mut raw, 58, payload.len() as u16);
        raw[60..].copy_from_slice(&payload);
        let blocks = (len + bs - 17) / (bs - 16);
        let mut data = vec![0; (blocks + 2) * bs];
        data[1] = 0x22;
        put32(&mut data, 28, 0x7a7b7c7d);
        checksum(&mut data[..bs], 16);
        data[bs] = 1;
        data[bs + 1] = 0x22;
        put32(&mut data, bs + 8, 7);
        checksum(&mut data[bs..2 * bs], 14);
        for (i, chunk) in raw.chunks(bs - 16).enumerate() {
            let b = &mut data[(i + 2) * bs..(i + 3) * bs];
            b[0] = 1;
            b[1] = 0x22;
            put32(b, 4, (i + 2) as u32);
            put32(b, 8, 7);
            if i == 0 {
                put16(b, 12, 16);
            }
            b[16..16 + chunk.len()].copy_from_slice(chunk);
            checksum(b, 14);
        }
        (data, payload)
    }
    fn path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "rico3-framing-{}-{}.arc",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    #[test]
    fn continuation_across_many_blocks_all_sizes() {
        for bs in [512, 1024, 4096] {
            let (bytes, payload) = archive(bs);
            let path = path();
            std::fs::write(&path, bytes).unwrap();
            let mut seen = 0;
            let s = scan(&path, |_, _, c| {
                seen += 1;
                assert_eq!(c[0].elements[0], payload);
                Ok(())
            })
            .unwrap();
            std::fs::remove_file(path).unwrap();
            assert_eq!(seen, 1);
            assert!(s.issues.is_empty(), "{:?}", s.issues);
        }
    }
    #[test]
    fn stale_continuation_is_rejected() {
        let (mut bytes, _) = archive(512);
        put32(&mut bytes, 3 * 512 + 8, 6);
        checksum(&mut bytes[3 * 512..4 * 512], 14);
        let path = path();
        std::fs::write(&path, bytes).unwrap();
        let mut seen = 0;
        let s = scan(&path, |_, _, _| {
            seen += 1;
            Ok(())
        })
        .unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(seen, 0);
        assert!(s.issues.iter().any(|x| x.contains("stale continuation")));
    }
    #[test]
    fn malformed_directories_do_not_panic() {
        let mut state = 1u32;
        for size in 0..2048 {
            let raw: Vec<_> = (0..size)
                .map(|_| {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    (state >> 24) as u8
                })
                .collect();
            let _ = changes(&raw);
        }
        for size in [0, 1, 2, 3, 2052, 65534, 65535] {
            let mut raw = vec![0; 64];
            raw[24] = 5;
            raw[25] = 1;
            put16(&mut raw, 56, size);
            let _ = changes(&raw);
        }
    }
    #[test]
    fn extended_scn_preserves_high_bits() {
        assert_eq!(scn(&[1, 0, 0, 0, 2, 0, 0, 0]), (2u64 << 32) | 1);
        assert_eq!(
            scn(&[1, 0, 0, 0, 2, 0x80, 3, 0]),
            (2u64 << 48) | (3u64 << 32) | 1
        );
    }
}
