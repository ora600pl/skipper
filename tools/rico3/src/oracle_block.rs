const BLOCK_SIZE: usize = 8192;
const BLOCK_TAIL_SIZE: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordKind {
    Table,
    ClusterMember {
        table_number: u8,
    },
    ClusterKey {
        first_slot: u16,
        last_slot: u16,
    },
    IndexLeaf {
        source: IndexEntrySource,
        rowid: Option<[u8; 6]>,
    },
    IotRow {
        source: IndexEntrySource,
    },
    IndexBranch {
        child_dba: u32,
    },
    RawIndexLeaf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexEntrySource {
    KdOff,
    FeoGap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredRecord {
    pub kind: RecordKind,
    pub columns: Vec<Option<Vec<u8>>>,
}

impl RecoveredRecord {
    pub fn is_user_data(&self) -> bool {
        !matches!(self.kind, RecordKind::IndexBranch { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    TableOrCluster,
    IndexLeaf,
    IndexBranch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBlock {
    pub object_id: u32,
    pub kind: BlockKind,
    pub records: Vec<RecoveredRecord>,
}

#[derive(Debug, Clone)]
struct IndexHeader {
    base: usize,
    kind: BlockKind,
    ncols: usize,
    nrows: usize,
    feo: i16,
    dsz: usize,
    flags: u8,
    size: usize,
}

#[derive(Debug, Clone)]
struct IndexEntry {
    offset: usize,
    source: IndexEntrySource,
    flag: u8,
    lock: u8,
    columns: Vec<Option<Vec<u8>>>,
    rowid: Option<[u8; 6]>,
    iot_columns: Option<Vec<Option<Vec<u8>>>>,
    data_end: usize,
    raw: bool,
}

fn checked_end(block: &[u8]) -> Result<usize, String> {
    if block.len() < BLOCK_SIZE {
        return Err(format!(
            "truncated Oracle block: {} of {} bytes",
            block.len(),
            BLOCK_SIZE
        ));
    }
    Ok(BLOCK_SIZE - BLOCK_TAIL_SIZE)
}

fn u16_le(block: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = block
        .get(offset..offset + 2)
        .ok_or_else(|| format!("u16 at offset {} exceeds the block", offset))?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn i16_le(block: &[u8], offset: usize) -> Result<i16, String> {
    Ok(u16_le(block, offset)? as i16)
}

fn u32_le(block: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = block
        .get(offset..offset + 4)
        .ok_or_else(|| format!("u32 at offset {} exceeds the block", offset))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

pub fn is_supported_data_block(block: &[u8]) -> bool {
    block.len() >= 28 && block[0] == 6 && matches!(block[20], 1 | 2)
}

fn ktb_payload_offset(block: &[u8]) -> Result<usize, String> {
    checked_end(block)?;
    let itls = block[36] as usize;
    let end_of_ktbbh = 20usize
        .checked_add(24)
        .and_then(|value| value.checked_add(itls.checked_mul(24)?))
        .ok_or_else(|| "KTB header size overflow".to_string())?;
    if end_of_ktbbh > BLOCK_SIZE - BLOCK_TAIL_SIZE {
        return Err("KTB header exceeds the block".to_string());
    }

    let flags = block[38];
    let mut extension_size = 0usize;
    if flags & 0x30 != 0 {
        extension_size = 8;
        if flags & 0x20 != 0 {
            extension_size = extension_size
                .checked_add(u16_le(block, end_of_ktbbh + 4)? as usize)
                .ok_or_else(|| "KTB extension size overflow".to_string())?;
        }
    }
    let payload = end_of_ktbbh
        .checked_add(extension_size)
        .ok_or_else(|| "KTB payload offset overflow".to_string())?;
    if payload > BLOCK_SIZE - BLOCK_TAIL_SIZE {
        return Err("KTB header extension exceeds the block".to_string());
    }
    Ok(payload)
}

fn parse_column_count(block: &[u8], pos: &mut usize, end: usize) -> Result<usize, String> {
    let count = *block
        .get(*pos)
        .ok_or_else(|| format!("column count at offset {} exceeds the block", *pos))?;
    *pos += 1;
    if count == 254 {
        if *pos + 2 > end {
            return Err("truncated extended column count".to_string());
        }
        let count = u16_le(block, *pos)? as usize;
        *pos += 2;
        Ok(count)
    } else {
        Ok(count as usize)
    }
}

fn parse_columns(
    block: &[u8],
    mut pos: usize,
    count: usize,
    end: usize,
    allow_trailing_marker: bool,
    stop_at_index_marker: bool,
) -> Result<(Vec<Option<Vec<u8>>>, usize), String> {
    let end = end.min(BLOCK_SIZE - BLOCK_TAIL_SIZE);
    let mut columns = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= end {
            return Err(format!("column data ends early at offset {}", pos));
        }
        let col_offset = pos;
        let marker = block[pos];
        pos += 1;
        if marker == 254 && stop_at_index_marker {
            break;
        }
        if marker == 255 {
            columns.push(None);
            continue;
        }

        let length = if marker == 254 {
            if allow_trailing_marker && pos == end {
                break;
            }
            if pos + 2 > end {
                return Err(format!(
                    "truncated extended column length at offset {}",
                    col_offset
                ));
            }
            let length = u16_le(block, pos)? as usize;
            pos += 2;
            length
        } else {
            marker as usize
        };
        if pos + length > end {
            return Err(format!(
                "column at offset {} exceeds its row boundary",
                col_offset
            ));
        }
        columns.push(Some(block[pos..pos + length].to_vec()));
        pos += length;
    }
    Ok((columns, pos))
}

fn parse_table_or_cluster(block: &[u8], base: usize) -> Result<Vec<RecoveredRecord>, String> {
    let end = checked_end(block)?;
    if base + 14 > end {
        return Err("kdbh exceeds the block".to_string());
    }
    let ntab = block[base + 1] as usize;
    let nrows_signed = i16_le(block, base + 2)?;
    if nrows_signed < 0 {
        return Err(format!("negative kdbhnrow value {}", nrows_signed));
    }
    let nrows = nrows_signed as usize;
    let directory_start = base
        .checked_add(14)
        .and_then(|value| value.checked_add(ntab.checked_mul(4)?))
        .ok_or_else(|| "kdbr directory offset overflow".to_string())?;
    if directory_start + nrows.saturating_mul(2) > end {
        return Err("kdbr directory exceeds the block".to_string());
    }

    let mut records = Vec::new();
    for slot in 0..nrows {
        let stored = u16_le(block, directory_start + slot * 2)?;
        if stored == 0xffff {
            continue;
        }
        let row = base
            .checked_add(stored as usize)
            .ok_or_else(|| "row pointer overflow".to_string())?;
        if row + 2 > end {
            continue;
        }
        let flag = block[row];
        let mut pos = row + 2;
        match flag {
            // Ordinary complete row pieces. Deleted rows (0x3c) are ignored.
            0x2c => {
                let ncols = parse_column_count(block, &mut pos, end)?;
                let (columns, _) = parse_columns(block, pos, ncols, end, false, false)?;
                records.push(RecoveredRecord {
                    kind: RecordKind::Table,
                    columns,
                });
            }
            // Cluster member: ncols, table number, then ordinary columns.
            0x6c => {
                let ncols = parse_column_count(block, &mut pos, end)?;
                let table_number = *block
                    .get(pos)
                    .ok_or_else(|| "truncated cluster table number".to_string())?;
                pos += 1;
                let (columns, _) = parse_columns(block, pos, ncols, end, false, false)?;
                records.push(RecoveredRecord {
                    kind: RecordKind::ClusterMember { table_number },
                    columns,
                });
            }
            // Cluster key: ncols, slot range, two physical ROWIDs, then columns.
            0xac => {
                let ncols = parse_column_count(block, &mut pos, end)?;
                if pos + 16 > end {
                    return Err("truncated cluster key metadata".to_string());
                }
                let first_slot = u16_le(block, pos)?;
                let last_slot = u16_le(block, pos + 2)?;
                pos += 16;
                let (columns, _) = parse_columns(block, pos, ncols, end, false, false)?;
                records.push(RecoveredRecord {
                    kind: RecordKind::ClusterKey {
                        first_slot,
                        last_slot,
                    },
                    columns,
                });
            }
            _ => {}
        }
    }
    Ok(records)
}

fn parse_index_header(block: &[u8], base: usize) -> Result<IndexHeader, String> {
    let end = checked_end(block)?;
    if base + 24 > end {
        return Err("index header exceeds the block".to_string());
    }
    let level = block[base];
    let kind = if level == 0 {
        BlockKind::IndexLeaf
    } else {
        BlockKind::IndexBranch
    };
    let size = if level == 0 { 32 } else { 24 };
    if base + size > end {
        return Err("index header exceeds the block".to_string());
    }
    let nrows_signed = i16_le(block, base + 8)?;
    if nrows_signed < 0 {
        return Err(format!("negative kdxconro value {}", nrows_signed));
    }
    Ok(IndexHeader {
        base,
        kind,
        ncols: block[base + 3] as usize,
        nrows: nrows_signed as usize,
        feo: i16_le(block, base + 12)?,
        dsz: if level == 0 {
            block[base + 28] as usize
        } else {
            0
        },
        flags: if level == 0 { block[base + 29] } else { 0 },
        size,
    })
}

fn decode_leaf_entry(
    block: &[u8],
    header: &IndexHeader,
    offset: usize,
    end: usize,
    source: IndexEntrySource,
) -> Result<IndexEntry, String> {
    if header.flags & 0x10 != 0 {
        if offset >= end {
            return Err("empty special index entry".to_string());
        }
        return Ok(IndexEntry {
            offset,
            source,
            flag: block[offset],
            lock: 0,
            columns: vec![Some(block[offset..end].to_vec())],
            rowid: None,
            iot_columns: None,
            data_end: end,
            raw: true,
        });
    }
    if offset + 2 + header.dsz > end {
        return Err("truncated leaf entry".to_string());
    }
    let flag = block[offset];
    let lock = block[offset + 1];
    let mut pos = offset + 2;
    let mut rowid = None;
    if header.dsz != 0 {
        if header.dsz >= 6 {
            rowid = Some(block[pos..pos + 6].try_into().unwrap());
        }
        pos += header.dsz;
    }
    let (mut columns, mut data_end) = parse_columns(block, pos, header.ncols, end, false, false)?;
    if header.dsz == 0 {
        if let Some(Some(last)) = columns.last() {
            if last.len() == 6 {
                rowid = Some(last.as_slice().try_into().unwrap());
                columns.pop();
            }
        }
    }

    let mut iot_columns = None;
    if header.dsz == 0 && flag & 0x04 != 0 && data_end + 3 <= end {
        let row_flag = block[data_end];
        if row_flag & 0x20 != 0 {
            let mut row_pos = data_end + 2;
            let ncols = parse_column_count(block, &mut row_pos, end)?;
            let (columns, new_end) = parse_columns(block, row_pos, ncols, end, false, false)?;
            iot_columns = Some(columns);
            data_end = new_end;
        }
    }

    Ok(IndexEntry {
        offset,
        source,
        flag,
        lock,
        columns,
        rowid,
        iot_columns,
        data_end,
        raw: false,
    })
}

fn packed_leaf_entries(
    block: &[u8],
    header: &IndexHeader,
    rowdata_start: usize,
    offsets: &[(usize, Option<usize>)],
) -> Option<Vec<IndexEntry>> {
    if header.flags & 0x10 != 0 {
        return None;
    }
    let packed_end = offsets.iter().filter_map(|(_, real)| *real).max()?;
    let mut pos = rowdata_start.checked_add(4)?;
    if pos >= packed_end || packed_end > BLOCK_SIZE - BLOCK_TAIL_SIZE {
        return None;
    }
    let mut entries = Vec::new();
    while pos < packed_end {
        let source = if offsets.iter().any(|(_, real)| *real == Some(pos)) {
            IndexEntrySource::KdOff
        } else {
            IndexEntrySource::FeoGap
        };
        let entry = decode_leaf_entry(block, header, pos, packed_end, source).ok()?;
        if entry.data_end <= pos || entry.data_end > packed_end {
            return None;
        }
        pos = entry.data_end;
        let nonlogical = entry.flag == 0xff || (entry.flag == 0x01 && entry.lock == 0);
        if !nonlogical {
            entries.push(entry);
        }
    }
    if pos != packed_end || entries.len() != header.nrows {
        return None;
    }
    Some(entries)
}

fn entry_to_record(entry: IndexEntry) -> RecoveredRecord {
    if entry.raw {
        return RecoveredRecord {
            kind: RecordKind::RawIndexLeaf,
            columns: entry.columns,
        };
    }
    if let Some(columns) = entry.iot_columns {
        return RecoveredRecord {
            kind: RecordKind::IotRow {
                source: entry.source,
            },
            columns,
        };
    }
    RecoveredRecord {
        kind: RecordKind::IndexLeaf {
            source: entry.source,
            rowid: entry.rowid,
        },
        columns: entry.columns,
    }
}

fn parse_index(block: &[u8], header: &IndexHeader) -> Result<Vec<RecoveredRecord>, String> {
    let block_end = checked_end(block)?;
    let offsets_start = header.base + header.size;
    if offsets_start + header.nrows.saturating_mul(2) > block_end {
        return Err("index offset table exceeds the block".to_string());
    }
    let mut offsets = Vec::with_capacity(header.nrows);
    for slot in 0..header.nrows {
        let pointer = i16_le(block, offsets_start + slot * 2)?;
        let real = if pointer >= 0 {
            header
                .base
                .checked_add(pointer as usize)
                .filter(|value| *value < block_end)
        } else {
            None
        };
        offsets.push((slot, real));
    }

    let rowdata_start_signed = header.base as i64 + header.feo as i64 - 4;
    if rowdata_start_signed < 0 || rowdata_start_signed as usize >= block_end {
        return Err("index rowdata start is outside the block".to_string());
    }
    let rowdata_start = rowdata_start_signed as usize;
    let real_offsets: Vec<usize> = offsets.iter().filter_map(|(_, real)| *real).collect();
    let mut rowdata_end = real_offsets
        .iter()
        .max()
        .copied()
        .and_then(|value| value.checked_sub(4))
        .unwrap_or(block_end);
    if rowdata_end < rowdata_start {
        rowdata_end = block_end;
    }
    let mut boundaries = real_offsets.clone();
    boundaries.push(block_end);
    boundaries.sort_unstable();
    boundaries.dedup();

    if header.kind == BlockKind::IndexBranch {
        let mut records = Vec::new();
        for (_, real) in offsets {
            let Some(real) = real else { continue };
            if real < rowdata_start || real >= rowdata_end {
                continue;
            }
            let end = boundaries
                .iter()
                .copied()
                .find(|value| *value > real)
                .unwrap_or(rowdata_end);
            if real + 4 > end {
                continue;
            }
            let child_dba = u32_le(block, real)?;
            let Ok((columns, _)) = parse_columns(block, real + 4, header.ncols, end, true, true)
            else {
                continue;
            };
            records.push(RecoveredRecord {
                kind: RecordKind::IndexBranch { child_dba },
                columns,
            });
        }
        return Ok(records);
    }

    if let Some(mut packed) = packed_leaf_entries(block, header, rowdata_start, &offsets) {
        packed.reverse();
        return Ok(packed.into_iter().map(entry_to_record).collect());
    }

    let mut explicit = Vec::new();
    for (slot, real) in &offsets {
        let Some(real) = *real else { continue };
        if real < rowdata_start || real >= rowdata_end {
            continue;
        }
        let end = boundaries
            .iter()
            .copied()
            .find(|value| *value > real)
            .unwrap_or(rowdata_end);
        if let Ok(entry) = decode_leaf_entry(block, header, real, end, IndexEntrySource::KdOff) {
            explicit.push((*slot, entry));
        }
    }
    explicit.sort_by_key(|(slot, _)| *slot);

    let first_explicit = explicit
        .iter()
        .map(|(_, entry)| entry.offset)
        .min()
        .unwrap_or(rowdata_end);
    let mut implicit = Vec::new();
    let mut pos = rowdata_start.saturating_add(4);
    while pos < first_explicit {
        let Ok(entry) =
            decode_leaf_entry(block, header, pos, first_explicit, IndexEntrySource::FeoGap)
        else {
            break;
        };
        if entry.data_end <= pos {
            break;
        }
        pos = entry.data_end;
        implicit.push(entry);
    }
    implicit.reverse();

    Ok(explicit
        .into_iter()
        .map(|(_, entry)| entry_to_record(entry))
        .chain(implicit.into_iter().map(entry_to_record))
        .collect())
}

pub fn decode_block(block: &[u8]) -> Result<DecodedBlock, String> {
    checked_end(block)?;
    if !is_supported_data_block(block) {
        return Err("unsupported Oracle block type or subtype".to_string());
    }
    let object_id = u32_le(block, 24)?;
    let base = ktb_payload_offset(block)?;
    if block[20] == 1 {
        Ok(DecodedBlock {
            object_id,
            kind: BlockKind::TableOrCluster,
            records: parse_table_or_cluster(block, base)?,
        })
    } else {
        let header = parse_index_header(block, base)?;
        Ok(DecodedBlock {
            object_id,
            kind: header.kind,
            records: parse_index(block, &header)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(subtype: u8, itls: u8) -> Vec<u8> {
        let mut block = vec![0u8; BLOCK_SIZE];
        block[0] = 6;
        block[20] = subtype;
        block[24..28].copy_from_slice(&777u32.to_le_bytes());
        block[36] = itls;
        block
    }

    fn put_i16(block: &mut [u8], offset: usize, value: i16) {
        block[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u16(block: &mut [u8], offset: usize, value: u16) {
        block[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(block: &mut [u8], offset: usize, value: u32) {
        block[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn leaf_header(
        block: &mut [u8],
        base: usize,
        ncols: u8,
        nrows: i16,
        fbo: i16,
        feo: i16,
        dsz: u8,
    ) {
        block[base] = 0;
        block[base + 2] = 0x80;
        block[base + 3] = ncols;
        put_i16(block, base + 8, nrows);
        put_i16(block, base + 10, fbo);
        put_i16(block, base + 12, feo);
        put_i16(block, base + 14, 58);
        block[base + 28] = dsz;
    }

    #[test]
    fn decodes_cluster_key_and_member_rows() {
        let mut block = block(1, 2);
        let base = 92;
        block[base + 1] = 2;
        put_i16(&mut block, base + 2, 3);
        put_u16(&mut block, 114, 108);
        put_u16(&mut block, 116, 138);
        put_u16(&mut block, 118, 0xffff);
        block[200..209].copy_from_slice(b"\x6c\x00\x02\x01\x01A\x02BC");
        let first_rowid = [0, 64, 0, 1, 0, 7];
        let last_rowid = [0, 64, 0, 1, 0, 8];
        block[230..251].copy_from_slice(&[
            0xac,
            0,
            1,
            5,
            0,
            6,
            0,
            first_rowid[0],
            first_rowid[1],
            first_rowid[2],
            first_rowid[3],
            first_rowid[4],
            first_rowid[5],
            last_rowid[0],
            last_rowid[1],
            last_rowid[2],
            last_rowid[3],
            last_rowid[4],
            last_rowid[5],
            1,
            b'K',
        ]);

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.kind, BlockKind::TableOrCluster);
        assert_eq!(decoded.records.len(), 2);
        assert_eq!(
            decoded.records[0].kind,
            RecordKind::ClusterMember { table_number: 1 }
        );
        assert_eq!(
            decoded.records[0].columns,
            vec![Some(b"A".to_vec()), Some(b"BC".to_vec())]
        );
        assert_eq!(
            decoded.records[1].kind,
            RecordKind::ClusterKey {
                first_slot: 5,
                last_slot: 6
            }
        );
        assert_eq!(decoded.records[1].columns, vec![Some(b"K".to_vec())]);
    }

    #[test]
    fn decodes_ordinary_heap_rows() {
        let mut block = block(1, 2);
        let base = 92;
        block[base + 1] = 0;
        put_i16(&mut block, base + 2, 1);
        put_u16(&mut block, base + 14, 100);
        block[192..199].copy_from_slice(b"\x2c\x00\x01\x03ABC");

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.records.len(), 1);
        assert_eq!(decoded.records[0].kind, RecordKind::Table);
        assert_eq!(decoded.records[0].columns, vec![Some(b"ABC".to_vec())]);
    }

    #[test]
    fn uses_ktb_flags_for_an_empty_cluster_block() {
        let mut block = block(1, 2);
        block[38] = 3;
        let decoded = decode_block(&block).unwrap();
        assert!(decoded.records.is_empty());
    }

    #[test]
    fn decodes_index_leaf_and_rowid() {
        let mut block = block(2, 2);
        let base = 92;
        leaf_header(&mut block, base, 2, 3, 42, 100, 6);
        put_i16(&mut block, 124, 124);
        put_i16(&mut block, 126, 0);
        put_i16(&mut block, 128, 100);
        block[192..206].copy_from_slice(b"\x00\x00\x00\x40\x00\x0a\x00\x02\x01\x80\x03ABC");

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.kind, BlockKind::IndexLeaf);
        assert_eq!(decoded.records.len(), 1);
        assert_eq!(
            decoded.records[0].columns,
            vec![Some(vec![0x80]), Some(b"ABC".to_vec())]
        );
        assert!(matches!(
            decoded.records[0].kind,
            RecordKind::IndexLeaf {
                source: IndexEntrySource::KdOff,
                rowid: Some(_)
            }
        ));
    }

    #[test]
    fn decodes_signed_offsets_ktb_extension_and_feo_gap_entries() {
        let mut block = block(2, 2);
        block[38] = 0x32;
        let base = 100;
        leaf_header(&mut block, base, 1, 3, 42, 100, 6);
        put_i16(&mut block, 132, 144);
        put_i16(&mut block, 134, -16205);
        put_i16(&mut block, 136, 124);
        for (offset, slot, key) in [(200, 4u16, 7u8), (212, 3, 6), (224, 2, 5)] {
            block[offset..offset + 12].copy_from_slice(&[
                0,
                0,
                0,
                64,
                0,
                10,
                (slot >> 8) as u8,
                slot as u8,
                3,
                0xc2,
                3,
                key,
            ]);
        }

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.records.len(), 3);
        let values: Vec<Vec<u8>> = decoded
            .records
            .iter()
            .map(|record| record.columns[0].clone().unwrap())
            .collect();
        assert_eq!(
            values,
            vec![vec![0xc2, 3, 5], vec![0xc2, 3, 6], vec![0xc2, 3, 7]]
        );
        assert!(matches!(
            decoded.records[1].kind,
            RecordKind::IndexLeaf {
                source: IndexEntrySource::FeoGap,
                ..
            }
        ));
    }

    #[test]
    fn decodes_rowid_stored_as_the_last_index_column() {
        let mut block = block(2, 2);
        let base = 92;
        leaf_header(&mut block, base, 2, 3, 42, 100, 0);
        put_i16(&mut block, 124, 124);
        put_i16(&mut block, 126, 0);
        put_i16(&mut block, 128, 100);
        block[192..204].copy_from_slice(b"\x00\x00\x02\xc1\x02\x06\x00\x40\x00\x0a\x00\x02");

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.records[0].columns, vec![Some(vec![0xc1, 2])]);
        assert!(matches!(
            decoded.records[0].kind,
            RecordKind::IndexLeaf { rowid: Some(_), .. }
        ));
    }

    #[test]
    fn decodes_branch_entries_but_marks_them_non_user_data() {
        let mut block = block(2, 1);
        let base = 68;
        block[base] = 1;
        block[base + 3] = 2;
        put_i16(&mut block, base + 8, 3);
        put_i16(&mut block, base + 10, 34);
        put_i16(&mut block, base + 12, 100);
        put_i16(&mut block, base + 14, 66);
        put_i16(&mut block, 92, 120);
        put_i16(&mut block, 94, 0);
        put_i16(&mut block, 96, 96);
        put_u32(&mut block, 164, 4194504);
        block[168..175].copy_from_slice(b"\x01\x80\x03KEY\xfe");

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.kind, BlockKind::IndexBranch);
        assert_eq!(decoded.records.len(), 1);
        assert!(!decoded.records[0].is_user_data());
        assert_eq!(
            decoded.records[0].columns,
            vec![Some(vec![0x80]), Some(b"KEY".to_vec())]
        );
    }

    #[test]
    fn walks_packed_leaf_entries_and_marks_feo_gaps() {
        let mut block = block(2, 2);
        let base = 92;
        leaf_header(&mut block, base, 1, 3, 38, 96, 6);
        put_i16(&mut block, 124, 129);
        put_i16(&mut block, 126, 0);
        put_i16(&mut block, 128, 107);
        let rowid = 4194314u32.to_be_bytes();
        for (offset, slot, key) in [
            (188, 1u16, [0xc1, 4]),
            (199, 2, [0xc1, 3]),
            (210, 3, [0xc1, 2]),
        ] {
            block[offset..offset + 11].copy_from_slice(&[
                0,
                0,
                rowid[0],
                rowid[1],
                rowid[2],
                rowid[3],
                (slot >> 8) as u8,
                slot as u8,
                2,
                key[0],
                key[1],
            ]);
        }

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.records.len(), 3);
        let values: Vec<Vec<u8>> = decoded
            .records
            .iter()
            .map(|record| record.columns[0].clone().unwrap())
            .collect();
        assert_eq!(values, vec![vec![0xc1, 2], vec![0xc1, 3], vec![0xc1, 4]]);
        assert!(matches!(
            decoded.records[1].kind,
            RecordKind::IndexLeaf {
                source: IndexEntrySource::KdOff,
                ..
            }
        ));
        assert!(matches!(
            decoded.records[0].kind,
            RecordKind::IndexLeaf {
                source: IndexEntrySource::FeoGap,
                ..
            }
        ));
    }

    #[test]
    fn decodes_iot_top_leaf_rows() {
        let mut block = block(2, 2);
        let base = 92;
        leaf_header(&mut block, base, 1, 2, 40, 100, 0);
        let mut packed = Vec::new();
        for (key, name) in [
            (b"BE".as_slice(), b"Belgium".as_slice()),
            (b"AR".as_slice(), b"Argentina".as_slice()),
        ] {
            packed.extend_from_slice(&[
                0x04,
                0x02,
                0x02,
                key[0],
                key[1],
                0x2c,
                0x00,
                0x02,
                name.len() as u8,
            ]);
            packed.extend_from_slice(name);
            packed.extend_from_slice(&[0x02, 0xc1, 0x02]);
        }
        let start = 192;
        block[start..start + packed.len()].copy_from_slice(&packed);
        put_i16(&mut block, 124, (start + packed.len() - base) as i16);
        put_i16(&mut block, 126, 0);

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.records.len(), 2);
        assert!(decoded
            .records
            .iter()
            .all(|record| matches!(record.kind, RecordKind::IotRow { .. })));
        assert_eq!(decoded.records[0].columns[0], Some(b"Argentina".to_vec()));
        assert_eq!(decoded.records[0].columns[1], Some(vec![0xc1, 2]));
    }

    #[test]
    fn exposes_special_leaf_entries_as_raw() {
        let mut block = block(2, 2);
        let base = 92;
        leaf_header(&mut block, base, 1, 4, 44, 100, 8);
        block[base + 29] = 0x10;
        put_i16(&mut block, 124, 120);
        put_i16(&mut block, 126, 0);
        put_i16(&mut block, 128, 96);
        put_i16(&mut block, 130, 100);
        block[188..192].copy_from_slice(&[0, 0, 0, 0x40]);

        let decoded = decode_block(&block).unwrap();
        assert_eq!(decoded.records.len(), 2);
        assert_eq!(decoded.records[0].kind, RecordKind::RawIndexLeaf);
        assert_eq!(decoded.records[0].columns, vec![Some(vec![0, 0, 0, 0x40])]);
    }
}
