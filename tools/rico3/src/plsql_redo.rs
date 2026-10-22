//! Forensic SOURCE$ row images. No database connection or automatic restore.
use crate::redo::{self, u16le, u32le, Change, Rba};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub source_object_id: u32,
    pub source_data_object_id: u32,
    pub container_id: u32,
    /// SOURCE$.OBJ# is different for PACKAGE and PACKAGE BODY.
    #[serde(default)]
    pub object_ids: Vec<u32>,
    #[serde(default)]
    pub start_scn: Option<u64>,
    #[serde(default)]
    pub end_scn: Option<u64>,
    #[serde(default = "default_output")]
    pub output_dir: String,
    #[serde(default = "default_limit")]
    pub max_images: usize,
}
fn default_output() -> String {
    "plsql-recovery".into()
}
fn default_limit() -> usize {
    1_000_000
}

#[derive(Debug, Clone, Serialize)]
pub struct Image {
    pub file: String,
    pub rba: Rba,
    pub vector: usize,
    pub sub_scn: u16,
    pub scn: u64,
    pub container_id: u32,
    pub xid: String,
    pub object_id: u32,
    pub line: u32,
    pub direction: String,
    pub opcode: String,
    pub source_hex: String,
    pub source_utf8: Option<String>,
}
#[derive(Debug, Serialize)]
struct Candidate {
    container_id: u32,
    object_id: u32,
    xid: String,
    direction: String,
    first_scn: u64,
    last_scn: u64,
    lines: usize,
    first_line: u32,
    last_line: u32,
    missing_ranges: Vec<(u32, u32)>,
    conflicting_lines: Vec<u32>,
    status: String,
    source_file: Option<String>,
    transaction_status: String,
}
#[derive(Debug, Serialize)]
struct Report {
    format_version: u32,
    mode: &'static str,
    options: Options,
    scans: Vec<redo::ScanStats>,
    images: usize,
    duplicates: usize,
    warnings: Vec<String>,
    scan_incomplete: bool,
    candidates: Vec<Candidate>,
}

/// Exact non-negative integral Oracle NUMBER; never float-round an object id.
fn number(raw: &[u8]) -> Option<u32> {
    if raw == [0x80] {
        return Some(0);
    }
    if raw.len() < 2 || raw.len() > 6 || raw[0] < 0xc1 || raw[0] > 0xc5 {
        return None;
    }
    let groups = (raw[0] - 0xc1 + 1) as usize;
    if raw.len() - 1 > groups || raw[1] == 1 {
        return None;
    }
    let mut value = 0u64;
    for i in 0..groups {
        let d = if i + 1 < raw.len() {
            let x = raw[i + 1];
            if !(1..=100).contains(&x) {
                return None;
            }
            (x - 1) as u64
        } else {
            0
        };
        value = value.checked_mul(100)?.checked_add(d)?;
    }
    u32::try_from(value).ok()
}
fn full_row<'a>(kdo: &[u8], values: &[&'a [u8]]) -> Result<[&'a [u8]; 3], String> {
    if kdo.len() < 19 || kdo[18] != 3 || values.len() < 3 {
        return Err("not a three-column SOURCE$ row".into());
    }
    // Require first+last row-piece flags; reject migrated/chained/cluster rows.
    if kdo[16] & 0x2c != 0x2c || kdo[16] & 0xc3 != 0 {
        return Err("chained, migrated or clustered row piece".into());
    }
    Ok([values[0], values[1], values[2]])
}
fn kdo_index(fields: &[&[u8]]) -> Option<usize> {
    (2..fields.len()).find(|&i| {
        let k = fields[i];
        k.len() >= 19
            && k.len() <= 256
            && u32le(k, 0) != 0
            && u32le(k, 4) != 0
            && matches!(k[10] & 31, 2 | 3 | 5 | 6 | 12)
    })
}
fn heap_rows<'a>(c: &Change<'a>) -> Result<Vec<[&'a [u8]; 3]>, String> {
    let e = &c.elements;
    if e.len() < 4 || e[1].len() < 20 {
        return Err("short QMI fields".into());
    }
    let count = u16le(e[1], 18) as usize;
    if count == 0 || e[2].len() != count * 2 {
        return Err("invalid QMI row lengths".into());
    }
    let mut pos = 0;
    let mut out = Vec::new();
    for i in 0..count {
        let len = u16le(e[2], i * 2) as usize;
        let row = e[3].get(pos..pos + len).ok_or("truncated QMI row")?;
        pos += len;
        if row.len() < 3 || row[2] != 3 || row[0] & 0x2c != 0x2c || row[0] & 0xc3 != 0 {
            return Err("unsupported QMI row piece".into());
        }
        let mut p = 3;
        let mut values = [&[][..]; 3];
        for v in &mut values {
            let n = *row.get(p).ok_or("truncated QMI column length")?;
            p += 1;
            let n = match n {
                255 => 0,
                254 => {
                    let b = row.get(p..p + 2).ok_or("truncated QMI extended length")?;
                    p += 2;
                    u16le(b, 0) as usize
                }
                _ => n as usize,
            };
            *v = row.get(p..p + n).ok_or("truncated QMI column")?;
            p += n;
        }
        if p != row.len() {
            return Err("QMI trailing row bytes".into());
        }
        out.push(values);
    }
    if pos != e[3].len() {
        return Err("QMI trailing field bytes".into());
    }
    Ok(out)
}
struct Collector<'a> {
    opt: &'a Options,
    images: Vec<Image>,
    warnings: BTreeSet<String>,
}
impl Collector<'_> {
    fn warn(&mut self, file: &str, rba: &Rba, message: &str) {
        if self.warnings.len() < 1000 {
            self.warnings.insert(format!("{file} {rba:?}: {message}"));
        }
    }
    fn push(
        &mut self,
        file: &str,
        rba: &Rba,
        sub: u16,
        index: usize,
        c: &Change<'_>,
        xid: &str,
        direction: &str,
        row: [&[u8]; 3],
    ) -> Result<(), String> {
        let obj = number(row[0]).ok_or("invalid SOURCE$.OBJ# NUMBER")?;
        let line = number(row[1])
            .filter(|&n| n > 0)
            .ok_or("invalid SOURCE$.LINE NUMBER")?;
        if !self.opt.object_ids.is_empty() && !self.opt.object_ids.contains(&obj) {
            return Ok(());
        }
        if row[2].len() > 4000 {
            return Err("SOURCE$ column exceeds 4000 bytes".into());
        }
        if self.images.len() >= self.opt.max_images {
            return Err("max_images exceeded; narrow object_ids or SCN range".into());
        }
        self.images.push(Image {
            file: file.into(),
            rba: rba.clone(),
            vector: index,
            sub_scn: sub,
            scn: c.scn,
            container_id: c.container,
            xid: xid.into(),
            object_id: obj,
            line,
            direction: direction.into(),
            opcode: format!("{}.{}", c.major, c.minor),
            source_hex: hex::encode(row[2]),
            source_utf8: String::from_utf8(row[2].to_vec()).ok(),
        });
        Ok(())
    }
    fn record(&mut self, file: &str, rba: &Rba, sub: u16, cv: &[Change<'_>]) -> Result<(), String> {
        // Correlate each row vector only with its preceding undo vector in this record.
        let mut undo: Option<(&Change<'_>, String)> = None;
        for (i, c) in cv.iter().enumerate() {
            if c.major == 5 && c.minor == 1 {
                undo = None;
                let e = &c.elements;
                if e.len() >= 2
                    && e[0].len() >= 16
                    && e[1].len() >= 8
                    && u32le(e[1], 0) == self.opt.source_object_id
                    && u32le(e[1], 4) == self.opt.source_data_object_id
                    && c.container == self.opt.container_id
                {
                    undo = Some((c, hex::encode(&e[0][8..16])));
                }
            }
            if c.container != self.opt.container_id {
                continue;
            }
            if self.opt.start_scn.map_or(false, |n| c.scn < n)
                || self.opt.end_scn.map_or(false, |n| c.scn > n)
            {
                continue;
            }
            if c.major == 5 && c.minor == 1 {
                if let Some((_, ref xid)) = undo {
                    let result = if let Some(k) = kdo_index(&c.elements) {
                        let op = c.elements[k][10] & 31;
                        match op {
                            2=>full_row(c.elements[k],&c.elements[k+1..]).map(|r|vec![r]),
                            3|12=>Ok(Vec::new()), // old image absent for INSERT
                            _=>Err(format!("unsupported SOURCE$ undo KDO {op}; sparse/chained values retained only in original log")),
                        }
                    } else {
                        Err("unrecognized SOURCE$ undo KDO".into())
                    };
                    match result {
                        Ok(rows) => {
                            for row in rows {
                                self.push(file, rba, sub, i, c, xid, "before", row)?;
                            }
                        }
                        Err(e) => self.warn(file, rba, &e),
                    }
                }
            } else if c.major == 11 && c.object == self.opt.source_data_object_id {
                let xid = match undo.as_ref() {
                    Some((u, x)) if u.container == c.container => x,
                    _ => {
                        self.warn(file, rba, "unpaired SOURCE$ redo vector");
                        continue;
                    }
                };
                let result = match c.minor {
                    2 => {
                        if c.elements.len() >= 2 {
                            full_row(c.elements[1], &c.elements[2..]).map(|r| vec![r])
                        } else {
                            Err("short INSERT".into())
                        }
                    }
                    11 => heap_rows(c),
                    3 => Ok(Vec::new()), // DELETE source comes from OP:5.1
                    _ => Err(format!("unsupported SOURCE$ redo opcode 11.{}", c.minor)),
                };
                match result {
                    Ok(rows) => {
                        for row in rows {
                            self.push(file, rba, sub, i, c, xid, "after", row)?;
                        }
                    }
                    Err(e) => self.warn(file, rba, &e),
                }
            }
        }
        Ok(())
    }
}

fn group(images: &[Image], out: &Path) -> Result<Vec<Candidate>, String> {
    let mut groups: BTreeMap<(u32, u32, String, String), Vec<&Image>> = BTreeMap::new();
    for im in images {
        groups
            .entry((
                im.container_id,
                im.object_id,
                im.xid.clone(),
                im.direction.clone(),
            ))
            .or_default()
            .push(im);
    }
    let mut candidates = Vec::new();
    for ((con, obj, xid, direction), rows) in groups {
        let mut lines: BTreeMap<u32, BTreeSet<&str>> = BTreeMap::new();
        for r in &rows {
            lines.entry(r.line).or_default().insert(&r.source_hex);
        }
        let first = *lines.keys().next().unwrap();
        let last = *lines.keys().last().unwrap();
        let mut missing = Vec::new();
        let mut next = 1u64;
        for &n in lines.keys() {
            if n as u64 > next {
                missing.push((next as u32, n - 1));
            }
            next = n as u64 + 1;
        }
        let conflicts: Vec<u32> = lines
            .iter()
            .filter(|(_, v)| v.len() > 1)
            .map(|(n, _)| *n)
            .collect();
        let clean = missing.is_empty() && conflicts.is_empty();
        let mut source_file = None;
        if clean {
            let name = format!("con{con}_obj{obj}_{xid}_{direction}.source");
            let mut f = File::create(out.join(&name)).map_err(|e| e.to_string())?;
            for v in lines.values() {
                f.write_all(&hex::decode(v.iter().next().unwrap()).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            }
            source_file = Some(name);
        }
        candidates.push(Candidate {
            container_id: con,
            object_id: obj,
            xid,
            direction,
            first_scn: rows.iter().map(|r| r.scn).min().unwrap(),
            last_scn: rows.iter().map(|r| r.scn).max().unwrap(),
            lines: lines.len(),
            first_line: first,
            last_line: last,
            missing_ranges: missing,
            conflicting_lines: conflicts,
            status: if clean {
                "contiguous_candidate_tail_unverified"
            } else {
                "fragmented_or_conflicting"
            }
            .into(),
            source_file,
            transaction_status: "not_evaluated_forensic_images_may_include_rollback".into(),
        });
    }
    Ok(candidates)
}

pub fn run(workdir: &str, files: &[String], opt: Options) -> Result<(), String> {
    if files.is_empty() {
        return Err("data_files is empty".into());
    }
    if opt.source_object_id == 0 || opt.source_data_object_id == 0 || opt.max_images == 0 {
        return Err("SOURCE$ identifiers and max_images must be positive".into());
    }
    if matches!((opt.start_scn,opt.end_scn),(Some(a),Some(b)) if a>b) {
        return Err("start_scn exceeds end_scn".into());
    }
    let output = Path::new(workdir).join(&opt.output_dir);
    if output.exists() {
        return Err(format!(
            "output already exists: {} (choose a new output_dir)",
            output.display()
        ));
    }
    let mut collector = Collector {
        opt: &opt,
        images: Vec::new(),
        warnings: BTreeSet::new(),
    };
    let mut scans = Vec::new();
    for file in files {
        let path = Path::new(workdir).join(file);
        scans.push(redo::scan(&path, |rba, sub, cv| {
            collector.record(&path.display().to_string(), rba, sub, cv)
        })?);
    }
    if scans.iter().any(|s| s.database_id != scans[0].database_id) {
        return Err("input logs belong to different DBIDs; use separate recovery runs".into());
    }
    // Exact repeated events from overlapping copies are idempotent; conflicting images survive.
    collector.images.sort_by(|a, b| {
        (a.scn, a.sub_scn, &a.rba, a.vector, a.line, &a.source_hex).cmp(&(
            b.scn,
            b.sub_scn,
            &b.rba,
            b.vector,
            b.line,
            &b.source_hex,
        ))
    });
    let before = collector.images.len();
    collector.images.dedup_by(|a, b| {
        a.rba == b.rba
            && a.vector == b.vector
            && a.scn == b.scn
            && a.sub_scn == b.sub_scn
            && a.container_id == b.container_id
            && a.xid == b.xid
            && a.object_id == b.object_id
            && a.direction == b.direction
            && a.line == b.line
            && a.source_hex == b.source_hex
    });
    fs::create_dir(&output).map_err(|e| format!("{}: {e}", output.display()))?;
    let mut events =
        BufWriter::new(File::create(output.join("images.jsonl")).map_err(|e| e.to_string())?);
    for image in &collector.images {
        serde_json::to_writer(&mut events, image).map_err(|e| e.to_string())?;
        events.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    events.flush().map_err(|e| e.to_string())?;
    let candidates = group(&collector.images, &output)?;
    let images = collector.images.len();
    let mut warnings: Vec<String> = collector.warnings.into_iter().collect();
    warnings.push("Forensic images, not committed DDL history. No commit/rollback validation, RESETLOGS/thread validation or proof of complete source tail. Use logs from ONE database/incarnation/thread; keep separate runs otherwise. Review images.jsonl and compare candidates to independent source evidence before compiling.".into());
    let incomplete = scans.iter().any(|s| !s.issues.is_empty()) || warnings.len() > 1;
    let report = Report {
        format_version: 1,
        mode: "source_row_images",
        options: opt,
        scans,
        images,
        duplicates: before - images,
        warnings,
        scan_incomplete: incomplete,
        candidates,
    };
    serde_json::to_writer_pretty(
        File::create(output.join("report.json")).map_err(|e| e.to_string())?,
        &report,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "Recovered {} SOURCE$ images in {} candidates: {}",
        report.images,
        report.candidates.len(),
        output.display()
    );
    if incomplete {
        return Err("partial scan or unsupported SOURCE$ operations; recovered evidence saved, inspect report.json".into());
    }
    if report.images == 0 {
        return Err("no matching SOURCE$ images; inspect report.json and verify identifiers/container/log coverage".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oracle_integer_boundaries() {
        assert_eq!(number(&[0xc3, 8, 63, 52]), Some(76251));
        assert_eq!(number(&[0xc2, 2]), Some(100));
        assert_eq!(number(&[0xc1, 2]), Some(1));
        assert_eq!(number(&[0xc1, 2, 51]), None); // fraction
        assert_eq!(number(&[0x3e, 100]), None); // negative
        assert_eq!(number(&[0xc5, 100, 100, 100, 100, 100]), None); // overflow
        assert_eq!(number(&[0xc1, 0]), None);
    }
    fn image(xid: &str, line: u32, text: &str) -> Image {
        Image {
            file: "test".into(),
            rba: Rba {
                sequence: 1,
                block: 2,
                offset: 16,
            },
            vector: 0,
            sub_scn: 0,
            scn: 10,
            container_id: 3,
            xid: xid.into(),
            object_id: 76251,
            line,
            direction: "before".into(),
            opcode: "5.1".into(),
            source_hex: hex::encode(text),
            source_utf8: Some(text.into()),
        }
    }
    #[test]
    fn gaps_conflicts_and_versions_remain_separate() {
        let path = std::env::temp_dir().join(format!("rico3-group-test-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let rows = vec![
            image("one", 1, "old\n"),
            image("one", 3, "end;"),
            image("two", 1, "new\n"),
            image("two", 1, "conflict\n"),
            image("three", 1, "complete candidate"),
        ];
        let groups = group(&rows, &path).unwrap();
        assert_eq!(groups.len(), 3);
        let one = groups.iter().find(|g| g.xid == "one").unwrap();
        assert_eq!(one.missing_ranges, vec![(2, 2)]);
        assert!(one.source_file.is_none());
        let two = groups.iter().find(|g| g.xid == "two").unwrap();
        assert_eq!(two.conflicting_lines, vec![1]);
        assert!(two.source_file.is_none());
        let three = groups.iter().find(|g| g.xid == "three").unwrap();
        assert!(three.source_file.is_some());
        assert!(three.status.contains("tail_unverified"));
        fs::remove_dir_all(path).unwrap();
    }
}
