//! Regression against an actual 19.32 archive containing ONLY the overwrite.
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "rico3-redo-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plsql_redo")
        .join(name)
}
fn params(root: &Path) -> Value {
    json!({"action":"recover plsql from redo","workdir":root,"data_files":[fixture("overwrite.arc")],"redo":{"source_object_id":377,"source_data_object_id":377,"container_id":3,"object_ids":[76251]}})
}
fn run(root: &Path, p: &Value) -> Output {
    let file = root.join("params.json");
    fs::write(&file, serde_json::to_vec(p).unwrap()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_rico3"))
        .arg("--param-file")
        .arg(file)
        .output()
        .unwrap()
}
fn report(root: &Path) -> Value {
    serde_json::from_slice(&fs::read(root.join("plsql-recovery/report.json")).unwrap()).unwrap()
}
#[test]
fn restores_overwritten_package_byte_for_byte() {
    let temp = Temp::new();
    let result = run(&temp.0, &params(&temp.0));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let r = report(&temp.0);
    assert_eq!(r["images"], 22);
    assert_eq!(r["scans"][0]["records"], 143);
    assert_eq!(r["scans"][0]["issues"], json!([]));
    let candidates = r["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 2);
    let before = candidates
        .iter()
        .find(|c| c["direction"] == "before")
        .unwrap();
    assert_eq!(before["lines"], 16);
    assert_eq!(before["first_scn"], 7696865);
    let source = fs::read(
        temp.0
            .join("plsql-recovery")
            .join(before["source_file"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(source, fs::read(fixture("original.source")).unwrap());
    let after = candidates
        .iter()
        .find(|c| c["direction"] == "after")
        .unwrap();
    assert_eq!(after["lines"], 6);
    assert_eq!(after["xid"], before["xid"]);
    assert!(String::from_utf8(source)
        .unwrap()
        .contains("Zażółć gęślą jaźń"));
}
#[test]
fn overlapping_copies_are_deduplicated() {
    let t = Temp::new();
    let mut p = params(&t.0);
    p["data_files"] = json!([fixture("overwrite.arc"), fixture("overwrite.arc")]);
    assert!(run(&t.0, &p).status.success());
    let r = report(&t.0);
    assert_eq!(r["images"], 22);
    assert_eq!(r["duplicates"], 22);
}
#[test]
fn filters_container_object_pair_and_scn() {
    for (field, value) in [
        ("container_id", json!(4)),
        ("source_data_object_id", json!(301)),
        ("object_ids", json!([76250])),
        ("start_scn", json!(7696866)),
        ("end_scn", json!(7696864)),
    ] {
        let t = Temp::new();
        let mut p = params(&t.0);
        p["redo"][field] = value;
        assert!(!run(&t.0, &p).status.success());
        assert_eq!(report(&t.0)["images"], 0);
    }
}
#[test]
fn existing_output_is_preserved() {
    let t = Temp::new();
    let p = params(&t.0);
    assert!(run(&t.0, &p).status.success());
    let old = fs::read(t.0.join("plsql-recovery/report.json")).unwrap();
    assert!(!run(&t.0, &p).status.success());
    assert_eq!(
        old,
        fs::read(t.0.join("plsql-recovery/report.json")).unwrap()
    );
}
#[test]
fn corrupt_blocks_are_reported_without_fabricating_source() {
    let t = Temp::new();
    let mut b = fs::read(fixture("overwrite.arc")).unwrap();
    b[14 * 512 + 100] ^= 1;
    let f = t.0.join("bad.arc");
    fs::write(&f, b).unwrap();
    let mut p = params(&t.0);
    p["data_files"] = json!([f]);
    let out = run(&t.0, &p);
    assert!(!out.status.success());
    let r = report(&t.0);
    assert!(r["scans"][0]["issues"]
        .to_string()
        .contains("checksum mismatch"));
    for c in r["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["direction"] == "before")
    {
        assert!(c["source_file"].is_null());
        assert!(!c["missing_ranges"].as_array().unwrap().is_empty());
    }
}
#[test]
fn truncations_do_not_panic_or_succeed_silently() {
    let b = fs::read(fixture("overwrite.arc")).unwrap();
    for n in [0, 30, 1024, 1535, 14 * 512 + 100, 15 * 512 + 3, b.len() - 1] {
        let t = Temp::new();
        let f = t.0.join("cut.arc");
        fs::write(&f, &b[..n]).unwrap();
        let mut p = params(&t.0);
        p["data_files"] = json!([f]);
        let out = run(&t.0, &p);
        assert!(!out.status.success(), "length {n}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
    }
}
#[test]
fn rejects_non_redo_and_invalid_options() {
    let t = Temp::new();
    let mut p = params(&t.0);
    p["data_files"] = json!([fixture("original.source")]);
    assert!(!run(&t.0, &p).status.success());
    assert!(!t.0.join("plsql-recovery").exists());
    let mut p = params(&t.0);
    p["redo"]["start_scn"] = json!(10);
    p["redo"]["end_scn"] = json!(9);
    assert!(!run(&t.0, &p).status.success());
}

#[test]
fn rejects_logs_from_different_databases() {
    let t = Temp::new();
    let mut b = fs::read(fixture("overwrite.arc")).unwrap();
    b[512 + 24..512 + 28].copy_from_slice(&123456u32.to_le_bytes());
    b[512 + 14..512 + 16].fill(0);
    let xor = b[512..1024]
        .chunks_exact(2)
        .fold(0u16, |a, v| a ^ u16::from_le_bytes([v[0], v[1]]));
    b[512 + 14..512 + 16].copy_from_slice(&xor.to_le_bytes());
    let f = t.0.join("other-db.arc");
    fs::write(&f, b).unwrap();
    let mut p = params(&t.0);
    p["data_files"] = json!([fixture("overwrite.arc"), f]);
    let out = run(&t.0, &p);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("different DBIDs"));
    assert!(!t.0.join("plsql-recovery").exists());
}
