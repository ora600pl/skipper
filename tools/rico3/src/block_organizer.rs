use crate::oracle_block::{self, RecoveredRecord};
use crate::oracle_decoder;
use crate::oracle_decoder::OracleType;
use binread::until_exclusive;
use binread::BinRead;
use binread::BinReaderExt;
use chrono::DateTime;
use chrono::Utc;
use crossbeam_channel::bounded;
use crossbeam_channel::Receiver;
use oracle::Connection;
use proc_maps::{get_process_maps, Pid};
use rand::Rng;
use std::collections::HashMap;
use std::fs;
use std::fs::File;
use std::io::Cursor;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::mem;
use std::thread;
use std::time::SystemTime;

const BLOCK_SIZE: u64 = 8192;

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct Kcbh {
    type_kcbh: u8,
    frmt_kcbh: u8,
    spare1_kcbh: u8,
    spare2_kcbh: u8,
    rdba_kcbh: u32,
    bas_kcbh: u32,
    wrp_kcbh: u16,
    seq_kcbh: u8,
    flg_kcbh: u8,
    chkval_kcbh: u16,
    spare3_kcbh: u16,
}

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct Ktbbhitl {
    kxidusn: u16,
    kxidslt: u16,
    kxidsqn: u32,
    kubadba: u32,
    kubaseq: u16,
    kubarec: u8,
    _spare1: u8,
    ktbitflg: u16,
    ktbitun: u16,
    ktbitbas: u32,
}

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct Ktbbhcsc {
    kscnbas: u32,
    kscnwrp: u32,
}

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct Ktbbh {
    ktbbhtyp: u32,
    ktbbhsid: u32,
    ktbbhcsc: Ktbbhcsc,
    ktbbhict: u8,
    _something: u8,
    ktbbhflg: u8,
    ktbbhfsl: u8,
    ktbbhfnx: u32,
    #[br(count = ktbbhict)]
    ktbbhitl: Vec<Ktbbhitl>,
}

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct Kdbh {
    kdbhflag: u8,
    kdbhntab: i8,
    kdbhnrow: i16,
    kdbhfrre: i16,
    kdbhfseo: i16,
    kdbhfsbo: i16,
    kdbhavsp: i16,
    kdbhtosp: i16,
}

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct Kdbt {
    kdbtoffs: i16,
    kdbtnrow: i16,
}

#[derive(BinRead, Debug)]
#[allow(dead_code)]
#[derive(Clone)]
struct OracleBlockTable {
    kcbh: Kcbh,
    ktbbh: Ktbbh,
    kdbh: Kdbh,
    kdbt: Vec<Kdbt>,
    //kdbr: Vec<i16>,
}

#[derive(BinRead, Debug)]
struct ModFlags {
    flag1: u32,
    flag2: u32,
}

#[derive(BinRead)]
struct OracleBlock {
    #[br(count = BLOCK_SIZE)]
    block_data: Vec<u8>,
}

#[derive(BinRead)]
struct ColumnData {
    col_len: u8,
    #[br(count=col_len)]
    col_data: Vec<u8>,
}

#[derive(BinRead)]
struct ColumnDataLong {
    col_len: u16,
    #[br(count=col_len)]
    col_data: Vec<u8>,
}

struct ChunkData {
    chunk_bytes: Vec<u8>,
    chunk_offset: u64,
}

fn write_bytes_to_file(fname: String, bytes_val: Vec<u8>) {
    let mut f_obj = File::options()
        .append(true)
        .create(true)
        .open(fname)
        .unwrap();
    f_obj.write_all(&bytes_val);
    f_obj.flush();
}

fn write_text_to_file(fname: String, line: String) {
    let mut f_obj = File::options()
        .append(true)
        .create(true)
        .open(fname)
        .unwrap();
    let line_new = format!("{}\n", line);
    f_obj.write_all(line_new.as_bytes());
}

fn write_log(workdir: String, action: String) {
    let now = SystemTime::now();
    let dt: DateTime<Utc> = now.into();
    let fname = format!("{}/rico3.log", workdir);

    let logline = format!("{}\t{}\n", dt.format("%Y%m%d%H%M%S"), action);
    let mut f_obj = File::options()
        .append(true)
        .create(true)
        .open(fname)
        .unwrap();

    f_obj.write_all(logline.as_bytes());
    f_obj.flush();
}

fn consolidate_chunk(chunk_bytes: Vec<u8>, workdir: String) {
    let chunk_len = chunk_bytes.len();
    let chunk_len_blocks = chunk_len as u64 / BLOCK_SIZE;
    let mut position = 0;
    let scan_to = chunk_len_blocks;
    while position < scan_to {
        let block_data = &chunk_bytes
            [(position * BLOCK_SIZE) as usize..(position + 1) as usize * BLOCK_SIZE as usize];
        if oracle_block::is_supported_data_block(block_data) {
            let objd = u32::from_le_bytes(block_data[24..28].try_into().unwrap());
            let f_obj_name = format!("{}/{}.dat", workdir, objd);
            write_bytes_to_file(f_obj_name, block_data.to_vec());
        }
        position += 1;
    }
}

fn consolidate_chunk_parallel(rc: Receiver<Vec<u8>>, workdir: String, worker_id: u8) {
    println!("Starting worker {}", worker_id);
    for chunk_bytes in rc {
        let chunk_len = chunk_bytes.len();
        let chunk_len_blocks = chunk_len as u64 / BLOCK_SIZE;
        let mut position = 0;
        let scan_to = chunk_len_blocks;
        while position < scan_to {
            let block_data = &chunk_bytes
                [(position * BLOCK_SIZE) as usize..(position + 1) as usize * BLOCK_SIZE as usize];
            if oracle_block::is_supported_data_block(block_data) {
                let objd = u32::from_le_bytes(block_data[24..28].try_into().unwrap());
                let f_obj_name = format!("{}/{}.dat", workdir, objd);
                write_bytes_to_file(f_obj_name, block_data.to_vec());
            }
            position += 1;
        }
    }
    println!("Stopping worker {}", worker_id);
}

fn consolidate_chunk_parallel2(rc: Receiver<ChunkData>, workdir: String, worker_id: u8) {
    println!("Starting worker {}", worker_id);
    for chunk_data in rc {
        let chunk_bytes = chunk_data.chunk_bytes;
        let chunk_len = chunk_bytes.len();
        let chunk_len_blocks = chunk_len as u64 / BLOCK_SIZE;
        let mut position = 0;
        let scan_to = chunk_len_blocks;
        while position < scan_to {
            let block_data = &chunk_bytes
                [(position * BLOCK_SIZE) as usize..(position + 1) as usize * BLOCK_SIZE as usize];
            if block_data[0] == 6 && block_data[20] == 1 {
                let objd = u32::from_le_bytes(block_data[24..28].try_into().unwrap());
                let f_obj_name = format!("{}/{}.dat", workdir, objd);
                let f_obj_log_name = format!("{}/{}.log", workdir, objd);
                write_bytes_to_file(f_obj_name, block_data.to_vec());
                let rba = u32::from_le_bytes(block_data[4..8].try_into().unwrap());
                let block_meta = format!(
                    "Block: {} found at offset: {}",
                    rba,
                    chunk_data.chunk_offset + position * BLOCK_SIZE
                );
                write_text_to_file(f_obj_log_name, block_meta);
            }
            position += 1;
        }
    }
    println!("Stopping worker {}", worker_id);
}

pub fn consolidate_objects_from_memory(pid: u32, memory_size: u64, workdir: String, parallel: u8) {
    println!("Processing pid {} for memory size {}", pid, memory_size);
    let maps = get_process_maps(pid as Pid).unwrap();
    let mut scan_from: u64 = 0;
    let mut scan_to: u64 = 0;
    for map in maps {
        if (map.size() as u64) == memory_size {
            scan_from = map.start() as u64;
            scan_to = scan_from + (map.size() as u64);
            println!(
                "Found map at the start offset = {} \t end offset = {}\n",
                scan_from, scan_to
            );
            break;
        }
    }

    let mut buffer = [0; 1_048_576];
    let fname = format!("/proc/{}/mem", pid);
    let mut f = File::open(&fname).unwrap();

    let workers = parallel.max(1);
    let (tx, rx) = bounded::<ChunkData>(workers as usize);
    let mut threads: Vec<thread::JoinHandle<_>> = Vec::new();
    for p in 0..workers {
        let rx = rx.clone();
        let w = workdir.clone();
        threads.push(thread::spawn(move || consolidate_chunk_parallel2(rx, w, p)));
    }

    f.seek(SeekFrom::Start(scan_from));
    loop {
        let chunk_pos = f.seek(SeekFrom::Current(0)).unwrap();
        let res = f.read(&mut buffer);
        if res.is_err() {
            break;
        }
        let out_bytes = res.unwrap();
        if out_bytes == 0 {
            break;
        }

        let pos = f.seek(SeekFrom::Current(0)).unwrap();
        if pos >= scan_to {
            break;
        }
        let chunk = ChunkData {
            chunk_bytes: buffer[..out_bytes].to_vec(),
            chunk_offset: chunk_pos,
        };
        tx.send(chunk);
    }
    drop(tx);
    for t in threads {
        t.join().unwrap();
    }
}

pub fn consolidate_objects_from_file(fname: String, workdir: String, parallel: u8) {
    println!("Processing file {} ", fname);
    let mut buffer = [0; 1_048_576];
    let mut f = File::open(&fname).unwrap();

    let workers = parallel.max(1);
    let (tx, rx) = bounded::<Vec<u8>>(workers as usize);
    let mut threads: Vec<thread::JoinHandle<_>> = Vec::new();
    for p in 0..workers {
        let rx = rx.clone();
        let w = workdir.clone();
        threads.push(thread::spawn(move || consolidate_chunk_parallel(rx, w, p)));
    }

    loop {
        let res = f.read(&mut buffer);
        if res.is_err() {
            break;
        }
        let out_bytes = res.unwrap();
        if out_bytes == 0 {
            break;
        }

        tx.send(buffer[..out_bytes].to_vec());
    }
    drop(tx);
    for t in threads {
        t.join().unwrap();
    }
}

pub fn extract_from_file(fname: String, workdir: String, parallel: u8) {
    println!("Processing file {} ", fname);
    let mut buffer = [0; 1_048_576];
    let file_path = format!("{}/{}", workdir, fname);
    let mut f = File::open(&file_path).unwrap();

    let workers = parallel.max(1);
    let (tx, rx) = bounded::<Vec<u8>>(workers as usize);
    let mut threads: Vec<thread::JoinHandle<_>> = Vec::new();
    for p in 0..workers {
        let rx = rx.clone();
        let w = workdir.clone();
        threads.push(thread::spawn(move || extract_chunk_parallel(rx, w, p)));
    }

    loop {
        let res = f.read(&mut buffer);
        if res.is_err() {
            break;
        }
        let out_bytes = res.unwrap();
        if out_bytes == 0 {
            break;
        }

        tx.send(buffer.to_vec());
    }
    drop(tx);
    for t in threads {
        t.join().unwrap();
    }
}

fn extract_chunk_parallel(rc: Receiver<Vec<u8>>, workdir: String, worker_id: u8) {
    println!("Starting worker {}", worker_id);
    for chunk_bytes in rc {
        let chunk_len = chunk_bytes.len();
        let chunk_len_blocks = chunk_len as u64 / BLOCK_SIZE;
        let mut position = 0;
        let scan_to = chunk_len_blocks;
        while position < scan_to {
            let block_data = &chunk_bytes
                [(position * BLOCK_SIZE) as usize..(position + 1) as usize * BLOCK_SIZE as usize];
            if oracle_block::is_supported_data_block(block_data) {
                write_log(
                    workdir.clone(),
                    format!("Trying to extract from block {}", position),
                );
                extract_block(block_data.to_vec(), workdir.clone());
            }
            position += 1;
        }
    }
    println!("Stopping worker {}", worker_id);
}

fn extract_block(block_data: Vec<u8>, workdir: String) {
    let decoded = match oracle_block::decode_block(&block_data) {
        Ok(decoded) => decoded,
        Err(error) => {
            write_log(workdir, format!("Unable to decode data block: {}", error));
            return;
        }
    };

    write_log(
        workdir.clone(),
        format!(
            "Decoded {:?} block for object {} ({} records)",
            decoded.kind,
            decoded.object_id,
            decoded.records.len()
        ),
    );
    for record in decoded
        .records
        .iter()
        .filter(|record| record.is_user_data())
    {
        let row = record_to_csv(record);
        if !row.is_empty() {
            write_text_to_file(format!("{}/{}.csv", workdir, decoded.object_id), row);
        }
    }
}

fn record_to_csv(record: &RecoveredRecord) -> String {
    let mut row = String::new();
    for column in &record.columns {
        row.push('|');
        match column {
            Some(bytes) => row.push_str(&oracle_decoder::guess_type(bytes.clone()).value),
            None => row.push_str("NULL"),
        }
    }
    row
}
