use clap::Parser;
#[path = "../../common/pattern_scan.rs"]
mod pattern_scan;
use pretty_hex::*;
use proc_maps::{get_process_maps, Pid};
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::{self, Write};
use std::{thread, time};

/// Tool for finding patterns in memory
#[derive(Parser, Debug)]
#[clap(author, version, about, long_about = None)]
struct Args {
    ///Size of memory segment to scan
    #[clap(default_value_t = 0, short, long)]
    memory_size: u64,

    ///PID of the process to scan
    #[clap(short, long)]
    pid: u64,

    ///HEX pattern to search for
    #[clap(default_value = "FF", short, long)]
    hex_pattern: String,

    ///STRING pattern in hex to search for
    #[clap(default_value = "0xFF", short, long)]
    string_pattern: String,

    ///Parallel degree
    #[clap(default_value_t = 4, short = 'P', long)]
    parallel: u64,

    ///Size of a buffer to print
    #[clap(default_value_t = 256, short, long)]
    buffer: usize,

    ///Watch memory offset for incomming data
    #[clap(default_value_t = 0, short, long)]
    watch: u64,

    ///Memory offset to write payload to
    #[clap(long)]
    write_offset: Option<u64>,

    ///STRING payload to write at --write-offset
    #[clap(long)]
    write_string: Option<String>,

    ///HEX payload to write at --write-offset
    #[clap(long)]
    write_hex: Option<String>,

    ///Bytes to print before and after --write-offset
    #[clap(default_value_t = 128, long)]
    write_preview: usize,
}

fn watch_memory_offset(pid: u64, offset: u64) {
    print!(
        "Watch PID {} at offset {} - press CTRL-C for end\n\n",
        pid, offset
    );
    let fname = format!("/proc/{}/mem", pid); //memory file
    let mut f = File::open(fname).unwrap();

    let mut buf = Vec::new();
    let mut scan_from = offset;
    let sleep_time = time::Duration::from_millis(500);

    loop {
        f.seek(SeekFrom::Start(scan_from)).unwrap();
        loop {
            let mut byte_val = [0; 1];
            f.read(&mut byte_val).unwrap();
            if byte_val[0] > 0 {
                buf.push(byte_val[0]);
            } else {
                break;
            }
        }
        if buf.len() > 0 {
            unsafe {
                let message: String = String::from_utf8_unchecked(buf.clone());
                print!("{}", message);
                io::stdout().flush().unwrap();
                scan_from += buf.len() as u64;
            }
        }

        buf.clear();
        thread::sleep(sleep_time);
    }
}

fn parse_hex_payload(hex_payload: &str) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    for token in hex_payload.split_whitespace() {
        let byte_token = token.strip_prefix("0x").unwrap_or(token);
        if byte_token.len() != 2 || !byte_token.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("invalid hex byte token: {}", token));
        }
        payload.push(u8::from_str_radix(byte_token, 16).map_err(|err| err.to_string())?);
    }
    if payload.is_empty() {
        return Err("write payload must not be empty".to_string());
    }
    Ok(payload)
}

fn write_payload_from_args(args: &Args) -> Result<Vec<u8>, Box<dyn Error>> {
    match (&args.write_string, &args.write_hex) {
        (Some(_), Some(_)) => Err("provide only one of --write-string or --write-hex".into()),
        (Some(write_string), None) => Ok(write_string.as_bytes().to_vec()),
        (None, Some(write_hex)) => Ok(parse_hex_payload(write_hex)?),
        (None, None) => Err("provide --write-string or --write-hex with --write-offset".into()),
    }
}

fn read_preview(file: &mut File, offset: u64, size: usize) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0; size];
    file.seek(SeekFrom::Start(offset))?;
    let bytes_read = file.read(&mut buffer)?;
    buffer.truncate(bytes_read);
    Ok(buffer)
}

fn write_memory_offset(
    pid: u64,
    offset: u64,
    payload: &[u8],
    preview_size: usize,
) -> io::Result<()> {
    let fname = format!("/proc/{}/mem", pid);
    let mut file = OpenOptions::new().read(true).write(true).open(fname)?;

    if preview_size > 0 {
        let before = read_preview(&mut file, offset, preview_size)?;
        println!("Before write at offset {}:", offset);
        println!("{:?}", before.hex_dump());
    }

    file.seek(SeekFrom::Start(offset))?;
    file.write_all(payload)?;
    file.flush()?;

    if preview_size > 0 {
        let after = read_preview(&mut file, offset, preview_size)?;
        println!("After write at offset {}:", offset);
        println!("{:?}", after.hex_dump());
    }

    println!("Wrote {} bytes at offset {}", payload.len(), offset);
    Ok(())
}

fn hexlify(p: String) -> String {
    let buffer = p.as_bytes();
    let mut hex_pattern: String = String::new();
    for b in buffer {
        hex_pattern = format!("{} {:02x}", hex_pattern, b);
    }
    hex_pattern
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let pid = args.pid;
    if let Some(write_offset) = args.write_offset {
        let payload = write_payload_from_args(&args)?;
        write_memory_offset(pid, write_offset, &payload, args.write_preview)?;
        return Ok(());
    }
    if args.watch == 0 {
        let mem_size = args.memory_size;

        let maps = get_process_maps(pid as Pid).unwrap();
        let mut pattern = args.hex_pattern;

        if args.string_pattern != "0xFF" {
            pattern = hexlify(args.string_pattern);
        }

        let mut scan_from: u64 = 0;
        let mut scan_to: u64 = 0;

        for map in maps {
            if (map.size() as u64) == mem_size {
                scan_from = map.start() as u64;
                scan_to = scan_from + (map.size() as u64);
                println!(
                    "Found map at the start offset = {} \t end offset = {}\n",
                    scan_from, scan_to
                );
                break;
            }
        }

        if scan_to == scan_from {
            return Err("no process mapping matches memory_size".into());
        }
        let mut threads = Vec::new();
        for (start, end) in pattern_scan::ranges(scan_from, scan_to, args.parallel)? {
            let pattern = pattern.clone();
            threads.push(thread::spawn(move || -> io::Result<()> {
                let mut file = File::open(format!("/proc/{}/mem", pid))?;
                pattern_scan::scan_range(
                    &mut file,
                    start,
                    end,
                    scan_to,
                    &pattern,
                    args.buffer,
                    |offset, bytes| println!("Offset: {} \n{:?}", offset, bytes.hex_dump()),
                )
            }));
        }
        for worker in threads {
            worker.join().map_err(|_| "scan worker panicked")??;
        }
    } else {
        watch_memory_offset(pid, args.watch);
    }
    Ok(())
}
