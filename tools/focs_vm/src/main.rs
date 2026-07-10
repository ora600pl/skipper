use clap::Parser;
use patternscan::scan;
use pretty_hex::*;
use proc_maps::{get_process_maps, Pid};
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::Cursor;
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

fn scan_memory(pid: u64, scan_from: u64, scan_to: u64, pattern: String, buffer_to_print: usize) {
    print!(
        "Scanning memory from {} to {} in a separate thread\n",
        scan_from, scan_to
    );

    let fname = format!("/proc/{}/mem", pid); //memory file
    let mut f = File::open(fname).unwrap();

    let mut position = scan_from;
    while position < scan_to {
        f.seek(SeekFrom::Start(position)).unwrap();
        let mut buffer = [0; 1_048_576]; //1M buffer
        f.read(&mut buffer).unwrap();
        let positions = scan(Cursor::new(buffer), &pattern).unwrap();
        if positions.len() > 0 {
            println!("\nFound {} positions in a chunk", positions.len());
            for p in positions {
                let start = p as usize;
                let end = std::cmp::min(start + buffer_to_print, buffer.len());
                println!("Offset: {} \n", p + position as usize);
                println!("{:?}\n\t", buffer[start..end].hex_dump());
            }
        }
        position += 1_048_576;
        print!(
            "\rScanned: {} %",
            ((position - scan_from) as f64 / (scan_to - scan_from) as f64 * 100 as f64) as u8
        );
    }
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

        let chunk = mem_size / args.parallel;
        let mut scan_from_chunk = scan_from;
        let mut threads: Vec<thread::JoinHandle<_>> = Vec::new();

        while scan_from_chunk < scan_to {
            let mut scan_to_chunk = scan_from_chunk + chunk;
            if scan_to_chunk > scan_to {
                scan_to_chunk = scan_to;
            }
            let t = thread::Builder::new().stack_size(32 * 1024 * 1024);
            let p = pattern.clone();
            threads.push(
                t.spawn(move || {
                    scan_memory(pid, scan_from_chunk, scan_to_chunk, p, args.buffer);
                })
                .unwrap(),
            );
            scan_from_chunk += chunk;
        }

        for t in threads {
            t.join().unwrap();
        }
    } else {
        watch_memory_offset(pid, args.watch);
    }
    Ok(())
}
