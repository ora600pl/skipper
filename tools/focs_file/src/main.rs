use clap::Parser;
#[path = "../../common/pattern_scan.rs"]
mod pattern_scan;
use pretty_hex::*;
use std::fs;
use std::fs::File;
use std::thread;

/// Tool for finding patterns in memory
#[derive(Parser, Debug)]
#[clap(author, version, about, long_about = None)]
struct Args {
    ///PID of the process to scan
    #[clap(short, long)]
    file_name: String,

    ////HEX pattern to search for
    #[clap(default_value = "FF", short, long)]
    hex_pattern: String,

    ///Parallel degree
    #[clap(default_value_t = 4, short = 'P', long)]
    parallel: u64,

    ///Size of a buffer to print
    #[clap(default_value_t = 256, short, long)]
    buffer: usize,

    ///STRING pattern in hex to search for
    #[clap(default_value = "0xFF", short, long)]
    string_pattern: String,
}

fn hexlify(p: String) -> String {
    let buffer = p.as_bytes();
    let mut hex_pattern: String = String::new();
    for b in buffer {
        hex_pattern = format!("{} {:02x}", hex_pattern, b);
    }
    hex_pattern
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let pattern = if args.string_pattern != "0xFF" {
        hexlify(args.string_pattern)
    } else {
        args.hex_pattern
    };
    let file_size = fs::metadata(&args.file_name)?.len();
    let mut threads = Vec::new();
    for (start, end) in pattern_scan::ranges(0, file_size, args.parallel)? {
        let pattern = pattern.clone();
        let name = args.file_name.clone();
        threads.push(thread::spawn(move || -> std::io::Result<()> {
            let mut file = File::open(name)?;
            pattern_scan::scan_range(
                &mut file,
                start,
                end,
                file_size,
                &pattern,
                args.buffer,
                |offset, bytes| println!("Offset: {} \n{:?}", offset, bytes.hex_dump()),
            )
        }));
    }
    for worker in threads {
        worker.join().map_err(|_| "scan worker panicked")??;
    }
    Ok(())
}
