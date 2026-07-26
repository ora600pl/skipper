# rico3

`rico3` recovers Oracle data blocks from datafiles or from an Oracle process
memory map.  It recognizes 8 KiB KTB data blocks and can decode both ordinary
heap tables and the segment layouts used by clusters and indexes.

## Supported blocks

The block decoder (`src/oracle_block.rs`) supports:

- heap table rows (`0x2c`), cluster member rows (`0x6c`) and cluster keys
  (`0xac`), including KTB header extensions;
- B-tree index leaf blocks (including signed `kd_off` values, entries stored
  in FEO gaps, non-unique ROWIDs, IOT-top rows, and raw/special leaf entries);
- B-tree index branch blocks, including separator columns and child DBAs.

Index directory pointers are physical signed 16-bit offsets.  Negative
sentinels and directory-control pointers are ignored when building the logical
record list, while records found in FEO gaps are retained.  Index branch
records are decoded for inspection but are not written as user rows.

## Build and run

Rust 2021 and Cargo are required:

```bash
cargo build --release
cargo test
```

The command-line interface reads a JSON parameter file (default:
`params.json`):

```bash
rico3 --param-file params.json --parallel 4
```

`--manual-string <hex>` only decodes one hexadecimal value with the Oracle
type recognizer and does not read a datafile.

## Parameter file actions

```json
{
  "action": "extract data from file",
  "workdir": "/tmp/rico3",
  "data_files": ["73297.dat"]
}
```

Available actions are:

- `consolidate objects` — scan each datafile and copy recognized table,
  cluster, and index blocks into `<object_id>.dat` files;
- `extract data from file` — decode recognized blocks and append recovered
  values to `<object_id>.csv` (one pipe-delimited row per record);
- `consolidate objects from memory` — scan a process mapping selected by PID
  and mapping size, producing the same `.dat` files;
- `visualize buffers` — inspect buffer-header addresses listed in a text file.

The extraction action treats `NULL` column markers as `NULL` and applies the
existing Oracle type recognizer to non-null values.  A diagnostic log is
written to `<workdir>/rico3.log`; malformed blocks are reported there and do
not abort the complete scan.

`data_files` entries for `extract data from file` are resolved relative to
`workdir`, matching the existing recovery workflow.  The work directory must
already exist and be writable.

## Recovery notes

Work on copies of Oracle datafiles and database memory.  This tool performs
raw block recovery; it does not reconstruct dictionary metadata, undo/redo, or
segment allocation state.  Recovered values are best-effort and should be
validated against the database schema and independent backups.

The original project background is documented at:
<https://blog.ora-600.pl/2023/09/04/last-resort-data-recovery/>.
