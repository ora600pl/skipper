# rico3

`rico3` recovers Oracle data blocks from datafiles or from an Oracle process
memory map.  It recognizes 8 KiB KTB data blocks and can decode both ordinary
heap tables and the segment layouts used by clusters and indexes. It also recovers
PL/SQL source row images from copied Oracle redo and archived logs, including
the version overwritten by an accidental `CREATE OR REPLACE PACKAGE BODY`.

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
- `visualize buffers` — inspect buffer-header addresses listed in a text file;
- `recover plsql from redo` — recover old/new `SYS.SOURCE$` row images from
  copied redo/archivelog files, grouped by object, container and transaction.

The extraction action treats `NULL` column markers as `NULL` and applies the
existing Oracle type recognizer to non-null values.  A diagnostic log is
written to `<workdir>/rico3.log`; malformed blocks are reported there and do
not abort the complete scan.

`data_files` entries for `extract data from file` are resolved relative to
`workdir`, matching the existing recovery workflow.  The work directory must
already exist and be writable.

## Recover an overwritten PL/SQL package

RICO3 reads `SYS.SOURCE$` before-images from undo stored in redo (`OP:5.1`) and
new source rows from redo (`OP:11.2` / `OP:11.11`). The archive containing the
original creation is not required when the overwrite log contains the old rows.
The recovery action runs offline: it does not connect to Oracle, execute SQL,
compile the package, or write to input files.

### 1. Find the identifiers in the correct PDB

Using an existing connection to the PDB containing the package, run these
read-only queries (replace the example owner and package name):

```sql
select sys_context('USERENV', 'CON_NAME') as con_name,
       sys_context('USERENV', 'CON_ID') as con_id
from dual;

select object_id, data_object_id
from dba_objects
where owner = 'SYS' and object_name = 'SOURCE$' and object_type = 'TABLE';

select owner, object_name, object_type, object_id, status, last_ddl_time
from dba_objects
where owner = 'VOODOO' and object_name = 'CHR_AGENT_PKG'
  and object_type in ('PACKAGE', 'PACKAGE BODY');
```

The `SOURCE$` identifiers are **not** the package identifiers. Specification and
body have different `OBJECT_ID` values. For an overwritten body, use the
`PACKAGE BODY` identifier in `object_ids`. Do not assume `SOURCE$` is always
`301:301` or that the same identifiers apply in the root container and its PDBs.

To locate logs covering the incident, query their time ranges:

```sql
select thread#, sequence#, first_time, next_time, name
from v$archived_log
where name is not null and deleted = 'NO'
order by thread#, sequence#;

select l.group#, l.thread#, l.sequence#, l.status, l.first_time, f.member
from v$log l join v$logfile f on f.group# = l.group#
order by l.group#;
```

A recent overwrite may still be in a **current online redo log**, not in an
archivelog. Work on copies of the relevant files. Do not force a log switch,
checkpoint, or archive operation when the recovery must be read-only. An OS copy
of a changing online log is not an atomic database snapshot; inspect the parser's
integrity diagnostics and retain the original evidence.

### 2. Configure and run recovery

Create `recover-package.json`. These identifiers are from the bundled laboratory
fixture; replace them with your query results. Input paths and `output_dir` are
resolved relative to the existing `workdir` unless absolute paths are supplied.

```json
{
  "action": "recover plsql from redo",
  "workdir": "/srv/recovery",
  "data_files": ["input/redo03.log"],
  "redo": {
    "source_object_id": 377,
    "source_data_object_id": 377,
    "container_id": 3,
    "object_ids": [76251],
    "output_dir": "package-attempt-01",
    "max_images": 1000000
  }
}
```

```bash
./target/release/rico3 --param-file /srv/recovery/recover-package.json
```

For several archived logs, use an explicit list in the same parameter file:

```json
"data_files": ["input/archive_001.arc", "input/archive_002.arc"]
```

Use logs from **one database, RESETLOGS incarnation and redo thread per run**.
DBID is checked across inputs; RESETLOGS/thread identity and missing archive
sequences are not verified. RICO3 removes duplicate events from overlapping copies.

Optional `start_scn` and `end_scn` in `redo` select an inclusive range of vector
SCNs. A narrow range can omit part of a compilation. Omitting `object_ids`, or
using `[]`, discovers all source objects in the selected container; this is useful
when DROP/recreate changed the package identifier. Inspect first-line images to
identify candidates. RICO3 does not infer the owner from a name inside source text.
The scanner is sequential; `--parallel` applies to the existing datafile actions.

### 3. Inspect the result and save a text file

The new output directory contains:

| File | Contents |
| --- | --- |
| `images.jsonl` | Line images with OBJ#, CON_ID, XID, SCN, SubSCN, RBA, direction and exact source bytes in hex; UTF-8 text when valid. |
| `report.json` | Candidate versions, source filenames, missing line ranges, conflicts, duplicate counts and scan diagnostics. |
| `con<id>_obj<id>_<xid>_before.source` | Candidate source before deletion/overwrite. |
| `con<id>_obj<id>_<xid>_after.source` | Candidate newly inserted source. |

Choose the candidate in `report.json`, then copy its `.source` file to the desired
text filename. For the bundled laboratory example:

```bash
cp plsql-recovery-demo/con3_obj76251_01000e00aa050000_before.source \
   CHR_AGENT_PKG.recovered-body.txt
```

Source bytes, whitespace and original database encoding are preserved. RICO3
does not add `CREATE OR REPLACE`, a schema qualifier, a slash, or missing lines.
Different objects, containers, XIDs and before/after directions remain separate.
A gap or conflicting value for a line prevents assembly of that candidate;
individual images remain available in JSONL.

`contiguous_candidate_tail_unverified` means lines start at 1 with no internal
gaps; it does **not** prove the last line was recovered. Check the package ending,
compare with independent source evidence and, where available, compare the
`after` image byte-for-byte with current `DBA_SOURCE`. COMMIT, ROLLBACK and savepoint
state are not evaluated, so candidates are forensic images rather than a certified
history of committed DDL. Review the code before any separately authorized restore.

Exit status 0 means matching images were found without detected scan problems.
Exit status 1 means an error, no matches, or a partial scan/unsupported operation.
A partial scan can still save useful candidates: inspect `scan_incomplete`,
`scans[].issues` and `warnings` in `report.json`. An existing output directory is
never overwritten; use a new `output_dir` for each attempt.

### Reproduce the included recovery test

Run from the repository root, with `plsql-recovery-demo` not already present:

```bash
cargo test
cargo run --release -- --param-file examples/recover-plsql-lab.json
cmp tests/fixtures/plsql_redo/original.source \
    plsql-recovery-demo/con3_obj76251_01000e00aa050000_before.source
```

The fixture is a real Oracle 19.32 archive containing only the overwrite. RICO3
recovers all 16 original lines (1,071 bytes), including Polish characters and a
line spanning redo blocks; the old body was independently compared and recompiled
successfully in the dedicated laboratory.

A separate Oracle 23.9 recovery restored a 387-line body (21,723 bytes) after it
was truncated to 203 lines. The recovered `after` image matched current
`DBA_SOURCE` exactly. That whole-log scan reported unsupported records, and the
recovered code was not compiled or executed. This is evidence for that specific
case, not a claim of complete 23ai/26ai format support. The private source and
incident redo files are not included in this repository.

The supported path covers conventional complete SOURCE$ rows. Sparse UPDATE,
chained/migrated rows, compressed/encrypted redo and records spanning separate
input files are not reconstructed. Wrapped PL/SQL stays wrapped. Full workflow
and format limits are documented in [PL/SQL redo recovery](docs/plsql-redo-recovery.md)
(Polish), with evidence in [validation results](docs/plsql-redo-validation.md).

## Recovery notes

Work on copies of Oracle datafiles and database memory. The datafile/memory
actions perform raw block recovery without reconstructing dictionary metadata or
segment allocation state. The separate PL/SQL redo action extracts forensic source
row images; it is not a general database media-recovery or committed-history
engine. Recovered values are best-effort and should be validated against the
database schema and independent backups.

The original project background is documented at:
<https://blog.ora-600.pl/2023/09/04/last-resort-data-recovery/>.
