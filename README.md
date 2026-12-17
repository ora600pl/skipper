# Skipper

Skipper is a lightweight Model Context Protocol (MCP) server for Oracle Database
diagnostics. It can query Oracle fixed views, run read-only SQL, search files or
an Oracle SGA for byte patterns, recover supported Oracle blocks with RICO3,
infer the layout of X$ structures, execute explicit SYSDBA actions, use ORADEBUG,
trace Oracle C functions with GDB, and compare ELF builds and incident stacks offline.

The MCP server is written entirely with the Python standard library. File and
memory scanning and RICO3 recovery are performed by bundled utilities built from
Rust source.

> [!WARNING]
> Skipper is a privileged diagnostic tool. It can connect locally as SYSDBA,
> inspect process memory, and attach a debugger to Oracle processes. Install it
> only on an authorized diagnostic or laboratory system, restrict network access,
> and never expose its HTTP port directly to the Internet.

## Platform and dependencies

The deployment procedure below targets Oracle Linux 8.9 on AArch64, with Oracle
Database running as user `oracle` and group `oinstall`. It uses:

| Dependency | Required for | Notes |
| --- | --- | --- |
| Python 3.12 | MCP server and tests | No third-party Python packages, `pip`, or virtual environment are required. |
| A local Oracle Database installation | Oracle diagnostic tools | The service account must be able to use local OS authentication. |
| SQL*Plus | All `oracle_*` SQL tools | Normally found at `$ORACLE_HOME/bin/sqlplus`. |
| Rust toolchain and Cargo | Building `focs_vm`, `focs_file`, and `rico3` | Only required when building or updating the native tools. |
| GCC/linker | Building the Rust tools | Installed from the Oracle Linux development packages. |
| Linux `/proc` access | Process and SGA discovery | Required by the memory-related tools. |
| `sudo` | Privileged memory scans and debugging | Required only when the service user cannot access the target process directly. |
| GDB | `oracle_debug_*` tools | Optional unless C-function tracing is needed. |
| GNU `grep` and `addr2line` | ELF diagnostics | Regex filtering uses `/usr/bin/grep`. Optional source lines use `/usr/bin/addr2line` from binutils. |
| GNU `strings` and `grep` | Long fixed-view fallback | `strings` is supplied by `binutils`; this fallback runs only for truncated view definitions. |
| Git and curl | Installation | Used to clone the repository and install Rust. |

Python 3.12 is used explicitly throughout this guide. On Oracle Linux 8,
`python3` may still resolve to Python 3.6, so do not assume it selects the desired
interpreter.

## Step-by-step installation

The commands in this section assume that the final installation directory is
`/home/oracle/skipper`.

### 1. Install system packages

Run the following as the `oracle` user with access to `sudo`:

```bash
sudo dnf install -y git curl gcc python3.12 binutils grep sudo
```

Install GDB as well if the `oracle_debug_*` tools will be used:

```bash
sudo dnf install -y gdb
```

Confirm the Python version:

```bash
/usr/bin/python3.12 --version
```

### 2. Clone the repository

```bash
cd /home/oracle
git clone https://github.com/ora600pl/skipper.git
cd /home/oracle/skipper
```

If GitHub SSH access is already configured, the SSH URL can be used instead:

```bash
git clone git@github.com:ora600pl/skipper.git
```

### 3. Install Rust

Install Rust for the `oracle` account, because that account builds and runs the
project:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh
sh /tmp/rustup-init.sh -y --profile minimal
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

### 4. Build the native tools

Build release binaries using the committed dependency lock files:

```bash
cd /home/oracle/skipper
cargo build --locked --manifest-path tools/focs_vm/Cargo.toml --release
cargo build --locked --manifest-path tools/focs_file/Cargo.toml --release
cargo build --locked --manifest-path tools/rico3/Cargo.toml --release
test -x tools/focs_vm/target/release/focs_vm
test -x tools/focs_file/target/release/focs_file
test -x tools/rico3/target/release/rico3
```

The resulting executables are:

```text
/home/oracle/skipper/tools/focs_vm/target/release/focs_vm
/home/oracle/skipper/tools/focs_file/target/release/focs_file
/home/oracle/skipper/tools/rico3/target/release/rico3
```

Skipper finds these paths automatically. Use `FOCS_VM_BIN`, `FOCS_FILE_BIN`, or
`RICO3_BIN` only when a binary is installed elsewhere.

### 5. Run the test suite

The launcher adds `src/` to the Python module path, but the test runner needs an
explicit `PYTHONPATH`:

```bash
cd /home/oracle/skipper
PYTHONPATH=src /usr/bin/python3.12 -m unittest discover -s tests -v
/usr/bin/python3.12 -m unittest discover -s tools/rico2 -p 'test_*.py' -v
/usr/bin/python3.12 bin/skipper-mcp --version
/usr/bin/python3.12 bin/skipper-mcp --help
```

### 6. Provide the password dictionary manually

The production password dictionary is deliberately not included in the
repository. Provide it manually as this exact file:

```text
/home/oracle/skipper/dict.txt
```

The file must be named `dict.txt`, live in the Skipper repository root,
and contain one password candidate per UTF-8 line. It is ignored by Git so that
a locally maintained dictionary is not committed accidentally.

A small example dictionary is currently included at:

```text
/home/oracle/skipper/data/dict.example.txt
```

It contains only `test`, `hr`, `dupa`, `abc123`, `oracle`, `Oracle+`, and
`Oracle+1`. If `/home/oracle/skipper/dict.txt` is not supplied, the
`oracle_password_check` tool automatically uses **only this example file**. A
no-match result from that fallback therefore does not mean that a password is
strong.

For a minimal local dictionary based on the example, copy it manually and then
extend it:

```bash
cd /home/oracle/skipper
cp data/dict.example.txt dict.txt
chmod 0600 dict.txt
```

### 7. Configure the Oracle environment

The service does not read the `oracle` user's shell profile. Copy the supplied
environment file and edit it for the local instance:

```bash
sudo install -m 0644 deploy/skipper-mcp.env.example /etc/sysconfig/skipper-mcp
sudo vi /etc/sysconfig/skipper-mcp
```

Example:

```ini
ORACLE_SID=rick
ORACLE_BASE=/u01/app/oracle
ORACLE_HOME=/u01/app/oracle/product/19.19/dbhome_1
PATH=/u01/app/oracle/product/19.19/dbhome_1/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
```

Verify local OS authentication as the same user that will run Skipper:

```bash
echo 'select instance_name, status from v$instance; exit' | "$ORACLE_HOME/bin/sqlplus" -s / as sysdba
```

The service account must belong to the Oracle OS groups that permit
`sqlplus / as sysdba`.

### 8. Grant narrowly scoped process-memory access

The supplied systemd unit sets `SKIPPER_FOCS_USE_SUDO=true`, causing memory scans
to run through non-interactive `sudo -n`. Grant access only to the scanner rather
than using `NOPASSWD: ALL`:

```bash
printf '%s\n' 'oracle ALL=(root) NOPASSWD: /home/oracle/skipper/tools/focs_vm/target/release/focs_vm, /home/oracle/skipper/tools/rico3/target/release/rico3' \
  | sudo tee /etc/sudoers.d/skipper-mcp >/dev/null
sudo chmod 0440 /etc/sudoers.d/skipper-mcp
sudo visudo -cf /etc/sudoers.d/skipper-mcp
sudo -n /home/oracle/skipper/tools/focs_vm/target/release/focs_vm --help >/dev/null
sudo -n /home/oracle/skipper/tools/rico3/target/release/rico3 --help >/dev/null
```

To use the GDB tools through `sudo`, add `/usr/bin/gdb` to the same rule:

```sudoers
oracle ALL=(root) NOPASSWD: /home/oracle/skipper/tools/focs_vm/target/release/focs_vm, /home/oracle/skipper/tools/rico3/target/release/rico3, /usr/bin/gdb
```

Then add this line to `/etc/sysconfig/skipper-mcp`:

```ini
SKIPPER_GDB_USE_SUDO=true
```

Process tracing may also be restricted by Linux ptrace policy or service
hardening. Keep these permissions limited to a controlled host.

### 9. Install and start the systemd service

The included unit expects `/home/oracle/skipper`, user `oracle`, group `oinstall`,
Python 3.12, and TCP port 6751:

```bash
cd /home/oracle/skipper
sudo install -m 0644 deploy/skipper-mcp.service /etc/systemd/system/skipper-mcp.service
sudo systemctl daemon-reload
sudo systemctl enable --now skipper-mcp.service
sudo systemctl status skipper-mcp.service --no-pager -l
```

Check the health endpoint and recent logs:

```bash
curl --fail http://127.0.0.1:6751/health
sudo journalctl -u skipper-mcp.service -n 100 --no-pager
```

Expected health response:

```json
{"status":"ok","server":"skipper"}
```

The MCP endpoint is now available at `http://HOST:6751/mcp`.

## Running without systemd

For a foreground HTTP server:

```bash
cd /home/oracle/skipper
export ORACLE_SID=rick
export ORACLE_HOME=/u01/app/oracle/product/19.19/dbhome_1
export PATH="$ORACLE_HOME/bin:$PATH"
/usr/bin/python3.12 bin/skipper-mcp --bind 127.0.0.1 --port 6751
```

For MCP over standard input/output:

```bash
/usr/bin/python3.12 /home/oracle/skipper/bin/skipper-mcp --stdio
```

## Connecting an MCP client

For an HTTP-capable MCP client, use:

```json
{
  "mcpServers": {
    "skipper": {
      "url": "http://192.168.181.136:6751/mcp"
    }
  }
}
```

For a client that launches a local stdio server, use the equivalent of:

```json
{
  "mcpServers": {
    "skipper": {
      "command": "/usr/bin/python3.12",
      "args": [
        "/home/oracle/skipper/bin/skipper-mcp",
        "--stdio"
      ],
      "env": {
        "ORACLE_SID": "rick",
        "ORACLE_HOME": "/u01/app/oracle/product/19.19/dbhome_1"
      }
    }
  }
}
```

Client configuration formats differ, so adapt the outer JSON structure to the
client while keeping the command, URL, and environment values.

### Verify the HTTP API manually

Initialize the MCP connection:

```bash
curl -sS http://127.0.0.1:6751/mcp \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"manual-test","version":"1.0"}}}'
```

List the registered tools:

```bash
curl -sS http://127.0.0.1:6751/mcp \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

Call a tool:

```bash
curl -sS http://127.0.0.1:6751/mcp \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"oracle_select","arguments":{"query":"select instance_name, status from v$instance"}}}'
```

## Using the tools

The MCP `tools/list` response is the authoritative description of every argument.
See the [verified upstream revisions and CLI coverage](tools/UPSTREAM.md).
Both `focs_file` and `focs_vm` take a UTF-8 or hex `pattern` and a preview size
in bytes. Set `buffer` to 0 for offsets without file or memory contents.
FOCS_VM also provides a time-bounded byte-change watch for an Oracle SGA range.

### Compare Oracle ELF builds and diagnose error stacks

Skipper 0.4.0 adds six read-only tools. Each returns JSON in MCP text content.
The optional `file` is an absolute **server-side** path. It defaults to
`ORACLE_BIN`, then `$ORACLE_HOME/bin/oracle`. The tools inspect files offline
without executing the target, attaching to a process or connecting to Oracle.

| Tool | Example arguments | Result |
| --- | --- | --- |
| `elf_info` | `{}` | SHA-256, GNU Build ID, architecture, ABI, interpreter, compiler comments, dependencies, debug sections and symbol counts |
| `elf_sections` | `{"limit":20}` | Section type, flags, alignment, declared size, file bytes and allocated bytes. NOBITS occupies zero file bytes. |
| `elf_symbols` | `{"prefix":"kks","type":"FUNC","min_size":64}` | Named symbols in name order with type, binding, section and declared byte size |
| `elf_hardening_report` | `{"approved_paths":["$ORIGIN/lib"]}` | Static protection declarations, imported-name evidence and optional baseline checks |
| `oracle_elf_compare` | `{"other_file":"/opt/other-home/bin/oracle","prefix":"kks"}` | Differences in metadata, protection declarations, dependencies, sections and defined function names or sizes |
| `oracle_errorstack_analyze` | `{"trace_file":"/var/tmp/incident.trc"}` | ORA-00600/07445 stack frames and per-build symbol matches, grouped across inputs |

For sections, symbols and the comparison's `function_changes`, pass the returned
`next_offset` as `offset` until it is null. Offsets count rows from zero. The
default page is 50 rows, maximum 200. Symbol filters combine by AND. Use `name`
for an exact match, `prefix`, a POSIX extended `regex` (C locale, 128 characters,
five seconds), `type`, `min_size` or `max_size`. The index prefers SYMTAB and
falls back to DYNSYM. A stripped binary may expose only dynamic names.

The SHA-256 covers the entire file. Build IDs and comments are optional. The
server retains two SHA-256-keyed indexes in memory. It hashes each open file
before reuse and checks for replacement or modification. Input limits include 2 GiB
per ELF, 1 million symbol entries, 64 MiB per metadata read and 192 MiB of
metadata reads per index. Only two requests can run these tools concurrently.

#### Interpret the reports

- `elf_hardening_report` covers PIE, GNU_STACK execution, RELRO, immediate
  binding, the count of writable/executable LOAD segments, GNU properties,
  RPATH and RUNPATH. Stack protector and fortification imports are evidence
  only. `UNKNOWN` means insufficient information. Runtime enforcement and
  function coverage require separate evidence. Supply a trusted
  `expected_sha256` for integrity comparison. `approved_paths` compares each
  declared search directory literally, without expanding loader variables.
- `oracle_elf_compare` uses `file` as the baseline and `other_file` as the
  second build. `prefix` filters function statistics and changes, leaving
  the file-level comparison intact. Per-name size lists preserve duplicate
  definitions. Declared sizes can overlap. Equal sizes do not prove equal
  code. Check architecture and symbol-table coverage before interpreting
  missing names. The report lists up to 100 section changes with a total.
- Optional `before_patches` and `after_patches` each accept a snapshot like
  the example below. Bind each to its independently recorded file digest.
  Use patch IDs from OPatch inventory or DBMS_QOPATCH and the latest
  DBA_REGISTRY_SQLPATCH action per patch for **one** database/container.
  Skipper joins the supplied records by patch ID. An absent SQL action
  alone does not establish that datapatch failed. The digest check catches
  swapped snapshots but cannot authenticate their contents.

```json
{
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "inventory_patch_ids": [101, 102],
  "sqlpatch": [{"patch_id": 101, "action": "APPLY", "status": "SUCCESS"}]
}
```

#### Compare trace samples across builds

Use one `text` (up to 131072 characters), one `trace_file`, or up to eight
entries in `traces`. Each entry can select the ELF from its own Oracle home.
For example, these synthetic samples share an ordered stack signature.

```json
{
  "traces": [
    {"text": "ORA-00600\n----- Short Stack Dump -----\nkksLoadChild()+1"},
    {"file": "/opt/other-home/bin/oracle", "text": "ORA-00600\n----- Call Stack Trace -----\nkksLoadChild()+2"}
  ]
}
```

Each input examines the first recognized call stack or short stack, up to 128
frames. The ORA-07445 exception function is a fallback. File windows start at
`trace_offset` in bytes and cover up to 2 MiB. `next_trace_offset` indicates
more input. Choose a window containing the stack header for a complete match.
Grouping uses error codes, frame source and ordered names, ignoring offsets
and build IDs. Shared signatures do not establish the same root cause.
Resolution uses the selected ELF only. Ambiguous and missing symbols stay
explicit. Source lines require matching embedded DWARF line data and a
successful local addr2line lookup. Raw trace and SQL text are omitted.

On the Linux service host, verify the six tools over HTTP with
`python3.12 scripts/smoke_elf.py --other-file /opt/other-home/bin/oracle`.
Omit `--other-file` for a self-comparison. The smoke check expects an Oracle
binary with a GNU Build ID and a visible `kksLoadChild` function.

### Inspect and edit Oracle blocks with RICO2

Call `rico2` with a RICO2 listfile and either one command or an ordered command
array. Every command in an array runs in the same isolated session, so location,
offset, edit mode, the current block buffer, and its undo snapshot are preserved:

```json
{
  "listfile": "/home/oracle/rico2-listfile.txt",
  "commands": [
    "set dba 7,120",
    "show",
    "map",
    "print kdbh",
    "print *kdbr[0]",
    "examine /rncc",
    "verify"
  ]
}
```

The adapter accepts the complete interactive command set: `INFO`, `SHOW`,
`SET`, `DUMP`/`D`, `MAP`, `PRINT`/`P`, `EXAMINE`/`X`, `FIND`, `SELECT`,
`MODIFY`/`ASSIGN`, `SUM`/`CHECKSUM`, `VERIFY`, `COPY`, `UNDO`,
`REVERT`/`DUPA`, `SAVE`, `HELP`, and `EXIT`/`QUIT`. See
[`tools/rico2/README.md`](tools/rico2/README.md) for syntax and block structure
details.

`MODIFY`, `ASSIGN`, and column assignments such as `SET *kdbr[0].col1="text"`
require `"confirm_modifications": true`; for byte patches this replaces the
interactive `Y/N` prompt. Commands that immediately write a data file (`SAVE`,
`COPY`, `REVERT`, and `DUPA`) additionally require
`"allow_disk_writes": true`. RICO2 still requires `SET MODE EDIT` where the
underlying command requires it. Both confirmations default to false.

```json
{
  "listfile": "/home/oracle/rico2-listfile.txt",
  "commands": [
    "set dba 7,120",
    "set offset 100",
    "modify -h deadbeef",
    "set mode edit",
    "sum apply",
    "verify",
    "save"
  ],
  "confirm_modifications": true,
  "allow_disk_writes": true
}
```

RICO2 writes raw Oracle data-file blocks and does not coordinate with a running
database. Use write commands only on verified backups or isolated laboratory
copies. A fresh RICO2 session is created for every MCP call; put dependent
commands in one array.

The following named tools expose common workflows with typed arguments:

| Tool | Purpose |
|---|---|
| `rico2_inspect_block` | Map and verify a block; inspect headers, row slots, physical `kd_off` slots, or logical `index_entries` |
| `rico2_read_row` | Decode a zero-based heap/cluster `row_slot`; optionally supply `column_types`, e.g. `ncc` for NUMBER/text/text |
| `rico2_select_rows` | Match a zero-based `column` using `value` and `value_type` (`c`, `n`, `t`); optionally filter by zero-based `table_number` from `kdbt` |
| `rico2_set_column` | Resize one heap/cluster member column, update the checksum, verify and optionally save/reload |

All four take `listfile`, `file_id`, and `block_id`. For example, call
`rico2_set_column` on an offline copy of the bundled `HR.EMPLOYEES2` fixture:

```json
{
  "listfile": "/var/tmp/employee-copy/listfile.txt",
  "file_id": 12,
  "block_id": 45699,
  "row_slot": 0,
  "column": 1,
  "string_value": "XXXX",
  "dry_run": true
}
```

Use exactly one of `string_value` (UTF-8), `hex_value` (raw column bytes), or
`set_null=true`. Empty text/hex has Oracle empty-string/NULL semantics. The default
`dry_run=true` edits only the session buffer. After reviewing that result, repeat
with `dry_run=false` to save and reload the copy. The named tool selects edit mode
and handles the command-level confirmations internally. It stops on command or
verification failures before subsequent commands, including `SAVE`.

`force=true` explicitly skips ITL/row-lock checks; structural checks remain active.
Cluster-key edits, row migration, absent columns, and insufficient space are
rejected. Coordinates are specific to the lab fixture. The tool neither creates a
backup nor coordinates raw writes with a running database.

The generic `rico2` interface also accepts `SET MODE EDIT FORCE`,
`SELECT TABLE n WHERE colN=c|n|t:value`, `PRINT index_entries`, and
`PRINT *index_entry[n]`. `PRINT` and bare `EXAMINE /r` infer values heuristically;
use explicit decoders where column types are known. Generic `VERIFY` is diagnostic by
default. Set `strict_verify` to true to reparse the block and stop the batch
on a failed check. The named workflows already use strict verification.
`rico2_inspect_block` accepts individual directory slots such as `kdbr[0]` and
`kd_off[0]` as well as their dereferenced forms.
See [the vendored revision and local integration changes](tools/rico2/UPSTREAM.md).
Restart the server and reconnect the MCP client after installing the changes.

### Recover PL/SQL source images from copied redo

The `rico3` action `recover_plsql_from_redo` exposes the upstream offline recovery
engine. This example uses identifiers from the bundled laboratory archive:

```json
{
  "action": "recover_plsql_from_redo",
  "workdir": "/var/tmp/recovery",
  "data_files": ["/home/oracle/skipper/tools/rico3/tests/fixtures/plsql_redo/overwrite.arc"],
  "redo": {
    "source_object_id": 377,
    "source_data_object_id": 377,
    "container_id": 3,
    "object_ids": [76251],
    "output_dir": "plsql-recovery"
  },
  "allow_disk_writes": true
}
```

`workdir` must already exist. `output_dir` is a new directory name within it;
existing output is rejected. Optional `start_scn` and `end_scn` are inclusive;
`max_images` defaults to 1,000,000. The tool produces `report.json`, `images.jsonl`
and source candidates, without connecting to Oracle or executing recovered code.
Use input copies from one database, RESETLOGS incarnation and redo thread per run.
Images do not establish commit status or prove that the source tail is complete.
Review the report before using a recovered candidate. See the
[vendor documentation](tools/rico3/README.md) for format support and limitations.

### Recover Oracle blocks with RICO3

The `rico3` adapter exposes all six actions of the bundled recovery engine. To scan
one or more datafiles and append recognized blocks to per-object `.dat` files:

```json
{
  "action": "consolidate_objects_from_files",
  "workdir": "/tmp/rico3-recovery",
  "data_files": ["/backup/users01.dbf"],
  "parallel": 4,
  "allow_disk_writes": true
}
```

To decode consolidated object files into pipe-delimited CSV, place the `.dat`
files in `workdir` and pass their relative names:

```json
{
  "action": "extract_data_from_files",
  "workdir": "/tmp/rico3-recovery",
  "data_files": ["18.dat"],
  "allow_disk_writes": true
}
```

RICO3 can also consolidate blocks from the SysV memory segment mapped by an
Oracle process:

```json
{
  "action": "consolidate_objects_from_memory",
  "workdir": "/tmp/rico3-memory",
  "pid": 2374,
  "memory_size": "6G",
  "parallel": 4,
  "allow_disk_writes": true
}
```

As with `focs_vm`, omitting `memory_size` selects the largest mapped SysV
segment, while a human-readable target is resolved to its actual mapping size.
Process-memory and buffer-visualization actions honor
`SKIPPER_RICO3_USE_SUDO`. Consolidation and extraction append to existing
artifacts, so use a new or intentionally selected recovery directory to avoid
duplicate rows and blocks.

The remaining actions are `visualize_buffers`, which takes `addresses_file`,
`object_id`, and `pid`, and `decode_value`, which takes `value_hex`. For example:

```json
{"action": "decode_value", "value_hex": "c1 2b"}
```

For the five native JSON actions you can also give `rico3` a parameter file.

```json
{"param_file": "/srv/recovery/params.json", "allow_disk_writes": true}
```

The server reads up to 1 MiB and checks `action`, `workdir`, `data_files` and
the optional `redo` object before starting RICO3. Supply one of `param_file`
and inline `action`. Only the MCP request can set write consent, parallelism,
timeout and output limits. A relative work directory is resolved from the
parameter file's directory. Extraction and redo inputs resolve from the work
directory. Other relative file paths resolve from the parameter file's
directory. Extraction inputs must remain inside the work directory.

### Find changes in redo and archived logs

Call `oracle_redo_changes` with one stable redo/archived-log file or an ordered
array and the exact `OBJECT_ID:DATA_OBJECT_ID` incarnation to inspect:

```json
{
  "files": [
    "/u01/app/oracle/fast_recovery_area/RICK/archivelog/2026_07_24/o1_mf_1_456.arc"
  ],
  "object": "74536:74536",
  "dictionary_path": "/home/oracle/dictionaries/hr_employees.json"
}
```

The optional dictionary uses the JSON format written by the
`oracle-Logminer` project. It gives the adapter column names and physical data
types. A model that obtained metadata separately can instead pass an inline
`columns` array containing `id`, `name`, and `data_type`, plus optional `owner`
and `object_name`. Without either metadata source, the tool still reports
one-based column numbers and attempts a conservative physical-value
interpretation; ambiguous values contain all plausible candidates and their raw
bytes can be requested with `"include_raw": true`.

The result is structured JSON containing:

- matching layer 10/11 change vectors with RBA, SCN, opcode, AFN, DBA,
  container and field lengths;
- decoded conventional heap-table `INSERT`, `DELETE`, `UPDATE`, and
  `OP:11.11` quick multi-row inserts;
- column-level before/after values and supplemental row-locator columns;
- XID plus `COMMITTED`, `ROLLED_BACK`, or `INCOMPLETE` transaction status when
  an `OP:5.4` boundary is present in the supplied files.

For example, the validated HR archive is summarized as:

```json
{
  "operation": "UPDATE",
  "rba": "000001c8.0000002e.0010",
  "transaction": {"status": "COMMITTED", "commit_scn": 100697087},
  "column_changes": [{
    "column_id": 8,
    "column_name": "SALARY",
    "before": {"type": "NUMBER", "value": "768000"},
    "after": {"type": "NUMBER", "value": "384000"}
  }],
  "row_locator": [{
    "column_id": 1,
    "column_name": "EMPLOYEE_ID",
    "value": {"type": "NUMBER", "value": "100"}
  }]
}
```

Use `operations`, `start_scn`, and `end_scn` to narrow a search.
`max_events`, `max_output_bytes`, and `max_file_bytes` bound server resource
usage. The tool memory-maps input files and never modifies them.

This is deliberately not a complete LogMiner replacement. It does not tail
CURRENT redo, assemble SQL, fold savepoint compensation into a net result, or
decode chained rows, `OP:11.12`, LOB payloads, DDL, compression, or encryption.
Make a stable copy before examining an online redo member that LGWR may still
be changing.

### Unwrap Oracle PL/SQL

Call `oracle_plsql_unwrap` with either inline `source` or a `path` to a wrapped
SQL/PLB file:

```json
{
  "path": "/home/oracle/packages/PCK_REPORTING.plb",
  "format": "auto"
}
```

The tool recognizes both Oracle 7/8/9i `9200000` DIANA/IDL serialization and
the Oracle 10g+ Base64/substitution/zlib format. It returns structured JSON with
the detected format, unit metadata, limitations, and complete reconstructed
source in `unwrapped_source`. Multiple package specification/body units in one
file are supported.

For 9i input, `"best_effort": true` allows the renderer to emit explanatory
comments for unsupported DIANA nodes instead of rejecting the unit. The default
strict mode is preferable when the result will be compiled. Reconstructed 9i
source is semantically equivalent but cannot restore original formatting or
comments. The 10g+ decoder similarly cannot restore information discarded by
Oracle's wrapper.

Skipper 0.5.0 integrates PUN 0.2.0. Use only source you are authorized to
inspect. The adapter runs offline and never compiles or executes PL/SQL.
It supports declarations without a CREATE prefix and repairs separators
inserted between 4000-byte export chunks. The default `encoding` of `auto`
tries UTF-8, CP1250 and Latin-1. Set a specific codec to require it.

- `inspect=true` returns metadata only, including the DIANA root, part lengths
  and node histogram for 9i. Inspection excludes renaming and file output.
- `rename` accepts a simple unquoted top-level identifier. References in the
  body still need independent review.
- `output` accepts a plain `.sql` filename with `allow_disk_writes=true`.
  Each request gets a new private directory under `SKIPPER_EXPORT_DIR`
  (default `/tmp/skipper-exports`). The result contains `output.path` and
  the UTF-8 byte count. The caller manages retention of exported source.

```json
{"path": "/srv/source/demo.plb", "inspect": true}
```

```json
{"path": "/srv/source/demo.plb", "rename": "DEMO_COPY", "output": "demo.sql", "allow_disk_writes": true}
```

The adapter enforces `max_input_bytes` and `max_output_bytes`. DIANA sections
are limited to 2 million values each.

### Run a read-only Oracle query

Call `oracle_select` with one `SELECT` statement or a query beginning with
`WITH`:

```json
{
  "query": "select instance_name, status from v$instance"
}
```

The tool connects with `sqlplus / as sysdba` and returns pipe-delimited CSV.
Additional SQL statements and SQL*Plus commands are rejected. The default timeout
is 120 seconds and the default output limit is 1 MiB.

Whenever the query reads `USER$`, the result includes a security follow-up that
encourages the model to call `oracle_password_check` for each non-empty
`SPARE4` value containing an `S:` or `T:` verifier.

### Execute a SYSDBA action

Call `oracle_sysdba_execute` with one SQL or PL/SQL unit:

```json
{
  "statement": "alter system checkpoint"
}
```

The tool always uses local OS authentication with `sqlplus / as sysdba`.
Read-only queries remain the responsibility of `oracle_select`; SQL*Plus
commands and `ORADEBUG` input are rejected by this action tool. Anonymous
PL/SQL and stored PL/SQL definitions are terminated correctly by the adapter,
so the input must not contain a standalone SQL*Plus `/` line.

Successful DML is rolled back by default. Request a durable transaction
explicitly:

```json
{
  "statement": "begin dbms_stats.gather_schema_stats('APP'); end;",
  "commit": true,
  "timeout_seconds": 600
}
```

The `commit` option controls the final SQL*Plus transaction only. Oracle DDL
may commit implicitly before and after execution, so `commit: false` cannot
roll back actions such as `CREATE`, `DROP`, `TRUNCATE`, or many `ALTER`
statements.

### Run ORADEBUG

Call `oracle_oradebug` with one command or an ordered array. All commands in an
array execute in the same SQL*Plus session, which preserves the selected Oracle
process and ORADEBUG state:

```json
{
  "commands": [
    "setmypid",
    "tracefile_name"
  ]
}
```

Command bodies may omit the `oradebug` prefix; the adapter adds it. Newlines
inside a command are rejected, preventing the argument from becoming a general
SQL*Plus command channel. Use a matching cleanup command in a later call only
when it does not depend on state from the original SQL*Plus session. For
session-scoped sequences, include setup, inspection, and cleanup in the same
`commands` array.

### Check an Oracle password verifier against the dictionary

Call `oracle_password_check` with the complete `USER$.SPARE4` value. It may
contain the Oracle 11g `S:` verifier, the Oracle 12c `T:` verifier, or both:

```json
{
  "spare4": "S:9DEA3FA1EDC6087AD05C7E8AE3FD179D4E93CF9BBE12100B315AB84BC247"
}
```

The tool ports the algorithms from `oracle-Password`: salted SHA-1 for `S:` and
PBKDF2-HMAC-SHA512 plus SHA-512 for `T:`. It reports which dictionary file was
used, which verifier versions were checked, how many candidates were checked,
and whether a password was found. It prefers `/home/oracle/skipper/dict.txt`; if
that file is absent, it uses only `/home/oracle/skipper/data/dict.example.txt`.
This is an offline audit of password strength and does not attempt to log in to
the database.

### Find a fixed-view definition

Call `oracle_view_definition`:

```json
{
  "view_name": "GV$SQL"
}
```

If SQL*Plus truncates a long definition, Skipper can search the SQL embedded in
`$ORACLE_HOME/bin/oracle` using `strings` and `grep`. Pass `"fallback": false` to
disable this behavior.

### Search an Oracle SGA

Call `focs_vm` with a process PID and a UTF-8 string:

```json
{
  "pid": 2374,
  "pattern": "select instance_name from v$instance"
}
```

For a byte pattern, use hexadecimal tokens:

```json
{
  "pid": 2374,
  "pattern": "73 65 6c 65 63 74",
  "pattern_type": "hex",
  "memory_size": "6G"
}
```

If `memory_size` is omitted, Skipper selects the largest SysV shared-memory
segment mapped by the process. A human-readable value such as `6G` is matched to
the nearest actual mapped size; a plain integer is treated as an exact byte count.

To observe changes at a known SGA virtual address, call `focs_vm_watch`:

```json
{
  "pid": 4041,
  "address": "0x101000000",
  "length": 8192,
  "duration_seconds": 10,
  "interval_ms": 500,
  "max_events": 32,
  "max_change_bytes": 64
}
```

Each event includes its elapsed time, the number of changed bytes, and the
offset, old hex value and new hex value of each reported byte. `omitted_bytes`
shows when more bytes changed in one sample than `max_change_bytes` allows.
The summary reports the sample count and whether `max_events` ended observation
early. The selected range must fit within one writable SysV mapping of an Oracle
server process. This verifies SGA membership, while identifying a particular
buffer cache or shared pool object still requires Oracle-specific address
evidence. Changes that occur and revert between samples cannot be observed.

### Search an Oracle file

Call `focs_file` to scan a datafile, archived redo log, dump, or another regular
file. UTF-8 strings are the default:

```json
{
  "file": "/backup/users01.dbf",
  "pattern": "Steven King",
  "parallel": 4,
  "buffer": 256
}
```

To use the native scanner's hexadecimal pattern syntax, set
`"pattern_type": "hex"`:

```json
{
  "file": "/archive/redo01.arc",
  "pattern": "cd 00 ?? 03",
  "pattern_type": "hex"
}
```

### Infer an X$ structure from a V$ or GV$ view

Call `oracle_structure_from_x`:

```json
{
  "view_name": "GV$SQL",
  "match_column": "SQL_FULLTEXT",
  "match_value": "select instance_name from v$instance",
  "pid": 2374,
  "memory_size": "6G",
  "output_path": "/tmp/gvsql-structure.json"
}
```

The tool resolves the backing X$ table, maps view columns, finds matching X$
rows, builds binary anchors, scans the SGA, clusters candidate offsets, and writes
a JSON report. If `pid` is omitted, it discovers PMON using `ORACLE_SID`. If
`output_path` is omitted, the report is written under `/tmp`.

### Trace an Oracle C function

The persistent debugger workflow separates process control from focused GDB
investigation:

1. Call `oracle_debug_start_session` to start SQL*Plus and obtain a
   `debug_session_id`, Oracle SID, and server-process SPID.
2. Call `oracle_debug_attach` with that ID and a breakpoint location such as
   `kksLoadChild` or `kksLoadChild+0x2a`. The server process remains stopped.
3. Call `oracle_debug_trigger` with SQL that should hit the breakpoint.
4. Use one or more investigation tools while GDB is stopped:
   `oracle_debug_inspect`, `oracle_debug_backtrace`, `oracle_debug_evaluate`,
   `oracle_debug_set_variable`, `oracle_debug_memory`, or
   `oracle_debug_disassemble`.
5. Always call `oracle_debug_close` to detach GDB and terminate SQL*Plus.

Minimal argument examples:

```json
{"connection":"/ as sysdba"}
{"debug_session_id":"ID_FROM_STEP_1","breakpoint":"kksLoadChild+0x2a"}
{"debug_session_id":"ID_FROM_STEP_1","sql":"select 1 from dual"}
{"debug_session_id":"ID_FROM_STEP_1"}
{"debug_session_id":"ID_FROM_STEP_1","full":false,"max_frames":32}
{"debug_session_id":"ID_FROM_STEP_1","expression":"$x0","format":"hex"}
{"debug_session_id":"ID_FROM_STEP_1","function":"kksLoadChild"}
{"debug_session_id":"ID_FROM_STEP_1"}
```

The focused tools map common GDB operations to structured MCP arguments:

| MCP tool | GDB equivalent | Purpose |
| --- | --- | --- |
| `oracle_debug_backtrace` | `bt` or `bt full` | Return the call stack, optionally with locals and a frame limit. |
| `oracle_debug_evaluate` | `p`, `p/x`, and related formats | Evaluate registers, symbols, casts, dereferences, and pointer arithmetic. |
| `oracle_debug_set_variable` | `set $name = expression` | Preserve a register or calculated pointer in a GDB convenience variable. |
| `oracle_debug_memory` | `x/nfu address` | Read strings, integers, pointers, raw bytes, or instructions from a chosen address. |
| `oracle_debug_inspect` | `bt full`, `info args`, `info registers`, and ABI probes | Collect a broad diagnostic snapshot in one call. |
| `oracle_debug_disassemble` | `disassemble /r function` | Return assembly together with instruction bytes. |

For example, the following calls reproduce an NLS pointer investigation based on
AArch64 argument registers:

```json
{"debug_session_id":"ID_FROM_STEP_1","name":"new_nls","expression":"$x0"}
{"debug_session_id":"ID_FROM_STEP_1","name":"prev_nls","expression":"$x1"}
{"debug_session_id":"ID_FROM_STEP_1","address":"$new_nls+0xa0","count":1,"unit":"byte","format":"string"}
{"debug_session_id":"ID_FROM_STEP_1","address":"$prev_nls+0xa0","count":1,"unit":"byte","format":"string"}
```

These become `set $new_nls = $x0`, `set $prev_nls = $x1`,
`x/1bs $new_nls+0xa0`, and `x/1bs $prev_nls+0xa0`. Use the optional `frame`
argument with evaluate, set-variable, or memory calls to select a stack frame
before resolving its registers and symbols. Evaluation formats are `natural`,
`hex`, `signed`, `unsigned`, `octal`, `binary`, `address`, `char`, and `float`.
Memory units are `byte`, `halfword`, `word`, and `giant`; memory formats also
include `string` and `instruction`.

The interaction tools do not accept raw GDB commands. Expressions are limited to
a single non-command line, assignments and increment/decrement expressions are
rejected, and inferior function calls are disabled when GDB attaches. Process
control remains confined to the lifecycle tools.

`oracle_debug_attach` accepts three deliberately constrained breakpoint forms:

| Form | Example | GDB behavior |
| --- | --- | --- |
| C symbol | `kksLoadChild` | Break at the function entry point. |
| Symbol plus offset | `kksLoadChild+0x2a` or `kksLoadChild+42` | Break at the exact instruction address resolved from the loaded symbol. |
| Absolute hexadecimal address | `0x000000001234abcd` | Break at that exact virtual address in the attached process. |

Offsets are non-negative and may be decimal or hexadecimal. Use an offset that
points to an instruction boundary; for example, the address immediately after a
`call` instruction can be used to inspect its return value. GDB resolves symbolic
locations after attaching, so `symbol+offset` continues to work when the Oracle
image is relocated by ASLR. Absolute addresses are process-specific. Arbitrary
GDB expressions are intentionally rejected to keep MCP input from becoming a GDB
command channel.

## Configuration reference

### PDB, diagnostic files, and independent debugger control (0.2)

`oracle_select`, `oracle_sysdba_execute`, `oracle_oradebug`, and
`oracle_debug_start_session` accept `container`, an unquoted PDB/container name.
Skipper switches containers in the same SQL*Plus process before executing the
request. Persistent sessions retain their container between requests. A script
that switches containers re-enables DBMS_OUTPUT in the destination container.

```json
{"query":"select sys_context('USERENV','CON_NAME') from dual","container":"RICK1"}
```

The diagnostic additions address the gaps recorded in the October 1, 2026
Charon VLD/LWN investigation:

| Tool | Purpose |
| --- | --- |
| `oracle_asm_export` | Copy one ASM source into a unique regular file; returns `file` for the read/redo tools. |
| `oracle_trace_list` | Discover trace/log files, defaulting to `V$DIAG_INFO` Diag Trace; page with `after`/`next_after` or filter by SPID. |
| `oracle_file_read` | Read up to 1 MiB of physical bytes as base64, hex, or UTF-8 text. Page using `next_offset`; RBA validates the block's sequence. |
| `oracle_redo_headers` | Read bounded pages of Oracle 19 little-endian VLD, 24/68-byte headers, type-1 extensions and LWN metadata. |
| `oracle_debug_execute` | Queue one SQL/PLSQL unit or an ordered `statements` array in a persistent session. Accepts the normal PL/SQL slash terminator. |
| `oracle_debug_output` | Consume queued SQL completion using a unique marker, without submitting more SQL. |
| `oracle_debug_control` | `continue`, `finish`, `interrupt`, or `wait`, independently of SQL submission. |
| `oracle_debug_breakpoint` | `add`, `list`, `delete`, `enable`, or `disable` numbered breakpoints/watchpoints. |
| `oracle_debug_watchpoint` | Hardware `read`, `write`, or `access` watchpoints on 1, 2, 4, or 8 bytes, with hit counters and optional automatic actions. |

File offsets and lengths are byte counts. RBA is `sequence.block.offset` with
all components hexadecimal, for example `a5.fa1a.10`; supply `block_size` when
it is not 512. `oracle_file_read` returns physical bytes, including any
continuation-block headers. `oracle_redo_headers` skips those headers while
decoding logical record headers and returns `next_offset` for pagination.
It accepts a record offset or a block boundary and limits scanning with
`max_scan_bytes`. It fails on unknown extension types, exposes packed high SCNs
as raw components, and performs no checksum or online-write durability validation.
LWN metadata describes a write batch and does not certify a transaction commit.
An ASM copy of a changing online log is likewise not a durability certificate.

```json
{"source":"+DATA/RICK/ARCHIVELOG/2026_10_01/thread_1_seq_166.432.1245492479"}
{"file":"/tmp/skipper-exports/asm-EXAMPLE/redo.bin","offset":0,"length":65536,"encoding":"base64"}
{"file":"/tmp/skipper-exports/asm-EXAMPLE/redo.bin","rba":"a6.9c.10","count":1}
```

Set `SKIPPER_ASM_HOME` to the Grid/ASM Oracle Home and `SKIPPER_ASM_SID` to its
instance (default `+ASM`); `ASMCMD_BIN` optionally overrides the binary.
Exports reside in `SKIPPER_EXPORT_DIR` (default `/tmp/skipper-exports`) and
persist until removed by the administrator. The source is never overwritten.

To instrument an existing Oracle process, call `oracle_debug_attach` with
`spid` instead of `debug_session_id`. Only an Oracle server executable is
accepted. `breakpoint` is optional. This creates a debugger session without a
SQL*Plus process; submit workload through another session. Closing this
attachment detaches GDB and leaves the target Oracle process running.
If Oracle's executable link is protected by `/proc` permissions and GDB uses
sudo, allow the read-only identity probe as well:

```sudoers
oracle ALL=(root) NOPASSWD: /usr/bin/readlink /proc/*/exe
```

```json
{"spid":12345}
{"debug_session_id":"ID","action":"add","location":"kcrfw_post+0","on_hit":{"backtrace":12,"registers":true,"auto_continue":true,"max_hits":10}}
{"debug_session_id":"ID","address":"0x100021738","size":8,"mode":"read","on_hit":{"backtrace":12,"registers":true,"memory":[{"address":"0x100021738","count":1,"unit":"giant","format":"hex"}],"auto_continue":true,"max_hits":20}}
{"debug_session_id":"ID","action":"continue","timeout_seconds":1}
{"debug_session_id":"ID","action":"interrupt","timeout_seconds":30}
```

Addresses above are examples from the 19.32 ARM64 lab; resolve addresses for your
actual build/process. Each instrumented hit increments `$skipper_hits_NUMBER`.
`on_hit.max_hits` disables the breakpoint/watchpoint at that count; with
`auto_continue=true` the process continues. Without `max_hits` capture continues
until explicitly interrupted. `on_hit` accepts only structured stack, register,
and memory probes, rather than arbitrary GDB command strings.

A control/trigger wait timeout returns `running=true`; it does not cancel GDB
execution. Use `wait` or `interrupt` before issuing inspection commands.
When using a private SQL*Plus session, queue SQL with `oracle_debug_execute`,
resume GDB if stopped, then collect completion with `oracle_debug_output`.
Collect the previous completion before submitting another unit/script.
Skipper adds no COMMIT to persistent SQL; execute COMMIT/ROLLBACK explicitly.
Oracle DDL can still commit implicitly.
Closing a private SQL*Plus session requests rollback of any uncommitted work;
SQL/OS errors also request rollback before exiting the session.
SQL*Plus host, include, connection, and other client commands are rejected.

Long GDB/SQL output is bounded in the response but fully drained to the prompt
or completion marker, keeping subsequent requests synchronized. Attach/control
responses include `gdb_log_file`: a mode-0600 transcript containing the complete
GDB output, downloadable through `oracle_file_read` even after the session closes.
Always close debugger sessions after use. Retained GDB logs should be removed
by the administrator when no longer needed.

The reproducible live smoke exercises a private Oracle process, not LGWR:

```bash
SKIPPER_GDB_USE_SUDO=true SKIPPER_ASM_HOME=/u01/app/19.32/grid \
  /usr/bin/python3.12 scripts/smoke_diagnostics.py --candidate \
  --container RICK1 --asm-source +DATA/RICK/ARCHIVELOG/path \
  --watch-address 0x100021738
```

`--candidate` starts a temporary local listener on 6752; omit it to check the
installed service on 6751. The optional read-watchpoint check initializes
LogMiner over the supplied archive, which can generate normal Oracle audit
redo. It creates no schema objects or application rows. The script closes its
sessions and removes its own ASM export on completion.

Command-line options take precedence over environment defaults.

| Setting | Default | Purpose |
| --- | --- | --- |
| `-b`, `--bind`, `--host` / `SKIPPER_MCP_HOST` | `0.0.0.0` | HTTP listener address. |
| `-p`, `--port` / `SKIPPER_MCP_PORT` | `6751` | HTTP listener port. |
| `--path` / `SKIPPER_MCP_PATH` | `/mcp` | MCP HTTP endpoint. |
| `--stdio` | off | Use standard input/output instead of HTTP. |
| `SKIPPER_ALLOWED_ORIGINS` | empty | Comma-separated browser origins allowed to send HTTP requests. |
| `FOCS_VM_BIN` | bundled release path | Override the `focs_vm` executable. |
| `FOCS_FILE_BIN` | bundled release path | Override the `focs_file` executable. |
| `RICO3_BIN` | bundled release path | Override the `rico3` executable. |
| `SKIPPER_FOCS_USE_SUDO` | false | Run `focs_vm` through `sudo -n`. |
| `SKIPPER_RICO3_USE_SUDO` | false | Run RICO3 process-memory actions through `sudo -n`. |
| `SQLPLUS_BIN` | auto-detected | Override the SQL*Plus executable. |
| `ORACLE_BIN` | `$ORACLE_HOME/bin/oracle` | Override the Oracle executable used by ELF diagnostics, GDB and the strings fallback. |
| `GDB_BIN` | `gdb` | Override the GDB executable. |
| `SKIPPER_GDB_USE_SUDO` | false | Run GDB through `sudo -n`. |

Skipper supports MCP protocol revisions `2025-11-25`, `2025-06-18`, and
`2024-11-05`.

## Network security

The built-in HTTP transport does not provide authentication or TLS. Bind to
`127.0.0.1` when only local access is required. For remote access, restrict port
6751 to trusted hosts with a firewall or place the service behind an authenticated
TLS proxy or SSH tunnel. Do not publish the endpoint on a public interface.

## Updating

```bash
cd /home/oracle/skipper
git pull --ff-only
source "$HOME/.cargo/env"
cargo build --locked --manifest-path tools/focs_vm/Cargo.toml --release
cargo build --locked --manifest-path tools/focs_file/Cargo.toml --release
cargo build --locked --manifest-path tools/rico3/Cargo.toml --release
PYTHONPATH=src /usr/bin/python3.12 -m unittest discover -s tests -v
sudo systemctl restart skipper-mcp.service
curl --fail http://127.0.0.1:6751/health
```

## Development

Run all tests from the repository root:

```bash
PYTHONPATH=src /usr/bin/python3.12 -m unittest discover -s tests -v
/usr/bin/python3.12 -m unittest discover -s tools/rico2 -v
cargo test --locked --manifest-path tools/focs_file/Cargo.toml
cargo test --locked --manifest-path tools/focs_vm/Cargo.toml
cargo test --locked --manifest-path tools/rico3/Cargo.toml
```

After building the release binaries, run `scripts/smoke_integrations.py` as the
service user on the MCP server host. It exercises PUN, RICO2, RICO3 and FOCS through
HTTP using disposable fixtures. See the
[0.3.0 validation record](deploy/VALIDATION-20261022.md) for results and limits.

Tool adapters live in `src/skipper_mcp/tools/`. A new adapter defines its handler
and a `register(registry)` function, and is then imported by
`src/skipper_mcp/tools/__init__.py`.

## License

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
