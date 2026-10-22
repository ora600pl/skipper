# Skipper 0.3.0 — integration and vrick validation

Validated on 2026-10-22 against the upstream revisions in
[`tools/UPSTREAM.md`](../tools/UPSTREAM.md).

The 15 bundled research/fixture files were compared byte for byte with archives
fetched anonymously from public GitHub at the exact RICO2 and RICO3 revisions.
Their hashes are recorded in [PUBLIC-FIXTURES-20261022.json](PUBLIC-FIXTURES-20261022.json).
The binary files are published regression fixtures; compiled executables are not
committed. GitHub's anonymous repository API confirmed the destination as public
`ora600pl/skipper`, default branch `main`.

The existing vrick deployment was 0.1.0 at `38040b2`. The updated service is
0.3.0 and advertises 35 tools, including four typed RICO2 workflows and the sixth
RICO3 action, `recover_plsql_from_redo`.

## Automated results

| Suite | Passed |
|---|---:|
| Skipper Python / MCP transport and adapters | 111 |
| Vendored RICO2 | 47 |
| RICO3 Rust unit and CLI fixture tests | 24 |
| FOCS_FILE Rust | 3 |
| FOCS_VM Rust | 3 |

Native tests and locked release builds ran on vrick, Linux AArch64, using Cargo
1.97.1. Existing RICO3 block modules match upstream after Rust formatting;
new redo modules and fixtures come from the recorded upstream commit.

## Real HTTP MCP checks

`scripts/smoke_integrations.py` passed all five groups on the isolated candidate
and again on the installed service:

- Initialization reports 0.3.0, 35 tools and the new RICO3 action schema.
- RICO2 inspects a real HR.EMPLOYEES2 block copy; preview leaves it unchanged;
  resizing, save and reload preserve every other column and row. Explicit write
  consent is enforced. No live Oracle datafile was edited.
- RICO3 recovers 22 before/after images from the bundled overwrite archive. The
  original 16-line source is exactly 1,071 bytes and matches the independent
  fixture byte for byte. Existing output is preserved on repeated calls.
- FOCS_FILE finds boundary matches exactly once, handles files smaller than the
  worker count, bounds EOF previews, and reports no zero-padding matches.
- FOCS_VM reads a disposable 2 MiB SysV segment. Literal `0xFF`, worker-boundary
  matching and mapping-end previews pass. No database memory is patched.

`scripts/smoke_diagnostics.py` passed all eight selected groups on the candidate
and deployed service: PDB selection, SYSDBA PL/SQL, trace reads, paged redo/RBA
reads, persistent PL/SQL sessions, parser breakpoints, synchronized long GDB
output, finish/continue/interrupt, SPID attach and automatic breakpoint disable.
Oracle reports 19.32.0.0.0. Test sessions were closed.

ASM connectivity was verified with `asmcmd lsdg`; DATA was mounted. The service
now explicitly uses `/u01/app/19.32/grid` and `+ASM`. A live ASM archive export was
not performed in this run; redo reads used the bundled laboratory archive.
Hardware watchpoint scenarios requiring a build-specific address were not run.

## Deployment

- Service: `skipper-mcp.service`, `/home/oracle/skipper`.
- Endpoint: `http://vrick:6751/mcp`; health reports `ok`.
- Previous tree and configuration: `/home/oracle/skipper-backup-20261022-1150`.
- Native executable bytes match the tested candidate.
- The temporary candidate listener on port 6752 was stopped after deployment.

## Reproduce

Run from the repository root, as the Oracle service user on Linux:

```bash
PYTHONPATH=src /usr/bin/python3.12 -m unittest discover -s tests -q
/usr/bin/python3.12 -m unittest discover -s tools/rico2 -q
cargo test --locked --manifest-path tools/focs_file/Cargo.toml
cargo test --locked --manifest-path tools/focs_vm/Cargo.toml
cargo test --locked --manifest-path tools/rico3/Cargo.toml
/usr/bin/python3.12 scripts/smoke_integrations.py
/usr/bin/python3.12 scripts/smoke_diagnostics.py \
  --archive /home/oracle/skipper/tools/rico3/tests/fixtures/plsql_redo/overwrite.arc
```

The fixture proves the tested recovery case. Source images do not prove commit
status, RESETLOGS/thread consistency or a complete source tail. FOCS memory scans
still require a readable process mapping matching the resolved SysV size.
