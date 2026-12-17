# Bundled tools and MCP coverage, 2026-12-17

Skipper 0.5.1 keeps 42 MCP names. This review compares user-facing actions and
options with the default GitHub branches. The repositories below had no newer
tagged release. Recheck the refs before a future update. Internal Rust and
Python helpers, third-party packages pinned in Cargo.lock, and system programs
such as GDB and SQL*Plus are outside the bundled CLI inventory.

| Engine | Verified revision | MCP coverage |
| --- | --- | --- |
| [RICO2](https://github.com/ora600pl/rico2/tree/a6c34bc464a38a67130a16c7a4af61a13036dabc) | `a6c34bc` | `rico2` delegates the full command language to the upstream dispatcher. Four typed workflows cover common operations. |
| [RICO3](https://github.com/ora600pl/rico3/tree/5c12db1a3243be8e2b168bdde3dc514adf7993da) | 0.2.0, `5c12db1` | `rico3` covers all six actions, all eight redo options, parallelism and native JSON parameter files. |
| [FOCS_FILE](https://github.com/ora600pl/focs_file/tree/3d3562c2f8f3960296e8a76ef79567e9c497ee7f) | 0.1.0, `3d3562c` | `focs_file` maps all five search inputs. |
| [FOCS_VM](https://github.com/ora600pl/focs_vm/tree/e74abebbb8ea0c409497f7982bf8924c017b02ec) | 0.1.0, `e74abeb` plus local bounded-watch extension | `focs_vm` covers the six search inputs. `focs_vm_watch` reports byte changes within an Oracle SysV SGA range and a fixed duration. The original unbounded text watch and process-memory writes remain CLI-only. |
| [PUN](https://github.com/ora600pl/pun/tree/92d4b64d78e06a9654a02a1a1e7031c2cc89710e) | 0.2.0, `92d4b64` | `oracle_plsql_unwrap` supports file or inline input, inspection, best effort, renaming, source return and managed file export. The result includes `pun_version`. |

The separately maintained `elf_address_report` directory remains a standalone
file. The six native Skipper ELF and error-stack tools have independent code.
The Oracle-specific SQL, error-stack, redo and debugger adapters are maintained
in Skipper. They do not bundle the external database, debugger or a full
LogMiner distribution.

## Integration details

- The RICO2 engine exposes 27 spellings including aliases. Generic MCP batches
  call `execute_command`. The adapter preserves confirmations and can stop on
  failed verification. See [RICO2 integration notes](rico2/UPSTREAM.md).
- All seven RICO3 source files matched the pinned upstream tree after rustfmt.
  MCP validates native files, reconstructs the request and applies the same
  write guards as inline actions. The manual-value action takes `value_hex`.
- Both FOCS frontends retain the upstream CLI fields and use Skipper's shared
  `common/pattern_scan.rs`. Local changes bound reads, preserve matches across
  worker boundaries and report short reads. Text and hex searches use
  `pattern` and `pattern_type`. Zero preview bytes suppress the contents.
- PUN is integrated in [the decoder module](../src/skipper_mcp/tools/_unwrap9i.py)
  with DIANA expansion limits and per-unit parsing boundaries. The MCP adapter
  keeps Skipper's bounded 10g+ decompression and legacy header support.
  The original PUN source SHA-256 is
  `7d8c9b237d390cdb05d03131b9198ce0f5508e2b0a8bec5c7e02b484310503e0`.
  [Attribution](../NOTICE) covers both source adaptations.

## Verification

Run the Python suite with `PYTHONPATH=src python3.12 -m unittest discover -s tests -v`.
[Contract checks](../tests/test_tool_coverage.py) compare the CLI dispatchers,
Rust option declarations and PUN parser with the MCP schemas and the listed
exceptions. They detect changes in the bundled code. Remote freshness requires
a separate check of each repository's HEAD and tags.

[HTTP integration checks](../scripts/smoke_integrations.py) use disposable files,
a private SysV fixture and the public redo sample. They cover representative
calls, including both RICO3 request formats. They do not exercise every possible
CLI argument combination against a running database.
