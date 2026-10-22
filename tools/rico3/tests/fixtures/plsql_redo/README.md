# Oracle 19.32 live recovery fixture

`overwrite.arc` is the original 47,616-byte ASM export of thread 1 sequence 159
from the dedicated RICO3_REDO_LAB_260928 test. It contains the replacement DDL,
not the original creation. `original.source` is independently captured DBA_SOURCE
TEXT bytes before replacement (16 rows, 1,071 bytes). No LogMiner output is used
as parser input. See `docs/plsql-redo-validation.md` for provenance and hashes.
