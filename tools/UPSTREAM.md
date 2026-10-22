# Bundled tool audit — 2026-10-22

Remote HEAD revisions were checked against GitHub during integration:

| Tool | Upstream revision | Integration |
|---|---|---|
| RICO2 | `a6c34bc464a38a67130a16c7a4af61a13036dabc` | Generic commands plus four typed MCP workflows; see rico2/UPSTREAM.md |
| RICO3 | `5c12db1a3243be8e2b168bdde3dc514adf7993da` | All six engine actions, including PL/SQL redo recovery |
| FOCS_VM | `e74abebbb8ea0c409497f7982bf8924c017b02ec` | Search API; upstream watch/write CLI remains available through the binary, not this search tool |
| FOCS_FILE | `3d3562c2f8f3960296e8a76ef79567e9c497ee7f` | File search API |

FOCS frontends share `common/pattern_scan.rs`. Local fixes bound reads and previews
to actual input, preserve matches crossing chunks or worker boundaries, avoid
duplicate hits and zero-length worker ranges, and propagate short reads as errors.
The FOCS_VM MCP adapter encodes UTF-8 as hex, including the reserved `0xFF` string.
All native builds use the committed lock files.
