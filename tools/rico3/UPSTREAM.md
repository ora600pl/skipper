RICO3 synchronized with upstream commit
`5c12db1a3243be8e2b168bdde3dc514adf7993da` on 2026-10-22.

The redo modules, CLI regression tests, fixture, examples and documentation are
copied from that revision. Existing block-recovery modules retain Skipper's Rust
formatting. The CLI adds the upstream optional `redo` parameters and recovery
action. Dependency versions remain pinned by the committed Cargo.lock.

Upstream live laboratory logs are not bundled; the validation document links
to their upstream revision. Only the published regression archive and source
fixture are required by automated tests.
