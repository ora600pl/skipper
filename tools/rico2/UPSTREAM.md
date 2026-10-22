RICO2 synchronized from local upstream commit
`a6c34bc464a38a67130a16c7a4af61a13036dabc` on 2026-10-22.

Local integration changes add optional `confirm_modify` and `strict_verify`
arguments to `execute_command`, and optional `confirmed` to `modify`.
Interactive defaults are unchanged. Tests and heap-resize evidence are vendored
from the same upstream revision.

Strict verification reparses the edited buffer before checking it. MAP also
checks for a selected block and omits KTB headers for non-KTB blocks.
Heap column decoding rejects headers, extended lengths and payloads that
reach beyond the block payload, so verification can reject truncated rows.
