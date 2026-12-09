# ModelFS documentation

Setup and CLI usage: [README.md](../README.md). Recent changes: [CHANGELOG.md](../CHANGELOG.md).

| Document | Covers |
|---|---|
| [architecture.md](architecture.md) | **Start here.** Shipped behavior: three cache layers, discovery/leases, path scoring, auth, culling, write races |
| [operations.md](operations.md) | Underlying ZFS/NFS/FS-Cache layers, per-host mount setup, Hugging Face downloads, failure modes |
| [recovery.md](recovery.md) | Durability: state inventory, snapshot/replica schedule, per-disaster restore steps, RPO/RTO, monthly restore drill and alarms |
| [benchmarks.md](benchmarks.md) | Measured latency and throughput, with loopback caveat |
| [threat-model.md](threat-model.md) | Attack surface, trust boundaries, risk-ranked threats, existing vs missing controls |

## review-guides/

Single-subject agent review prompts with non-overlapping verdicts. Each defines an applicability gate, a checklist referencing real symbols in this tree, and a severity scale.

| Guide | Subject | Owns verdict on |
|---|---|---|
| [zig-src-review.md](review-guides/zig-src-review.md) | `src/` defects | auth/path escapes, crashes, leaks, cache poisoning, non-cluster egress |
| [net-send-review.md](review-guides/net-send-review.md) | peer transfer path | source selection, fallback ladder, deadlines, saturation, counter coverage |
| [abstractions-review.md](review-guides/abstractions-review.md) | type justification | delete, inline, move layer, or introduce |
| [zig-idiomatic-review.md](review-guides/zig-idiomatic-review.md) | intra-function shape | allocators, ownership, error sets, comptime, slices |
| [zig-best-practices-review.md](review-guides/zig-best-practices-review.md) | structure and naming | import direction, concern ownership, `@builtin` choice |
| [scripts-review.md](review-guides/scripts-review.md) | `scripts/` | harness defects invisible to lint gates |
| [build-ci-review.md](review-guides/build-ci-review.md) | `build.zig`, `.github/`, `sbom.cdx.json` | version/action pins, gate parity, release publication |
| [docs-drift-review.md](review-guides/docs-drift-review.md) | these documents | claims diverged from code |
| [agentrules-review.md](review-guides/agentrules-review.md) | `AGENTS.md` | effectiveness of rules as agent instructions |
