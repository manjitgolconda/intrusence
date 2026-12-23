# Intrusence — Architectural & ML Decisions Log (GSD)

## DEC-001: Python Execution Environment
- Microsoft Store Python 3.13.14 holds all installed packages under `AppData\Local\Packages\...`; commands invoking `python`, `pytest`, or `pip` run with `BypassSandbox: true`, while Node/npm/tsc run inside the sandbox.

## DEC-002: Extension Workflow Substitution
- Native GSD, Roo Code, and Ralph Loop CLI extensions are not installed in this environment. Their workflows are executed manually via `.planning/*.md`, Architect/Code/Debug passes, and bounded Ralph Loop cycles (max 10 iterations per task). No unverified extension execution is claimed.

## DEC-003: Memory-Efficient Full-Dataset Processing
- Host has 16.95 GB total RAM (~4.5 GB available). All 8 CIC-IDS2017 CSVs (~2.83M rows) will be processed via chunked CSV reading (`chunksize=100_000`), stored on disk as memory-mappable `float32` `.npy` arrays in `datasets/processed/`, with exact duplicate/conflict detection using 16-byte `blake2b` row hashes.

## DEC-004: Archive Existing Synthetic Model for Demo Mode
- Existing `v2.0-synthetic_demo` artifacts in `models/` will be preserved under `models/v2.0-synthetic_demo/` for Demo Mode only. Live Mode will strictly refuse synthetic fallback.

## DEC-005: Feature Schema Compatibility Strategy
- Phase 11 will inspect exact value distributions across all ~2.83M CIC-IDS2017 rows and align `feature_extractor.py` / `feature_schema.py` (bump to `3.0.0`), excluding constant-zero and unreproducible CICFlowMeter features rather than keeping misleading columns.
