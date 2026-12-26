# Intrusence Workspace Rules

## Mandatory Append-Only Change Logging

- Every time you make any change or update to this application (source code, configuration, dependencies, ML models/schemas, database migrations, scripts, UI, tests, or documentation), you **MUST append** a new dated entry to the **bottom** of `CHANGELOG.md` before finishing your task.
- **NEVER** delete, truncate, rewrite, reorder, or overwrite any existing entry in `CHANGELOG.md`. Use append-only edits (`write_file` with `Append: true` or a targeted end-of-file edit).
- Each appended entry must include:
  1. Entry number, local timestamp (**IST**, `Asia/Kolkata`), UTC timestamp (`Z`), and short title.
  2. Active Git branch (if relevant).
  3. Exact files added, modified, or removed.
  4. Concise summary of the changes and root cause (if fixing a bug).
  5. Verification commands run and exact observed results (never fabricate unexecuted checks).
