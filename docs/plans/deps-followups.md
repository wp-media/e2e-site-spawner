# Plan — Dependency follow-up: `mysql` 28

## TLDR

- One follow-up is left from the 2026-12-09 dependency update (`cargo update` + walkdir 3.1):
  - **A. `mysql` 26 → 28.** This is the only fix for 2 RustSec "unsound" advisories on `lru 0.12.5`, which `mysql 26` pulls in.
- **Only P0 exists for now.** P0 investigates it and writes the real phases (P1+) into this file. Nothing in the code changes until P0's plan is reviewed.

---

## Context (verified 2026-12-09)

**A — `mysql`**
- `Cargo.toml:14` has `mysql = "26.0.1"`. The crate is used only in `src/utils/db.rs`: glob imports `use mysql::*` / `mysql::prelude::*`, `From<mysql::Error> for DbError` (matches `MySqlError.code`), and tests that build `mysql::MySqlError` literals.
- The advisories are RUSTSEC-2026-0253 (fixed in lru `>= 0.18.2`) and RUSTSEC-2026-0002 (fixed in `>= 0.16.3`). Both are informational "unsound", with no CVSS score.
- `mysql 28.0.4` depends on `lru ^0.18.2` and `mysql_common ^0.37.0`.

## Phases

### P0 — Investigate and write the plan
- **Depends:** none · **Parallel with:** none · **Effort/difficulty:** s / med
- **Goal:** replace this section with phases P1+ that can each be implemented on their own and follow the global plan rules: TLDR, stack, risks and mitigations, effort/difficulty, dependencies, parallelism, DoD.
- **A — do:**
  1. Read the `mysql` and `mysql_common` changelogs/releases for 26 → 27 → 28 and list every breaking change.
  2. Check each breaking change against `src/utils/db.rs`. Include the `Error`/`MySqlError` shape and field names, the socket/`OptsBuilder` options, `Pool`/`Conn` APIs, and what the glob imports pull in.
  3. Try the bump in a scratch copy (not in the repo) and record compile errors, clippy output, and the test result.
  4. Note any change in MSRV, default features, TLS/compression backends, and transitive deps, and run `cargo audit` on the result.
  5. Decide whether replacing the glob imports with explicit ones belongs in the bump phase or a separate one.
- **Output:** this file rewritten as the full plan. Remove this P0 section, keep a one-line "Investigation" summary of the findings, and add the phases. If it turns out to be not worth doing, record the reason and drop it.
- **DoD:** the plan is reviewed and approved by the user. No code or manifest changes in this phase.
- **Commit:** `docs(plans): detail mysql 28 upgrade phases`
