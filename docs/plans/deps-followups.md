# Plan — Dependency follow-ups: `mysql` 28 and symlink-safe `chown`

## TLDR

- Two follow-ups are left from the 2026-12-09 dependency update (`cargo update` + walkdir 3.1):
  - **A. `mysql` 26 → 28.** This is the only fix for 2 RustSec "unsound" advisories on `lru 0.12.5`, which `mysql 26` pulls in.
  - **B. Symlink-safe `chown`.** `chown_path` changes ownership by path, so a symlink swapped in between the walk and the `chown` is still followed. walkdir 3 alone does not close that gap.
- **Only P0 exists for now.** P0 investigates both items and writes the real phases (P1+) into this file. Nothing in the code changes until P0's plan is reviewed.

---

## Context (verified 2026-12-09)

**A — `mysql`**
- `Cargo.toml:14` has `mysql = "26.0.1"`. The crate is used only in `src/utils/db.rs`: glob imports `use mysql::*` / `mysql::prelude::*`, `From<mysql::Error> for DbError` (matches `MySqlError.code`), and tests that build `mysql::MySqlError` literals.
- The advisories are RUSTSEC-2026-0253 (fixed in lru `>= 0.18.2`) and RUSTSEC-2026-0002 (fixed in `>= 0.16.3`). Both are informational "unsound", with no CVSS score.
- `mysql 28.0.4` depends on `lru ^0.18.2` and `mysql_common ^0.37.0`.

**B — `chown`**
- `chown_path` (`src/utils/sites.rs:1035`) calls `nix::unistd::chown(path, …)`, which follows symlinks. `set_path_owner` and `set_path_owner_recursive` call it.
- The recursive walk skips entries whose `path_is_symlink()` is true. The remaining race is that an entry walkdir saw as a regular file or directory can become a symlink before `chown` runs.
- Today the trees are written by root and then handed to `www-data` (`set_web_server_ownership`). A re-run, such as `update` on an existing site, chowns a tree that `www-data`-owned PHP could have modified.
- The project uses `nix 0.30.1` with the `user` and `fs` features, and `walkdir 3.1.0`, which offers the `cursor` API that exposes parent directory fds.

## Phases

### P0 — Investigate both follow-ups and write the plan
- **Depends:** none · **Parallel with:** none · **Effort/difficulty:** s / med
- **Goal:** replace this section with phases P1+ for A and B that can each be implemented on their own and follow the global plan rules: TLDR, stack, risks and mitigations, effort/difficulty, dependencies, parallelism, DoD.
- **A — do:**
  1. Read the `mysql` and `mysql_common` changelogs/releases for 26 → 27 → 28 and list every breaking change.
  2. Check each breaking change against `src/utils/db.rs`. Include the `Error`/`MySqlError` shape and field names, the socket/`OptsBuilder` options, `Pool`/`Conn` APIs, and what the glob imports pull in.
  3. Try the bump in a scratch copy (not in the repo) and record compile errors, clippy output, and the test result.
  4. Note any change in MSRV, default features, TLS/compression backends, and transitive deps, and run `cargo audit` on the result.
  5. Decide whether replacing the glob imports with explicit ones belongs in the bump phase or a separate one.
- **B — do:**
  1. Confirm in the docs and source of `nix 0.30.1` (or the latest `nix`, if a bump is justified) the exact API for `fchownat` with `AT_SYMLINK_NOFOLLOW` (or `lchown`), and the features it needs.
  2. Compare these options:
     - (a) path-based `fchownat(NoFollow)` for entries below the root;
     - (b) walkdir 3 `cursor` + `fchownat(parent_fd, name, NoFollow)`, which is fully race-free;
     - (c) keep the code and document the risk.
     Weigh race safety, complexity, and testability without root.
  3. Keep the current contract: the root is chowned and followed, and symlinks below it are skipped. Decide whether symlinks below the root should now get their own ownership changed (like `chown -h`) or still be skipped.
  4. Define tests: race-free unit tests with `TempDir` and chown to the current uid/gid, which works without root, plus `#[ignore]` root tests.
- **Output:** this file rewritten as the full plan. Remove this P0 section, keep a one-line "Investigation" summary of the findings, and add the phases. If either item turns out to be not worth doing, record the reason and drop it.
- **DoD:** the plan is reviewed and approved by the user. No code or manifest changes in this phase.
- **Commit:** `docs(plans): detail mysql 28 upgrade and symlink-safe chown phases`
