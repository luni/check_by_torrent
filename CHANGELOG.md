# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1](https://github.com/luni/torsum/compare/v0.1.0...v0.1.1) - 2026-12-26

### Other

- Drop the python-legacy references from the README

## [0.1.0](https://github.com/luni/torsum/releases/tag/v0.1.0) - 2026-12-26

### Other

- Release on GitHub instead of crates.io
- Restore the linux cfg gate on the sysfs detection tests
- Fall back to the mount table when st_dev is a virtual device
- Cover UTF-8 paths in multi-file torrents
- Report the resolved reader and profile on stderr
- Fix auto-detection resolving Balanced for bare torrent paths
- Avoid a panic on read_dir entry errors in slave scanning
- Skip device detection when an explicit io-mode makes it unused
- Add storage IO profiles like parpar's
- Note sorted orphan listings in the divergence docs
- Drop the scanning banner for orphan-scan output parity
- Mention duplicate-path rejection in the divergence list
- Document the deliberate divergences from the Python tool
- Repair file sizes during zero-piece overwrite like python does
- Remove spurious processed-length error after hash-mismatch aborts
- Harden orphan case folding and Windows rename atomicity
- Fix panics on multi-byte names and unbounded file-handle usage
- Fix review findings in CLI parsing, orphan scan and engine shutdown
- Mark test fixtures binary so Windows checkouts stay byte-exact
- Default --io-mode auto to parallel for multi-job runs
- Remove the Python implementation and switch CI to Rust
- Fix pipeline hangs, stale hasher state and repair symlink race
- Add remote benchmark harness for the dedicated benchmark host
- Add pluggable I/O engines with bounded ordered dispatch
- Port behavioral parity tests and fix resolution edge cases
- Add torsum Rust scaffold with sequential verifier
- Update Python and GitHub Actions dependencies
- Harden torrent verification and expand automated quality checks
- Add Codecov support and fix linting issues
- add sparse file optimization to overwrite zero pieces at file end using truncate instead of writing zeros, reducing disk I/O and preserving sparse file benefits.
- add missing_files parameter to pieces_generator to treat missing files as zero bytes when continuing on error, enabling graceful handling of missing files during verification.
- add --overwrite-empty-pieces flag to detect and overwrite pieces that should be all zeros but contain data, with support for dry-run mode and automatic re-verification after overwrite.
- add display_length field to track non-padding bytes and update progress reporting to exclude padding from progress bar totals while tracking contributions per file in piece verification.
- add BEP47 padding file support to skip verification of padding entries and treat them as implicit zero bytes without requiring physical files.
- add dry-run support for orphan deletion to prevent file removal when --dry-run flag is set.
- add piece length validation to detect data corruption early and prevent hash verification on truncated pieces.
- add unconditional allow_length_mismatch when continuing on error to simplify logic and handle all error cases consistently.
- add mark_incomplete_prefix support when continuing on error to allow marking corrupted files even with --continue-on-error flag.
- add --no-progress CLI flag to disable progress bar and display all messages as plain text output.
- add hash mismatch deduplication to report each file's first mismatch only and prevent duplicate reports for files spanning multiple corrupted pieces.
- add --dry-run CLI flag to preview file rename operations without executing them.
- add piece skipping for missing files when continuing on error to prevent hash verification failures on incomplete data.
- add allow_length_mismatch parameter to skip total length validation when continuing with missing files and add test for incomplete file resolution with missing parent directories.
- add parent directory existence check before resolving incomplete file paths to prevent errors when directories are missing.
- add --mark-incomplete and --restore-incomplete CLI flags to rename corrupted files and restore verified incomplete files.
- add continue_on_error support for missing files and suppress success message in orphan-only mode.
- refactor orphan handling to use Protocol-based writer and remove tqdm dependency from orphan-only mode.
- add --list-orphans and --continue-on-error CLI flags and refactor orphan detection into orphan-only mode.
- add continue_on_hash_mismatch parameter to allow verification to continue after hash mismatches for multi-file torrents.
- add orphan file detection and deletion for multi-file torrents with --delete-orphans CLI flag.
- reorganize tests into unit and integration directories and remove unused Makefile target and README section.
- refactor verify_torrent to use dataclasses and improve piece-to-file tracking for better error reporting.
- rewrite README + update tests
- add xenon to dev dependencies for code complexity analysis.
- Merge branch 'main' of github.com:luni/check_by_torrent
- add initial project.
- Initial commit
