# Torrent Integrity Checker

`check-by-torrent` is a Python CLI utility that validates downloaded torrent payloads against the hashes stored in their `.torrent` metadata. It surfaces missing files, piece-level corruption, and other issues before you seed or archive the data.

## Features

- Works with both single-file and multi-file torrents
- Detects missing files and file-size mismatches before hashing begins
- Validates torrent payload paths so malformed torrents cannot escape the download directory
- Lists or prunes orphaned payload files in multi-file torrents
- Streams data sequentially with chunked hashing for large payloads
- Uses `tqdm` to display byte-accurate progress (current file, ETA, throughput)
- Emits clear diagnostics and non-zero exit codes on failures
- Fully typed codebase targeting Python 3.10-3.13

## Requirements

- Python **3.10+**
- [`uv`](https://docs.astral.sh/uv/) for dependency management (used for all install instructions below)

## Installation

### Install from PyPI

```bash
uv pip install check-by-torrent
```

This exposes the `check-by-torrent` command on your `PATH`.

### Install from source (development)

```bash
git clone https://github.com/luni/check-by-torrent.git
cd check-by-torrent
uv sync --group dev
```

`uv sync` creates a virtual environment (default `.venv`) with the locked runtime plus the `dev` extras (pytest, ruff, pyright, etc.). Use `uv run <command>` to execute tools inside that environment without activating it manually.

If you prefer an editable install in an existing environment:

```bash
uv pip install -e ".[dev]"
```

## Usage

```bash
check-by-torrent path/to/file.torrent [download_path]
```

- `path/to/file.torrent`: required `.torrent` metadata file.
- `download_path`: optional directory or file override. If omitted, files are resolved relative to the torrent file’s directory. For single-file torrents this is the file beside the torrent. For multi-file torrents this is the torrent-name directory beside the torrent.

For a single-file torrent, an existing `download_path` directory is treated as the directory containing the payload file; any other path is treated as the exact payload file. For a multi-file torrent, `download_path` is treated as the exact payload root directory containing the files listed in the torrent.

### Examples

Verify content in the current directory:

```bash
check-by-torrent ubuntu.torrent
```

Verify content stored elsewhere (e.g., your downloads folder):

```bash
check-by-torrent archlinux.torrent /data/downloads
```

Display CLI help/arguments:

```bash
check-by-torrent --help
```

### Orphan management (multi-file torrents)

Sometimes the download directory accumulates stray files that are not described by the torrent metadata. You can list or delete those files while verifying:

```bash
# Show extra files relative to the torrent payload
check-by-torrent my_collection.torrent /data/torrents/my_collection --list-orphans

# Remove (and implicitly list) the extra files
check-by-torrent my_collection.torrent /data/torrents/my_collection --delete-orphans
```

`--delete-orphans` automatically implies `--list-orphans` so you always see what was removed. When either flag is provided the tool switches into "orphan-only" mode, meaning it skips the hash verification step and just inspects the target directory. For safety this feature only applies to multi-file torrents and requires the target directory to exist.

Orphan deletion is recursive within the selected payload root. Use `--dry-run` first if there is any doubt about which directory was selected.

### Continue on error

To inspect every piece mismatch instead of stopping at the first failure, use:

```bash
check-by-torrent my_collection.torrent /data/torrents/my_collection --continue-on-error
```

This keeps hashing after each mismatch and even after missing or incorrectly sized files are detected so you get a full list of issues. Missing files are still reported up front, pieces depending on them are skipped, and the command ultimately exits with failure if any remain. Truncated and oversized files keep their declared positions in the piece stream, so corruption in one file does not make later byte-correct files look corrupt. In orphan-only mode this flag is ignored because hashing is skipped entirely.

### Mark incomplete files

To automatically rename files that fail verification, use:

```bash
check-by-torrent my_collection.torrent /data/torrents/my_collection --mark-incomplete
```

You can optionally provide a custom prefix:

```bash
check-by-torrent my_collection.torrent /data/torrents/my_collection --mark-incomplete "corrupt."
```

The tool prepends the prefix to each corrupted file exactly once, avoiding name collisions. Files are renamed from `$file` to `prefix$file`. When `--continue-on-error` is active, reporting continues and matching files are still renamed if `--mark-incomplete` was provided. In orphan-only mode this flag is ignored.

Files marked as incomplete are treated as present during later verification, so they won't be reported as "missing" but will still trigger hash mismatches if the content doesn't match the torrent. The default recognized prefix is `incomplete.`. When a custom prefix is used, pass `--incomplete-prefix PREFIX` on later verification or restoration runs so the tool knows which files to resolve. Supplying `--mark-incomplete PREFIX` also makes that prefix the recognized prefix for the same run.

Use `--dry-run` to preview renames without changing any files.

### Restore incomplete files

After a successful verification, files that were previously renamed with an incomplete prefix can be restored automatically:

```bash
check-by-torrent my_collection.torrent /data/torrents/my_collection --restore-incomplete
```

This restores `incomplete.$file` to `$file` only when all pieces verify successfully and the original filename is unused. For a custom prefix, supply it with `--incomplete-prefix PREFIX`:

```bash
check-by-torrent my_collection.torrent /data/torrents/my_collection --restore-incomplete --incomplete-prefix "corrupt."
```

### Repair zero pieces

Pieces whose expected contents are all zeros can be repaired in place:

```bash
check-by-torrent my_collection.torrent /data/torrents/my_collection --overwrite-empty-pieces
```

This overwrites only the file regions belonging to the mismatched all-zero piece and then verifies that piece again. It is a destructive repair operation, so consider `--dry-run` first.

### Other useful flags

- `--dry-run`: preview renames, orphan deletion, and zero-piece overwrites without modifying files.
- `--incomplete-prefix PREFIX`: choose which incomplete-file prefix to resolve and restore independently of marking new corrupt files.
- `--no-progress`: print plain messages without the interactive progress bar.

## Output

During verification the tool displays a `tqdm` progress bar containing:

- Bytes processed vs. total torrent size
- Elapsed & estimated remaining time
- Read throughput
- The current file segment being hashed

On failure, the command prints actionable diagnostics (missing files, piece number with mismatched hash, expected vs. actual digest) and exits with status code `1`. A successful verification prints `Verification successful` and exits with `0`.

## Development workflow

The Makefile invokes tools through `uv run` so the locked environment is used consistently:

```bash
# Quality gates
make validate

# Unit tests with coverage
make test

# Integration tests
make test-integration

# Unit and integration tests together
make test-all

# Mutation testing
make mutation
```

## CI/CD

GitHub Actions provides the project pipeline:

- Static validation with Ruff, vulture, xenon, bandit, and pyright
- Unit tests with at least 95% coverage on Python 3.10, 3.11, 3.12, and 3.13
- Integration tests on the primary Python version
- A distribution build artifact for every validated push and pull request
- Coverage upload to Codecov from the primary Python version
- Nightly mutation testing with results uploaded as a workflow artifact
- Tag-triggered releases: pushing a `v*` tag verifies that the tag matches `pyproject.toml`, builds the distribution, and creates a GitHub release with the built artifacts

Dependabot keeps Python dependencies and GitHub Actions up to date.

## License

MIT

## Contributing

Issues and pull requests are welcome—see [GitHub](https://github.com/luni/check-by-torrent) to report bugs or propose enhancements.