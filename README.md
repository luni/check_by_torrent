# torsum

`torsum` verifies the integrity of downloaded torrent payloads against the
piece hashes stored in their `.torrent` metadata. Unlike `.sha256`-style
checksums it validates local data piecewise against the torrent manifest:
it finds missing files, size mismatches and piece-level corruption before
you seed or archive the data.

It is the Rust rewrite of the archived Python tool `check-by-torrent` (see
the `python-legacy` branch for the last Python release).

## Requirements

- BitTorrent **v1** `.torrent` files only (SHA-1 piece hashes). v2-only
  manifests are rejected.
- A manifest you trust: the flags below can rename or overwrite payload
  files, and `torsum` deliberately follows that metadata only after
  validating paths strictly.
- Linux is the primary target. macOS and Windows build and verify with the
  buffered/parallel/mmap readers; `direct` (O_DIRECT) is Linux-only.

## Installation

Prebuilt binaries for Linux (static musl), Windows and macOS are attached
to the [GitHub releases](https://github.com/luni/torsum/releases).

From source:

```bash
git clone https://github.com/luni/torsum.git
cd torsum
cargo build --release --locked
./target/release/torsum --help
```

A fully static binary can be produced with
`cargo build --release --locked --target x86_64-unknown-linux-musl`.

## Usage

```bash
torsum <TORRENT_FILE> [PATH] [OPTIONS]
```

`PATH` overrides the default payload location (the directory containing the
manifest for single-file torrents, or `<dir>/<name>` for multi-file ones).

```bash
# Verify a download
torsum download.torrent

# Verify against a different location
torsum download.torrent /mnt/storage/download

# List or remove files that are not part of the torrent
torsum download.torrent /data --list-orphans
torsum download.torrent /data --delete-orphans --dry-run

# Preview every mutation the flags below would perform
torsum download.torrent --dry-run --mark-incomplete --restore-incomplete
```

### Reading modes and threads

`--io-mode` selects how piece bytes reach the hasher; `--jobs` sets the
worker count (default: available cores).

| mode | behavior |
|---|---|
| `auto` | `parallel` when `--jobs > 1`, `buffered` for `--jobs 1` |
| `buffered` | one sequential reader fills a bounded buffer pool, `jobs` workers hash |
| `parallel` | every worker performs its own positioned reads |
| `mmap` | workers hash bounded read-only memory-mapped windows |
| `direct` | Linux `O_DIRECT` reads into aligned bounce buffers |

Results are always committed in piece order with bounded lookahead, so the
modes are interchangeable; pick the fastest on your storage. If a mode is
unsupported on the platform or filesystem, `torsum` fails with a clear
error instead of silently degrading. All modes open file handles lazily
through a bounded shared cache, so torrents with very many files stay
within descriptor limits.

`--io-profile` picks a mode for you when `--io-mode` is not explicit:

| profile | reader |
|---|---|
| `auto` | inspect the block devices backing the payload and resolve to one of the below (Linux sysfs; `balanced` when virtual, mixed or uninspectable) |
| `balanced` | the traditional adaptive choice: `parallel` for `--jobs > 1`, else `buffered` |
| `hdd` | `buffered` - rotational storage sees one sequential read stream while hashing stays parallel |
| `ssd` | `parallel` - independent positioned reads |

Detection walks partition and md/dm slave stacks to the leaf disks and
treats hypervisor-virtual devices as unknown, since they misreport
rotation. An explicit `--io-mode` always wins over the profile.

### Mutation flags and safety

`torsum` only reads payload unless one of these flags is given:

- `--mark-incomplete[=PREFIX]` renames corrupted files to `PREFIX<name>`
  (default `incomplete.`) using a no-replace rename.
- `--restore-incomplete` moves a verified `incomplete.`-prefixed file back
  to its declared name after the whole payload verifies.
- `--overwrite-empty-pieces` rewrites pieces that must be all zeros but
  contain data (never-touching-downloaded-data repair).
- `--delete-orphans` removes files not declared by the torrent.
- `--dry-run` reports what any of the above would do without changing
  anything. Combine it with every mutation flag before trusting it.

All writers run on the main thread after readers are quiesced. Declared
paths are validated to stay inside the download directory, symlinks and
special files are never written through, and renames never replace an
existing file.

## Exit codes

| code | meaning |
|---|---|
| 0 | verification successful |
| 1 | verification failed, or an I/O/metainfo error occurred |
| 2 | command-line usage error |

## Migrating from check-by-torrent (PyPI)

Replace `check-by-torrent` with `torsum`; the flag surface is compatible.
The Python release is preserved on the `python-legacy` branch and is no
longer updated. Output and exit codes match the Python tool (orphan
listings are sorted deterministically rather than in filesystem order);
the remaining deliberate differences are hardening, verified by
differential testing:

- the orphan scan never deletes incomplete-prefixed variants of payload
  files or numbered collision renames (Python deletes them as orphans),
  and lists symlinks as ambiguous instead of deleting them
- zero-piece repair refuses hard-linked files instead of corrupting
  every linked copy, and never follows symlinks
- non-regular files (directories, fifos) are rejected before hashing
  instead of failing mid-read
- already-marked files are not re-marked in the final size check
  (Python prints redundant rename attempts)
- incomplete prefixes of `.`, `..` or containing `:` are rejected
- stricter manifest validation: ambiguous or duplicate paths,
  duplicate keys, v2-only torrents and empty file lists are malformed


## Development

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
```

Remote benchmarks on the dedicated host only:
`scripts/benchmark_remote.sh root@192.168.178.177`
