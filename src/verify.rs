//! Sequential verification driver mirroring the Python CLI's control flow.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

use crate::cli::IoMode;
use crate::error::{Result, TorsumError};
use crate::io::{EngineInput, FileCache, build_engine, read_up_to};
use crate::layout::{Contribution, FileSpan, PieceCursor, physical_length, piece_length_at};
use crate::metainfo::{EntryKind, SHA1_LEN, parse_metainfo};
use crate::model::{FileState, PayloadFile, ResolvedFile, TorrentContext, build_context};
use crate::orphans::{self};
use crate::paths::{ensure_within_directory, path_exists, path_is_regular_file, prefixed_path};
use crate::progress::Reporter;
use crate::repair;

const READ_CHUNK: usize = 1 << 20;
const MAX_DISPLAY_FILENAME_LENGTH: usize = 20;
const HANDLE_CACHE_LIMIT: usize = 64;

pub const DEFAULT_INCOMPLETE_PREFIX: &str = "incomplete.";

#[derive(Debug, Clone)]
pub struct VerificationOptions {
    pub list_orphans: bool,
    pub delete_orphans: bool,
    pub continue_on_error: bool,
    pub mark_incomplete_prefix: Option<String>,
    pub incomplete_prefix: Option<String>,
    pub restore_incomplete: bool,
    pub dry_run: bool,
    pub overwrite_empty_pieces: bool,
    pub jobs: usize,
    pub io_mode: IoMode,
    pub io_profile: crate::profile::IoProfile,
}

impl Default for VerificationOptions {
    fn default() -> Self {
        Self {
            list_orphans: false,
            delete_orphans: false,
            continue_on_error: false,
            mark_incomplete_prefix: None,
            incomplete_prefix: None,
            restore_incomplete: false,
            dry_run: false,
            overwrite_empty_pieces: false,
            jobs: 1,
            io_mode: IoMode::Auto,
            io_profile: crate::profile::IoProfile::Auto,
        }
    }
}

#[derive(Debug, Default)]
pub struct VerificationReport {
    pub success: bool,
    pub pieces_total: usize,
    pub pieces_verified: usize,
    pub pieces_skipped_missing: usize,
    pub pieces_mismatched: usize,
    pub pieces_repaired: usize,
    pub missing_files: Vec<PathBuf>,
    pub nonregular_files: Vec<PathBuf>,
    pub marked_files: Vec<PathBuf>,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
}

/// Load and validate the torrent, then build the verification context.
pub fn prepare(torrent_path: &Path, alt_path: Option<&Path>) -> Result<TorrentContext> {
    if !torrent_path.is_file() {
        return Err(TorsumError::TorrentNotFound(torrent_path.to_path_buf()));
    }
    let data = fs::read(torrent_path).map_err(|source| TorsumError::TorrentRead {
        path: torrent_path.to_path_buf(),
        source,
    })?;
    let meta = parse_metainfo(&data)?;
    build_context(meta, torrent_path, alt_path)
}

/// Verify a prepared context. Emits diagnostics through `reporter`.
pub fn verify_prepared(
    ctx: &TorrentContext,
    options: &VerificationOptions,
    reporter: &mut dyn Reporter,
) -> Result<VerificationReport> {
    let mut report = VerificationReport {
        pieces_total: ctx.meta.piece_hashes.len(),
        ..Default::default()
    };

    if options.list_orphans || options.delete_orphans {
        let prefixes = incomplete_prefixes(&effective_lookup_prefix(options));
        let ok = orphans::run_orphan_mode(
            ctx,
            &ctx.torrent_path,
            options.delete_orphans,
            options.dry_run,
            &prefixes,
            reporter,
        )?;
        report.success = ok;
        return Ok(report);
    }

    let lookup_prefix = effective_lookup_prefix(options);
    validate_incomplete_prefix(&lookup_prefix)?;
    if let Some(prefix) = &options.mark_incomplete_prefix {
        validate_incomplete_prefix(prefix)?;
    }
    let prefixes = incomplete_prefixes(&lookup_prefix);

    let (resolved, substitutions) = resolve_payload_files(ctx, &prefixes)?;

    // Presence and regular-file checks before any hashing.
    let missing: Vec<usize> = resolved
        .iter()
        .filter(|f| f.state == FileState::Missing)
        .map(|f| f.index)
        .collect();
    report.missing_files = missing
        .iter()
        .map(|&i| resolved[i].declared_path.clone())
        .collect();
    if !missing.is_empty() {
        reporter.message("\nError: The following files are missing:");
        for &i in &missing {
            reporter.message(&format!("  - {}", resolved[i].declared_path.display()));
        }
        if !options.continue_on_error {
            return Ok(report);
        }
        reporter.message("\nContinuing despite missing files (--continue-on-error).");
    }

    let nonregular: Vec<usize> = resolved
        .iter()
        .filter(|f| f.state == FileState::NotRegular)
        .map(|f| f.index)
        .collect();
    report.nonregular_files = nonregular
        .iter()
        .map(|&i| resolved[i].declared_path.clone())
        .collect();
    if !nonregular.is_empty() {
        reporter.message("\nError: The following paths are not regular files:");
        for &i in &nonregular {
            reporter.message(&format!("  - {}", resolved[i].path.display()));
        }
        if !options.continue_on_error {
            return Ok(report);
        }
        reporter.message("\nContinuing despite non-regular files.");
    }

    let mut renamed: HashSet<PathBuf> = HashSet::new();
    let mut marked: HashSet<PathBuf> = HashSet::new();
    let skipped: HashSet<usize> = missing.iter().chain(&nonregular).copied().collect();

    let size_mismatches = collect_size_mismatches(ctx, &resolved, &skipped);
    if !size_mismatches.is_empty() {
        reporter.message("\nError: The following files have incorrect sizes:");
        for (index, expected, actual) in &size_mismatches {
            reporter.message(&format!(
                "  - {}: expected {}, found {}",
                resolved[*index].path.display(),
                human_readable_size(*expected),
                human_readable_size(*actual)
            ));
        }
        if !options.continue_on_error && !options.overwrite_empty_pieces {
            if let Some(prefix) = &options.mark_incomplete_prefix {
                for (index, _, _) in &size_mismatches {
                    if repair::mark_file_incomplete(
                        &resolved[*index].path,
                        prefix,
                        &mut renamed,
                        options.dry_run,
                        reporter,
                    ) {
                        marked.insert(resolved[*index].path.clone());
                    }
                }
            }
            report.marked_files = marked.iter().cloned().collect();
            return Ok(report);
        }
        reporter.message("\nContinuing despite file size mismatches.");
    }

    // Piece verification through the selected I/O engine. Readers never
    // mutate payload; writes stay here in the coordinator.
    let total_pieces = ctx.meta.piece_hashes.len();
    let spans: Vec<FileSpan> = ctx.files.iter().map(FileSpan::from).collect();
    let mut cursor = PieceCursor::new(&spans);
    let mut contributions: Vec<Contribution> = Vec::new();
    // Storage profile resolution: explicit --io-mode wins; otherwise the
    // profile (auto-detected from the backing device of the data root)
    // picks the reader. Detection only runs when it can influence the choice.
    let (effective_io_mode, origin) = match options.io_mode {
        IoMode::Auto => {
            let profile = options.io_profile.resolve(&[ctx.root.as_path()]);
            let mode = profile.default_io_mode(options.jobs);
            let resolved = format!("{profile:?}").to_lowercase();
            let origin = match options.io_profile {
                crate::profile::IoProfile::Auto => format!("profile=auto->{resolved}"),
                _ => format!("profile={resolved}"),
            };
            (mode, origin)
        }
        explicit => (explicit, "explicit --io-mode".to_string()),
    };
    eprintln!(
        "io: reader={} jobs={} {}",
        format!("{effective_io_mode:?}").to_lowercase(),
        options.jobs,
        origin
    );
    let mut engine = build_engine(
        effective_io_mode,
        options.jobs,
        &EngineInput {
            files: &ctx.files,
            resolved: &resolved,
            piece_length: ctx.meta.piece_length,
            total_length: ctx.meta.total_length,
            total_pieces,
        },
    )?;

    // Synchronous re-read state for post-repair checks only.
    let mut cache = FileCache::new(HANDLE_CACHE_LIMIT);
    let mut chunk = vec![0u8; READ_CHUNK];
    let zeros = vec![0u8; READ_CHUNK];
    let mut hasher = Sha1::new();
    let mut zero_cache: HashMap<u64, [u8; SHA1_LEN]> = HashMap::new();
    let mut reported: HashSet<PathBuf> = HashSet::new();
    let mut failed = false;

    for (index, expected) in ctx.meta.piece_hashes.iter().enumerate() {
        let size = piece_length_at(
            ctx.meta.piece_length,
            ctx.meta.total_length,
            index,
            total_pieces,
        );
        cursor.advance(size, &mut contributions);
        report.logical_bytes += size;
        report.physical_bytes += physical_length(&contributions);
        reporter.advance(physical_length(&contributions));
        update_current_file(&ctx.files, &contributions, reporter);

        if options.continue_on_error
            && contributions
                .iter()
                .any(|c| skipped.contains(&c.file_index))
        {
            report.pieces_skipped_missing += 1;
            continue;
        }

        let digest = engine.digest(index, &contributions)?;
        if digest == *expected {
            report.pieces_verified += 1;
            continue;
        }

        let mut actual = digest;
        if options.overwrite_empty_pieces
            && repair::zero_piece_digest(size, &mut zero_cache) == *expected
        {
            // All in-flight reads are disjoint from this piece's range, but
            // quiesce anyway so no reader touches data during the write.
            engine.quiesce()?;
            reporter.message(&format!(
                "\nOverwriting piece {index} with zeros (should be empty but contains data)"
            ));
            let wrote = repair::write_zero_contributions(
                &contributions,
                &resolved,
                options.dry_run,
                reporter,
            );
            if wrote && !options.dry_run {
                hasher.reset();
                match hash_contributions(
                    &contributions,
                    &resolved,
                    &mut cache,
                    &mut hasher,
                    &mut chunk,
                    &zeros,
                ) {
                    Ok(()) => {
                        let repaired: [u8; SHA1_LEN] = hasher.finalize_reset().into();
                        if repaired == *expected {
                            reporter.message(&format!(
                                "Piece {index} successfully overwritten and verified"
                            ));
                            report.pieces_repaired += 1;
                            continue;
                        }
                        reporter.message(&format!(
                            "Piece {index} overwrite failed - hash still doesn't match"
                        ));
                        actual = repaired;
                    }
                    Err(e) => {
                        reporter.message(&format!(
                            "Error re-reading piece {index} after overwrite: {e}"
                        ));
                    }
                }
            }
        }

        report_mismatch(
            &MismatchContext {
                index,
                expected,
                actual: &actual,
                contributions: &contributions,
                resolved: &resolved,
                options,
            },
            &mut reported,
            &mut renamed,
            &mut marked,
            reporter,
        );
        report.pieces_mismatched += 1;
        failed = true;
        if !options.continue_on_error {
            break;
        }
    }

    // Python emits "Expected X but processed Y" only when iteration
    // completes with a generator/declared-length discrepancy. This port
    // always assembles full logical pieces, so a completed loop sums to
    // exactly total_length and an aborted loop is explained by the error
    // that caused it - the check would only ever fire spuriously after
    // a hash-mismatch abort.

    // The final size re-check is deliberately silent: initial mismatches
    // were already reported, and python has no equivalent output. It is
    // still load-bearing for the exit code - without it a file whose tail
    // reads back as zeros would pass hashing despite the wrong size.
    let final_mismatches = collect_size_mismatches(ctx, &resolved, &skipped);
    if !final_mismatches.is_empty() {
        if let Some(prefix) = &options.mark_incomplete_prefix {
            for (index, _, _) in &final_mismatches {
                if repair::mark_file_incomplete(
                    &resolved[*index].path,
                    prefix,
                    &mut renamed,
                    options.dry_run,
                    reporter,
                ) {
                    marked.insert(resolved[*index].path.clone());
                }
            }
        }
    }

    report.success =
        !failed && missing.is_empty() && nonregular.is_empty() && final_mismatches.is_empty();
    report.marked_files = marked.into_iter().collect();

    if report.success && options.restore_incomplete {
        repair::restore_incomplete_files(&substitutions, options.dry_run, reporter);
    }

    reporter.finish();
    Ok(report)
}

/// Convenience wrapper: prepare then verify.
pub fn verify_torrent(
    torrent_path: &Path,
    alt_path: Option<&Path>,
    options: &VerificationOptions,
    reporter: &mut dyn Reporter,
) -> Result<VerificationReport> {
    let ctx = prepare(torrent_path, alt_path)?;
    verify_prepared(&ctx, options, reporter)
}

/// Effective lookup prefix: --incomplete-prefix, else the marking prefix,
/// else "incomplete.".
fn effective_lookup_prefix(options: &VerificationOptions) -> String {
    options
        .incomplete_prefix
        .clone()
        .or_else(|| options.mark_incomplete_prefix.clone())
        .unwrap_or_else(|| DEFAULT_INCOMPLETE_PREFIX.to_string())
}

/// Candidate prefixes for incomplete files: the configured prefix followed
/// by the "incomplete." fallback, deduplicated.
pub fn incomplete_prefixes(prefix: &str) -> Vec<String> {
    let mut out = vec![prefix.to_string()];
    if prefix != DEFAULT_INCOMPLETE_PREFIX {
        out.push(DEFAULT_INCOMPLETE_PREFIX.to_string());
    }
    out
}

/// Stricter than Python: also rejects ':' (alternate streams) and "." / ".."
/// as a prefix, which would create ambiguous or unsafe names.
pub fn validate_incomplete_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty()
        || prefix.contains('/')
        || prefix.contains('\\')
        || prefix.contains('\0')
        || prefix.contains(':')
        || prefix == "."
        || prefix == ".."
    {
        return Err(TorsumError::InvalidIncompletePrefix);
    }
    Ok(())
}

/// `(resolved_path, original_path)` pairs recorded for `--restore-incomplete`.
type Substitutions = Vec<(PathBuf, PathBuf)>;

/// Resolve each payload file to its effective path, substituting the first
/// existing incomplete-prefixed sibling when the original is absent.
fn resolve_payload_files(
    ctx: &TorrentContext,
    prefixes: &[String],
) -> Result<(Vec<ResolvedFile>, Substitutions)> {
    let mut resolved = Vec::with_capacity(ctx.files.len());
    let mut substitutions = Vec::new();
    let declared: HashMap<&Path, usize> = ctx
        .files
        .iter()
        .map(|f| (f.declared_path.as_path(), f.index))
        .collect();

    for file in &ctx.files {
        if file.is_padding() {
            resolved.push(ResolvedFile {
                index: file.index,
                declared_path: file.declared_path.clone(),
                path: file.declared_path.clone(),
                state: FileState::Present,
            });
            continue;
        }
        let path = &file.declared_path;
        if path_exists(path)? {
            let state = if path_is_regular_file(path)? {
                FileState::Present
            } else {
                FileState::NotRegular
            };
            resolved.push(ResolvedFile {
                index: file.index,
                declared_path: path.clone(),
                path: path.clone(),
                state,
            });
            continue;
        }
        // Rust yields an empty parent for bare names; Python's parent is ".".
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if path_exists(&parent)? {
            // Same shape requirement as the original: a directory or fifo
            // named like the incomplete variant is not a substitute.
            let candidate = prefixes
                .iter()
                .filter_map(|p| prefixed_path(path, p))
                .find(|c| path_is_regular_file(c).unwrap_or(false));
            if let Some(candidate) = candidate {
                // The substitute must stay inside the declared parent and must
                // not alias another declared file.
                ensure_within_directory(&candidate, &parent)?;
                if let Some(&other) = declared.get(candidate.as_path()) {
                    if other != file.index {
                        return Err(TorsumError::Operation(format!(
                            "ambiguous incomplete-file mapping: {} aliases declared file {}",
                            candidate.display(),
                            ctx.files[other].declared_path.display()
                        )));
                    }
                }
                resolved.push(ResolvedFile {
                    index: file.index,
                    declared_path: path.clone(),
                    path: candidate.clone(),
                    state: FileState::Substituted,
                });
                substitutions.push((candidate, path.clone()));
                continue;
            }
        }
        resolved.push(ResolvedFile {
            index: file.index,
            declared_path: path.clone(),
            path: path.clone(),
            state: FileState::Missing,
        });
    }
    Ok((resolved, substitutions))
}

/// Collect `(index, expected, actual)` size mismatches on present files.
fn collect_size_mismatches(
    ctx: &TorrentContext,
    resolved: &[ResolvedFile],
    skipped: &HashSet<usize>,
) -> Vec<(usize, u64, u64)> {
    let mut mismatches = Vec::new();
    for (file, rf) in ctx.files.iter().zip(resolved.iter()) {
        if file.is_padding() || skipped.contains(&file.index) {
            continue;
        }
        let Ok(meta) = fs::metadata(&rf.path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if meta.len() != file.length {
            mismatches.push((file.index, file.length, meta.len()));
        }
    }
    mismatches
}

/// Feed a piece's contributions into the hasher. Padding and unreadable
/// tails contribute zeros; real I/O errors propagate.
fn hash_contributions(
    contributions: &[Contribution],
    resolved: &[ResolvedFile],
    cache: &mut FileCache,
    hasher: &mut Sha1,
    chunk: &mut [u8],
    zeros: &[u8],
) -> Result<()> {
    for c in contributions {
        if c.len == 0 {
            continue;
        }
        let file = &resolved[c.file_index];
        if c.kind == EntryKind::Padding || file.state == FileState::Missing {
            feed_zeros(hasher, c.len, zeros);
            continue;
        }
        let handle = cache.get(&file.path)?;
        feed_file_range(
            handle,
            &file.path,
            c.file_offset,
            c.len,
            hasher,
            chunk,
            zeros,
        )?;
    }
    Ok(())
}

fn feed_zeros(hasher: &mut Sha1, mut len: u64, zeros: &[u8]) {
    while len > 0 {
        let take = len.min(zeros.len() as u64) as usize;
        hasher.update(&zeros[..take]);
        len -= take as u64;
    }
}

fn feed_file_range(
    handle: &std::fs::File,
    path: &Path,
    offset: u64,
    len: u64,
    hasher: &mut Sha1,
    chunk: &mut [u8],
    zeros: &[u8],
) -> Result<()> {
    let mut done = 0u64;
    while done < len {
        let want = ((len - done) as usize).min(chunk.len());
        let got = read_up_to(handle, &mut chunk[..want], offset + done)
            .map_err(|source| TorsumError::read(path, source))?;
        if got == 0 {
            // Truncated file: the unread remainder contributes zeros.
            feed_zeros(hasher, len - done, zeros);
            break;
        }
        hasher.update(&chunk[..got]);
        done += got as u64;
        if (got as u64) < want as u64 {
            feed_zeros(hasher, len - done, zeros);
            break;
        }
    }
    Ok(())
}

/// All inputs needed to report and mark one hash mismatch.
struct MismatchContext<'a> {
    index: usize,
    expected: &'a [u8; SHA1_LEN],
    actual: &'a [u8; SHA1_LEN],
    contributions: &'a [Contribution],
    resolved: &'a [ResolvedFile],
    options: &'a VerificationOptions,
}

fn report_mismatch(
    ctx: &MismatchContext<'_>,
    reported: &mut HashSet<PathBuf>,
    renamed: &mut HashSet<PathBuf>,
    marked: &mut HashSet<PathBuf>,
    reporter: &mut dyn Reporter,
) {
    let mut newly: Vec<PathBuf> = Vec::new();
    for c in ctx.contributions {
        if c.kind != EntryKind::Payload {
            continue;
        }
        let path = ctx.resolved[c.file_index].path.clone();
        if !reported.contains(&path) && !newly.contains(&path) {
            newly.push(path);
        }
    }
    if !newly.is_empty() {
        reporter.message(&format!("\nError: Hash mismatch at piece {}", ctx.index));
        if newly.len() == 1 {
            reporter.message(&format!(
                "Potentially corrupted file: {}",
                newly[0].display()
            ));
        } else {
            reporter.message("Piece spans multiple files; potentially corrupted files:");
            for path in &newly {
                reporter.message(&format!("  - {}", path.display()));
            }
        }
        if let Some(prefix) = &ctx.options.mark_incomplete_prefix {
            for path in &newly {
                if repair::mark_file_incomplete(
                    path,
                    prefix,
                    renamed,
                    ctx.options.dry_run,
                    reporter,
                ) {
                    marked.insert(path.clone());
                }
            }
        }
        reporter.message(&format!("Expected hash: {}", hex(ctx.expected)));
        reporter.message(&format!("Actual hash:   {}", hex(ctx.actual)));
    }
    for c in ctx.contributions {
        if c.kind == EntryKind::Payload {
            reported.insert(ctx.resolved[c.file_index].path.clone());
        }
    }
}

fn update_current_file(
    files: &[PayloadFile],
    contributions: &[Contribution],
    reporter: &mut dyn Reporter,
) {
    let Some(last) = contributions.last() else {
        reporter.set_current_file("");
        return;
    };
    let mut name = files[last.file_index]
        .components
        .last()
        .cloned()
        .unwrap_or_default();
    if name.chars().count() > MAX_DISPLAY_FILENAME_LENGTH {
        // Byte-slicing would panic mid-codepoint on multi-byte names.
        let truncated: String = name.chars().take(MAX_DISPLAY_FILENAME_LENGTH).collect();
        name = format!("{truncated}...");
    }
    reporter.set_current_file(&name);
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Same formatting algorithm as the Python reference.
pub fn human_readable_size(size: u64) -> String {
    let mut value = size as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if value.abs() < 1024.0 {
            return format!("{value:3.1} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1} PB")
}
