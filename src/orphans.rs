//! Orphan detection and deletion for multi-file torrents.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::metainfo::EntryKind;
use crate::model::TorrentContext;
use crate::paths::{lexical_key, prefixed_path, resolve_nonstrict};
use crate::progress::Reporter;

#[derive(Debug, Default)]
pub struct OrphanReport {
    /// Regular files inside the root that are not part of the torrent.
    pub orphans: Vec<PathBuf>,
    /// Candidates that are never deleted: links, special files and names
    /// that look like incomplete variants but map to no declared file.
    pub ambiguous: Vec<PathBuf>,
    pub deleted: usize,
    pub failed: usize,
    pub complete: bool,
}

/// Handle `--list-orphans` / `--delete-orphans`. Returns overall success.
///
/// Unlike verification this requires an existing multi-file directory and
/// performs no payload presence, size or hash checks.
pub fn run_orphan_mode(
    ctx: &TorrentContext,
    torrent_path: &Path,
    delete: bool,
    dry_run: bool,
    prefixes: &[String],
    reporter: &mut dyn Reporter,
) -> Result<bool> {
    if !ctx.meta.multi_file {
        reporter.message("\nError: Orphan detection is only available for multi-file torrents.");
        return Ok(false);
    }
    let root = &ctx.root;
    if !root.exists() {
        reporter.message(&format!(
            "\nWarning: Target folder '{}' does not exist; skipping orphan detection.",
            root.display()
        ));
        return Ok(false);
    }
    if !root.is_dir() {
        reporter.message(&format!(
            "\nWarning: Target path '{}' is not a directory; skipping orphan detection.",
            root.display()
        ));
        return Ok(false);
    }

    reporter.message(&format!(
        "Scanning for orphaned files in: {}",
        root.display()
    ));

    let protected = protected_paths(ctx, torrent_path, prefixes);
    let report = scan(root, &protected, prefixes, reporter)?;
    if !report.complete {
        return Ok(false);
    }

    if report.orphans.is_empty() {
        reporter.message("\nNo orphaned files detected.");
    } else {
        reporter.message("\nOrphaned files detected:");
        for path in &report.orphans {
            reporter.message(&format!("  - {}", path.display()));
        }
    }
    if !report.ambiguous.is_empty() {
        reporter.message("Ambiguous candidates (skipped):");
        for path in &report.ambiguous {
            reporter.message(&format!("  - {}", path.display()));
        }
    }

    if delete && !report.orphans.is_empty() {
        let (deleted, failed) = delete_orphans(&report.orphans, dry_run, reporter);
        let suffix = if deleted == 1 { "" } else { "s" };
        if dry_run {
            reporter.message(&format!(
                "[DRY RUN] Would remove {deleted} orphaned file{suffix}."
            ));
        } else {
            reporter.message(&format!("Removed {deleted} orphaned file{suffix}."));
        }
        if failed > 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Resolved paths that must never be reported as orphans: declared payload
/// and padding files, recognized incomplete variants (including numbered
/// mark collisions) and the manifest itself.
fn protected_paths(
    ctx: &TorrentContext,
    torrent_path: &Path,
    prefixes: &[String],
) -> HashSet<String> {
    let mut protected = HashSet::new();
    for file in &ctx.files {
        protected.insert(key(&file.declared_path));
        if file.kind != EntryKind::Payload {
            continue;
        }
        for prefix in prefixes {
            let Some(candidate) = prefixed_path(&file.declared_path, prefix) else {
                continue;
            };
            protected.insert(key(&candidate));
            // Numbered mark collisions: prefix+name.1, .2, ... while present.
            for n in 1u32.. {
                let numbered = with_suffix(&candidate, n);
                if !lexists(&numbered) {
                    break;
                }
                protected.insert(key(&numbered));
            }
        }
    }
    protected.insert(key(torrent_path));
    protected
}

fn with_suffix(path: &Path, n: u32) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!("{name}.{n}"))
}

fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn key(path: &Path) -> String {
    // Canonicalize first: it resolves symlinks and, where the filesystem
    // is case-insensitive, a wrong-case path still resolves to the real
    // entry. On top of that fold case on Windows/macOS: realpath does not
    // reliably return the on-disk casing there, and an explicit fold is
    // consistent on both sides of the comparison. The worst case of a
    // fold collision is an orphan staying protected - never deletion of
    // payload data. On case-sensitive filesystems a case-different file
    // is genuinely a different path - and genuinely an orphan.
    let resolved = if let Ok(canonical) = fs::canonicalize(path) {
        lexical_key(&canonical)
    } else {
        match resolve_nonstrict(path) {
            Ok(resolved) => lexical_key(&resolved),
            Err(_) => lexical_key(path),
        }
    };
    #[cfg(any(windows, target_os = "macos"))]
    return resolved.to_lowercase();
    #[cfg(not(any(windows, target_os = "macos")))]
    resolved
}

/// Recursively collect regular files under `root` that are not protected.
/// Directory links are never followed; links and special files become
/// ambiguous candidates.
fn scan(
    root: &Path,
    protected: &HashSet<String>,
    prefixes: &[String],
    reporter: &mut dyn Reporter,
) -> Result<OrphanReport> {
    let mut report = OrphanReport::default();
    let mut stack = vec![root.to_path_buf()];
    let mut complete = true;

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                reporter.message(&format!("Failed to scan directory {}: {e}", dir.display()));
                complete = false;
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    reporter.message(&format!("Failed to read entry in {}: {e}", dir.display()));
                    complete = false;
                    continue;
                }
            };
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) => {
                    reporter.message(&format!(
                        "Failed to inspect {}: {e}",
                        entry.path().display()
                    ));
                    complete = false;
                    continue;
                }
            };
            if file_type.is_dir() {
                stack.push(entry.path());
                continue;
            }
            let path = entry.path();
            if file_type.is_symlink() || !file_type.is_file() {
                report.ambiguous.push(path);
                continue;
            }
            if protected.contains(&key(&path)) {
                continue;
            }
            if looks_like_variant(&path, prefixes) {
                report.ambiguous.push(path);
                continue;
            }
            report.orphans.push(path);
        }
    }

    report.orphans.sort();
    report.ambiguous.sort();
    report.complete = complete;
    if !complete {
        reporter.message("Orphan scan was incomplete.");
    }
    Ok(report)
}

/// A file whose name starts with a known incomplete prefix but is not a
/// protected variant is ambiguous: it may belong to an earlier run that used
/// a prefix the caller did not repeat here. It is listed but never deleted.
fn looks_like_variant(path: &Path, prefixes: &[String]) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    prefixes
        .iter()
        .any(|prefix| name.starts_with(prefix.as_str()))
}

fn delete_orphans(
    orphans: &[PathBuf],
    dry_run: bool,
    reporter: &mut dyn Reporter,
) -> (usize, usize) {
    let mut deleted = 0usize;
    let mut failed = 0usize;
    for path in orphans {
        if dry_run {
            reporter.message(&format!(
                "[DRY RUN] Would delete orphaned file: {}",
                path.display()
            ));
            deleted += 1;
            continue;
        }
        // Re-verify identity immediately before deletion.
        let is_file = fs::symlink_metadata(path)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_file {
            reporter.message(&format!("Skipping non-regular file: {}", path.display()));
            failed += 1;
            continue;
        }
        reporter.message(&format!("Deleting orphaned file: {}", path.display()));
        match fs::remove_file(path) {
            Ok(()) => deleted += 1,
            Err(e) => {
                reporter.message(&format!("Failed to delete {}: {e}", path.display()));
                failed += 1;
            }
        }
    }
    (deleted, failed)
}
