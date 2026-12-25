//! Mutation coordinator: zero-piece repair, incomplete marking and restores.
//! All filesystem changes go through here; readers stay read-only.

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

use crate::layout::Contribution;
use crate::metainfo::SHA1_LEN;
use crate::model::ResolvedFile;
use crate::progress::Reporter;

const ZERO_CHUNK: usize = 1 << 20;

/// SHA-1 of `len` zero bytes, streamed in chunks and cached per length.
pub fn zero_piece_digest(len: u64, cache: &mut HashMap<u64, [u8; SHA1_LEN]>) -> [u8; SHA1_LEN] {
    if let Some(digest) = cache.get(&len) {
        return *digest;
    }
    let mut hasher = Sha1::new();
    let zeros = vec![0u8; ZERO_CHUNK.min(len.max(1) as usize)];
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(zeros.len() as u64) as usize;
        hasher.update(&zeros[..take]);
        remaining -= take as u64;
    }
    let digest: [u8; SHA1_LEN] = hasher.finalize().into();
    cache.insert(len, digest);
    digest
}

/// Check that `path` is safe to overwrite: exists, regular file, not a
/// symlink, not hard-linked. Returns a human-readable reason on failure.
fn preflight_overwrite(path: &Path) -> std::result::Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot access {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to overwrite symbolic link: {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!(
                "refusing to overwrite hard-linked file: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Write zeros over every real contribution of a piece. Returns false if any
/// part could not be written. In dry-run mode only reports the planned writes.
pub fn write_zero_contributions(
    contributions: &[Contribution],
    resolved: &[ResolvedFile],
    dry_run: bool,
    reporter: &mut dyn Reporter,
) -> bool {
    // Preflight every target before the first write.
    let mut targets: Vec<(&Contribution, &Path)> = Vec::new();
    for c in contributions {
        if c.len == 0 || c.kind != crate::metainfo::EntryKind::Payload {
            continue;
        }
        let file = &resolved[c.file_index];
        match preflight_overwrite(&file.path) {
            Ok(()) => targets.push((c, &file.path)),
            Err(reason) => {
                reporter.message(&reason);
                return false;
            }
        }
    }

    let mut success = true;
    for (c, path) in targets {
        // Writes cover the full contribution even past EOF: extending the
        // file with zeros is what restores the declared size for files
        // whose tail is missing (python parity), and holes stay sparse.
        if dry_run {
            reporter.message(&format!(
                "Would overwrite {} bytes at offset {} in {} with zeros",
                c.len,
                c.file_offset,
                path.display()
            ));
            continue;
        }
        match write_zeros(path, c.file_offset, c.len) {
            Ok(()) => reporter.message(&format!(
                "Overwrote {} bytes at offset {} in {} with zeros",
                c.len,
                c.file_offset,
                path.display()
            )),
            Err(e) => {
                reporter.message(&format!("Error overwriting file {}: {e}", path.display()));
                success = false;
            }
        }
    }
    success
}

fn write_zeros(path: &Path, offset: u64, len: u64) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    // O_NOFOLLOW closes the symlink-swap window between preflight and open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let zeros = vec![0u8; ZERO_CHUNK.min(len.max(1) as usize)];
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..take])?;
        remaining -= take as u64;
    }
    file.sync_data()?;
    Ok(())
}

/// Rename `path` to a prefixed sibling without replacing existing entries.
/// Returns true when the file was actually renamed (or would be, in dry
/// run). `renamed` deduplicates attempts per path within a run regardless
/// of outcome, so a failed rename is neither retried nor reported as marked.
pub fn mark_file_incomplete(
    path: &Path,
    prefix: &str,
    renamed: &mut HashSet<PathBuf>,
    dry_run: bool,
    reporter: &mut dyn Reporter,
) -> bool {
    if !renamed.insert(path.to_path_buf()) {
        return false;
    }
    if !path.exists() {
        reporter.message(&format!("Cannot rename missing file: {}", path.display()));
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        reporter.message(&format!(
            "Cannot rename file with invalid name: {}",
            path.display()
        ));
        return false;
    };
    if name.starts_with(prefix) {
        reporter.message(&format!(
            "File already marked incomplete: {}",
            path.display()
        ));
        return false;
    }
    let mut target = path.with_file_name(format!("{prefix}{name}"));
    let mut counter = 1u32;
    while lexists(&target) {
        target = path.with_file_name(format!("{prefix}{name}.{counter}"));
        counter += 1;
    }
    if dry_run {
        reporter.message(&format!(
            "[DRY RUN] Would rename: {} -> {}",
            path.display(),
            target.display()
        ));
        return true;
    }
    match rename_no_replace(path, &target) {
        Ok(()) => {
            reporter.message(&format!("Renamed incomplete file to: {}", target.display()));
            true
        }
        Err(e) => {
            reporter.message(&format!("Failed to rename {}: {e}", path.display()));
            false
        }
    }
}

/// Restore recorded incomplete-prefix substitutions to their original names.
/// `substitutions` holds `(resolved_path, original_path)` pairs.
pub fn restore_incomplete_files(
    substitutions: &[(PathBuf, PathBuf)],
    dry_run: bool,
    reporter: &mut dyn Reporter,
) {
    let mut restored = 0u64;
    for (resolved, original) in substitutions {
        if !resolved.exists() || original.exists() {
            continue;
        }
        if dry_run {
            reporter.message(&format!(
                "[DRY RUN] Would restore: {} -> {}",
                resolved.display(),
                original.display()
            ));
            restored += 1;
            continue;
        }
        match rename_no_replace(resolved, original) {
            Ok(()) => {
                reporter.message(&format!(
                    "Restored incomplete file: {} -> {}",
                    resolved.display(),
                    original.display()
                ));
                restored += 1;
            }
            Err(e) => reporter.message(&format!("Failed to restore {}: {e}", resolved.display())),
        }
    }
    if restored > 0 {
        let action = if dry_run {
            "Would restore"
        } else {
            "Successfully restored"
        };
        reporter.message(&format!("{action} {restored} incomplete file(s)"));
    } else {
        reporter.message("No incomplete files to restore");
    }
}

fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Rename without replacing an existing destination.
#[cfg(target_os = "linux")]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let to_c = CString::new(to.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: both pointers reference valid NUL-terminated path strings.
    // The raw syscall keeps this working under musl, which has no
    // renameat2 libc wrapper.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
        // Kernel or filesystem without renameat2 support.
        return checked_rename(from, to);
    }
    Err(err)
}

/// Rename without replacing an existing destination. macOS has no
/// renameat2 but offers renameatx_np with RENAME_EXCL.
#[cfg(target_os = "macos")]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let to_c = CString::new(to.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: both pointers reference valid NUL-terminated path strings.
    let rc = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `MoveFileExW` without MOVEFILE_REPLACE_EXISTING is an atomic
/// no-replace rename. std's `fs::rename` always passes the replace flag
/// on Windows, so it cannot be used here.
#[cfg(windows)]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    let from_w: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to_w: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: both pointers reference valid NUL-terminated wide strings
    // that outlive the call.
    let rc = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), 0) };
    if rc != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Other unix targets fall back to a best-effort check-then-rename.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    checked_rename(from, to)
}

#[cfg_attr(
    any(target_os = "linux", target_os = "macos", windows),
    allow(dead_code)
)]
fn checked_rename(from: &Path, to: &Path) -> io::Result<()> {
    if lexists(to) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination exists",
        ));
    }
    fs::rename(from, to)
}
