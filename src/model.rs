use std::path::{Path, PathBuf};

use crate::error::{Result, TorsumError};
use crate::metainfo::{EntryKind, MetaInfo};
use crate::paths::{ensure_within_directory, joined_path, path_is_directory, resolve_nonstrict};

#[derive(Debug, Clone)]
pub struct PayloadFile {
    /// Position in the torrent's ordered file list.
    pub index: usize,
    /// Path components as declared in the torrent.
    pub components: Vec<String>,
    /// On-disk path chosen for the original file name.
    pub declared_path: PathBuf,
    /// Declared length from the torrent metadata.
    pub length: u64,
    /// Absolute offset of this file's data inside the piece stream.
    pub offset: u64,
    pub kind: EntryKind,
}

impl PayloadFile {
    pub fn is_padding(&self) -> bool {
        self.kind == EntryKind::Padding
    }
}

/// Resolution state of a payload file after incomplete-prefix substitution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    /// Original (or substituted) path exists and is a regular file.
    Present,
    /// Original was missing; an incomplete-prefixed sibling was used instead.
    Substituted,
    /// Neither the original nor an incomplete variant exists.
    Missing,
    /// Path exists but is not a regular file (directory, fifo, device, ...).
    NotRegular,
}

/// A payload file with its effective on-disk path.
#[derive(Debug, Clone)]
pub struct ResolvedFile {
    pub index: usize,
    /// Original path derived from torrent metadata (used in diagnostics).
    pub declared_path: PathBuf,
    /// Path actually used for reads and mutations.
    pub path: PathBuf,
    pub state: FileState,
}

#[derive(Debug)]
pub struct TorrentContext {
    pub meta: MetaInfo,
    /// Path of the .torrent manifest, protected during orphan scans.
    pub torrent_path: PathBuf,
    /// Selected base directory. For multi-file torrents this is the download
    /// root; for single-file torrents it is the directory the file lives in.
    pub root: PathBuf,
    /// Ordered payload and padding entries with cumulative offsets.
    pub files: Vec<PayloadFile>,
}

/// Build the verification context: parse metadata, select the effective root
/// and check every declared path against it.
pub fn build_context(
    meta: MetaInfo,
    torrent_path: &Path,
    alt_path: Option<&Path>,
) -> Result<TorrentContext> {
    let torrent_parent = torrent_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let root: PathBuf;
    let mut files = Vec::with_capacity(meta.files.len());
    let mut offset = 0u64;

    if meta.multi_file {
        root = match alt_path {
            Some(path) => path.to_path_buf(),
            None => torrent_parent.join(&meta.name),
        };
        // A metadata-derived root must stay inside the torrent's directory.
        if alt_path.is_none() {
            let resolved_root = resolve_nonstrict(&root)?;
            let resolved_parent = resolve_nonstrict(&torrent_parent)?;
            if resolved_root != resolved_parent && !resolved_root.starts_with(&resolved_parent) {
                return Err(TorsumError::PathEscape(root));
            }
        }
        for spec in &meta.files {
            let declared = joined_path(&root, &spec.components);
            ensure_within_directory(&declared, &root)?;
            files.push(PayloadFile {
                index: files.len(),
                components: spec.components.clone(),
                declared_path: declared,
                length: spec.length,
                offset,
                kind: spec.kind,
            });
            offset = offset
                .checked_add(spec.length)
                .ok_or_else(|| TorsumError::invalid_info("file offset overflow"))?;
        }
    } else {
        let spec = &meta.files[0];
        let declared = match alt_path {
            Some(path) if path_is_directory(path)? => {
                let candidate = path.join(&meta.name);
                ensure_within_directory(&candidate, path)?;
                candidate
            }
            Some(path) => path.to_path_buf(),
            None => torrent_parent.join(&meta.name),
        };
        let boundary = declared
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        ensure_within_directory(&declared, &boundary)?;
        root = boundary;
        files.push(PayloadFile {
            index: 0,
            components: spec.components.clone(),
            declared_path: declared,
            length: spec.length,
            offset: 0,
            kind: spec.kind,
        });
    }

    Ok(TorrentContext {
        meta,
        torrent_path: torrent_path.to_path_buf(),
        root,
        files,
    })
}
