use std::io;
use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, TorsumError>;

#[derive(Debug, Error)]
pub enum TorsumError {
    #[error("torrent file not found: {0}")]
    TorrentNotFound(PathBuf),
    #[error("unable to read torrent file {path}: {source}")]
    TorrentRead { path: PathBuf, source: io::Error },
    #[error("invalid bencode: {0}")]
    InvalidBencode(String),
    #[error("invalid torrent info: {0}")]
    InvalidTorrentInfo(String),
    #[error("invalid incomplete-file prefix")]
    InvalidIncompletePrefix,
    #[error("path escapes download directory: {0}")]
    PathEscape(PathBuf),
    #[error("unable to resolve path {path}: {source}")]
    PathResolve { path: PathBuf, source: io::Error },
    #[error("error reading file {path}: {source}")]
    ReadFile { path: PathBuf, source: io::Error },
    #[error("error writing file {path}: {source}")]
    WriteFile { path: PathBuf, source: io::Error },
    #[error("error renaming file {from} to {to}: {source}")]
    RenameFile {
        from: PathBuf,
        to: PathBuf,
        source: io::Error,
    },
    #[error("error deleting file {path}: {source}")]
    DeleteFile { path: PathBuf, source: io::Error },
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("operation failed: {0}")]
    Operation(String),
}

impl TorsumError {
    pub fn invalid_info(message: impl Into<String>) -> Self {
        Self::InvalidTorrentInfo(message.into())
    }

    pub fn read(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::ReadFile {
            path: path.into(),
            source,
        }
    }

    pub fn write(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::WriteFile {
            path: path.into(),
            source,
        }
    }
}
