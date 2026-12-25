use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::verify::VerificationOptions;

/// Upper bound for --jobs. Each worker needs a read buffer and at least one
/// file handle; 512 keeps worst-case buffer and descriptor usage bounded on
/// hosts with very large core counts.
pub const MAX_JOBS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IoMode {
    /// Select the default reader (parallel for --jobs > 1, else buffered).
    Auto,
    /// One sequential reader feeding bounded buffers to hash workers.
    Buffered,
    /// Independent positioned reads across worker threads.
    Parallel,
    /// Memory-mapped reads with bounded windows.
    Mmap,
    /// Experimental Linux O_DIRECT reads into aligned bounce buffers.
    Direct,
}

#[derive(Debug, Parser)]
#[command(
    name = "torsum",
    about = "Verify the integrity of downloaded torrent files against their .torrent metadata",
    version
)]
pub struct Cli {
    /// Path to the .torrent file
    pub torrent_file: PathBuf,
    /// Path to the downloaded files (default: same as torrent file directory)
    pub path: Option<PathBuf>,
    /// List files in the target folder that are not part of the torrent
    /// (multi-file torrents only)
    #[arg(long)]
    pub list_orphans: bool,
    /// Delete files in the target folder that are not part of the torrent
    /// (multi-file torrents only)
    #[arg(long)]
    pub delete_orphans: bool,
    /// Keep hashing even if a piece hash mismatch is encountered
    #[arg(long)]
    pub continue_on_error: bool,
    /// Disable progress bar to see all messages clearly
    #[arg(long)]
    pub no_progress: bool,
    /// Show what would be done without renaming, deleting, or overwriting files
    #[arg(long)]
    pub dry_run: bool,
    /// Automatically restore incomplete-prefixed files to their original names
    /// if hashes match
    #[arg(long)]
    pub restore_incomplete: bool,
    /// Prefix used to resolve and restore incomplete files
    /// (default: --mark-incomplete value or incomplete.)
    #[arg(long)]
    pub incomplete_prefix: Option<String>,
    /// Rename corrupted files with prefix (default: incomplete.)
    /// Pass a custom prefix as --mark-incomplete=PREFIX; the space-separated
    /// form is rejected so the positional PATH argument is never swallowed.
    #[arg(long, num_args = 0..=1, default_missing_value = "incomplete.", require_equals = true)]
    pub mark_incomplete: Option<String>,
    /// Overwrite pieces with zeros when they should be empty
    /// (not downloaded) but contain data
    #[arg(long)]
    pub overwrite_empty_pieces: bool,
    /// Number of worker threads for reading and hashing
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=MAX_JOBS as i64))]
    pub jobs: Option<u32>,
    /// Reader implementation
    #[arg(long, value_enum, default_value_t = IoMode::Auto)]
    pub io_mode: IoMode,
    /// Storage profile supplying reader defaults; explicit --io-mode wins
    #[arg(long, value_enum, default_value_t = crate::profile::IoProfile::Auto)]
    pub io_profile: crate::profile::IoProfile,
}

/// Default worker count: available parallelism, capped by the job limit.
pub fn default_jobs() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(MAX_JOBS)
}

#[derive(Debug)]
pub struct CliOptions {
    pub torrent_file: PathBuf,
    pub path: Option<PathBuf>,
    pub no_progress: bool,
    pub options: VerificationOptions,
}

impl Cli {
    pub fn into_options(self) -> CliOptions {
        let jobs = self.jobs.map(|j| j as usize).unwrap_or_else(default_jobs);
        CliOptions {
            torrent_file: self.torrent_file,
            path: self.path,
            no_progress: self.no_progress,
            options: VerificationOptions {
                list_orphans: self.list_orphans,
                delete_orphans: self.delete_orphans,
                continue_on_error: self.continue_on_error,
                mark_incomplete_prefix: self.mark_incomplete,
                incomplete_prefix: self.incomplete_prefix,
                restore_incomplete: self.restore_incomplete,
                dry_run: self.dry_run,
                overwrite_empty_pieces: self.overwrite_empty_pieces,
                jobs,
                io_mode: self.io_mode,
                io_profile: self.io_profile,
            },
        }
    }
}
