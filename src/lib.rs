//! Verify local files against BitTorrent v1 piece hashes.

pub mod bencode;
pub mod cli;
pub mod error;
pub mod io;
pub mod layout;
pub mod metainfo;
pub mod model;
pub mod orphans;
pub mod paths;
pub mod profile;
pub mod progress;
pub mod repair;
pub mod verify;

pub use cli::{CliOptions, IoMode};
pub use error::{Result, TorsumError};
pub use profile::IoProfile;
pub use verify::{VerificationOptions, VerificationReport, verify_torrent};
