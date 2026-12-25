//! Shared helpers for integration tests: bencode encoding, torrent builders
//! and running the compiled `torsum` binary in a temporary directory.
//!
//! Compiled into every test binary; not all helpers are used by each.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha1::{Digest, Sha1};

pub const PIECE: usize = 16384;

#[derive(Debug)]
pub enum BVal {
    I(i64),
    S(Vec<u8>),
    L(Vec<BVal>),
    D(Vec<(Vec<u8>, BVal)>),
}

impl BVal {
    pub fn s(text: &str) -> Self {
        Self::S(text.as_bytes().to_vec())
    }
}

pub fn encode(value: &BVal) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &BVal, out: &mut Vec<u8>) {
    match value {
        BVal::I(v) => out.extend_from_slice(format!("i{v}e").as_bytes()),
        BVal::S(bytes) => {
            out.extend_from_slice(format!("{}:", bytes.len()).as_bytes());
            out.extend_from_slice(bytes);
        }
        BVal::L(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        BVal::D(pairs) => {
            out.push(b'd');
            for (key, value) in pairs {
                encode_into(&BVal::S(key.clone()), out);
                encode_into(value, out);
            }
            out.push(b'e');
        }
    }
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

fn pieces_for(data: &[u8], piece_length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(piece_length.max(1)) {
        out.extend_from_slice(&sha1(chunk));
    }
    out
}

fn info_dict(
    name: &str,
    piece_length: usize,
    extra: Vec<(Vec<u8>, BVal)>,
    pieces: Vec<u8>,
) -> BVal {
    let mut pairs = vec![
        (b"name".to_vec(), BVal::s(name)),
        (b"piece length".to_vec(), BVal::I(piece_length as i64)),
        (b"pieces".to_vec(), BVal::S(pieces)),
    ];
    pairs.extend(extra);
    BVal::D(pairs)
}

fn write_torrent(dir: &Path, file_name: &str, info: BVal) -> PathBuf {
    let path = dir.join(file_name);
    fs::write(&path, encode(&BVal::D(vec![(b"info".to_vec(), info)]))).unwrap();
    path
}

/// Single-file torrent plus its payload file. Returns (torrent, payload).
pub fn single_file(
    dir: &Path,
    name: &str,
    content: &[u8],
    piece_length: usize,
) -> (PathBuf, PathBuf) {
    let payload = dir.join(name);
    fs::write(&payload, content).unwrap();
    let info = info_dict(
        name,
        piece_length,
        vec![(b"length".to_vec(), BVal::I(content.len() as i64))],
        pieces_for(content, piece_length),
    );
    (write_torrent(dir, "test.torrent", info), payload)
}

/// Single-file torrent without writing the payload.
#[allow(dead_code)]
pub fn single_file_torrent_only(
    dir: &Path,
    name: &str,
    len: usize,
    piece_length: usize,
) -> PathBuf {
    let info = info_dict(
        name,
        piece_length,
        vec![(b"length".to_vec(), BVal::I(len as i64))],
        vec![0u8; 20 * len.div_ceil(piece_length)],
    );
    write_torrent(dir, "test.torrent", info)
}

pub struct MultiEntry {
    pub components: Vec<String>,
    pub content: Vec<u8>,
    /// BEP47 padding: contributes zeros to pieces; file is never read.
    pub padding: bool,
    /// Write the file to disk (false for padding or intentionally missing).
    pub write: bool,
}

impl MultiEntry {
    pub fn file(components: &[&str], content: Vec<u8>) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content,
            padding: false,
            write: true,
        }
    }

    #[allow(dead_code)]
    pub fn padding(components: &[&str], len: usize) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content: vec![0; len],
            padding: true,
            write: false,
        }
    }

    pub fn missing(components: &[&str], content: Vec<u8>) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content,
            padding: false,
            write: false,
        }
    }
}

/// Multi-file torrent rooted at `dir/<root>`. Returns (torrent, root dir).
pub fn multi_file(
    dir: &Path,
    root: &str,
    entries: &[MultiEntry],
    piece_length: usize,
) -> (PathBuf, PathBuf) {
    let root_dir = dir.join(root);
    let mut stream = Vec::new();
    let mut files = Vec::new();
    for entry in entries {
        if entry.padding {
            stream.extend_from_slice(&vec![0u8; entry.content.len()]);
        } else {
            stream.extend_from_slice(&entry.content);
        }
        let mut file_pairs = vec![
            (b"length".to_vec(), BVal::I(entry.content.len() as i64)),
            (
                b"path".to_vec(),
                BVal::L(entry.components.iter().map(|c| BVal::s(c)).collect()),
            ),
        ];
        if entry.padding {
            file_pairs.push((b"attr".to_vec(), BVal::s("p")));
        }
        files.push(BVal::D(file_pairs));
        if entry.write {
            let path = entry
                .components
                .iter()
                .fold(root_dir.clone(), |p, c| p.join(c));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &entry.content).unwrap();
        }
    }
    let info = info_dict(
        root,
        piece_length,
        vec![(b"files".to_vec(), BVal::L(files))],
        pieces_for(&stream, piece_length),
    );
    (write_torrent(dir, "test.torrent", info), root_dir)
}

pub struct Outcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

/// Run `torsum` with `cwd` as the working directory.
pub fn torsum<I, S>(cwd: &Path, args: I) -> Outcome
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = Command::new(env!("CARGO_BIN_EXE_torsum"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("failed to run torsum");
    Outcome {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

pub fn tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

pub fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}
