use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{Result, TorsumError};

/// Read as many bytes as possible at `offset` into `buf`.
/// Returns the number of bytes actually read (short at EOF).
#[cfg(unix)]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(windows)]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        match file.seek_read(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(not(any(unix, windows)))]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    let mut done = 0usize;
    while done < buf.len() {
        match clone.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Bounded cache of read-only file handles keyed by path.
pub struct FileCache {
    files: HashMap<PathBuf, File>,
    capacity: usize,
}

impl FileCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            files: HashMap::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn get(&mut self, path: &Path) -> Result<&File> {
        if !self.files.contains_key(path) {
            if self.files.len() >= self.capacity {
                self.files.clear();
            }
            let file = File::open(path).map_err(|source| TorsumError::read(path, source))?;
            self.files.insert(path.to_path_buf(), file);
        }
        Ok(self.files.get(path).unwrap())
    }

    pub fn clear(&mut self) {
        self.files.clear();
    }
}
